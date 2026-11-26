//! YARA rules (pattern-based detection) via the pure-Rust engine **boreal**.
//!
//! Hash signatures only find known files; YARA rules also catch modified
//! variants of a malware family. Sources:
//! - `<data>/feeds/yara-forge-*.zip` – curated rules from YARA Forge (downloaded by `update`)
//! - `<data>/yara/*.yar|*.yara` – your own rules
//! - ClamAV pattern signatures (`.ndb`/`.ldb`, also inside `.cvd`) – translated by [`crate::clamav`]
//!
//! Rules are added one at a time, so a single rule the engine can't compile is
//! skipped instead of breaking the whole set.

use crate::util::fnv1a64;
use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

/// A compiled rule set, shared read-only by all scan threads.
pub struct YaraRules {
    scanner: boreal::Scanner,
    /// Fingerprint of all rule sources – changes whenever a rule changes.
    pub stamp: u64,
    pub rule_count: usize,
    pub skipped: usize,
    /// Display names for translated rules (rule identifier → original signature name).
    names: HashMap<String, String>,
}

impl std::fmt::Debug for YaraRules {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("YaraRules").field("rules", &self.rule_count).field("stamp", &self.stamp).finish()
    }
}

/// Text of one rule source.
pub struct RuleSource {
    pub origin: String,
    pub text: String,
    /// Optional identifier → display name mapping (ClamAV translations).
    pub names: HashMap<String, String>,
}

impl YaraRules {
    /// Compile all rule sources. Returns `None` if there is not a single usable rule.
    pub fn compile(sources: &[RuleSource]) -> Option<YaraRules> {
        let mut compiler = boreal::Compiler::new();
        let mut stamp: u64 = 0xcbf2_9ce4_8422_2325;
        let (mut ok, mut skipped) = (0usize, 0usize);
        let mut names = HashMap::new();
        for (i, src) in sources.iter().enumerate() {
            stamp ^= fnv1a64(src.text.as_bytes()).rotate_left(i as u32 % 64);
            let (imports, rules) = split_rules(&src.text);
            let ns = format!("src{i}");
            for rule in rules {
                let text = format!("{imports}\n{rule}");
                match compiler.add_rules_str_in_namespace(&text, &ns) {
                    Ok(_) => ok += 1,
                    Err(_) => skipped += 1,
                }
            }
            names.extend(src.names.iter().map(|(k, v)| (k.clone(), v.clone())));
        }
        if ok == 0 {
            return None;
        }
        let mut scanner = compiler.finalize();
        // fast mode: we only need to know *whether* a rule matched, not every match
        scanner.set_scan_params(
            boreal::scanner::ScanParams::default()
                .compute_full_matches(false)
                .string_max_nb_matches(100)
                .timeout_duration(Some(std::time::Duration::from_secs(5))),
        );
        Some(YaraRules { scanner, stamp, rule_count: ok, skipped, names })
    }

    /// Load and compile all rule sources from the data directory.
    pub fn load(data_dir: &Path, clamav_limit: usize) -> Option<YaraRules> {
        let sources = collect_sources(data_dir, clamav_limit);
        if sources.is_empty() {
            return None;
        }
        Self::compile(&sources)
    }

    /// Names of the rules matching `data`.
    pub fn scan(&self, data: &[u8]) -> Vec<String> {
        let res = match self.scanner.scan_mem(data) {
            Ok(r) => r,
            Err((_, partial)) => partial, // e.g. timeout: keep what matched so far
        };
        res.rules
            .iter()
            .filter(|r| r.matched)
            .map(|r| self.names.get(r.name).cloned().unwrap_or_else(|| r.name.to_owned()))
            .collect()
    }
}

/// Should this file be checked with YARA? (`head` = first bytes of the file)
pub fn is_candidate(path: &Path, head: &[u8]) -> bool {
    const EXT: &[&str] = &[
        "exe", "dll", "sys", "scr", "com", "cpl", "ocx", "msi", "lnk", "ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf",
        "hta", "bat", "cmd", "jar", "apk", "dex", "elf", "so", "sh", "py", "php", "doc", "docm", "xls", "xlsm", "ppt",
        "pptm", "rtf", "pdf", "one", "iso", "img",
    ];
    let ext_hit = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| EXT.iter().any(|x| x.eq_ignore_ascii_case(e)));
    let magic_hit = head.starts_with(b"MZ")
        || head.starts_with(b"\x7fELF")
        || head.starts_with(b"%PDF")
        || head.starts_with(&[0xD0, 0xCF, 0x11, 0xE0])
        || head.starts_with(b"dex\n")
        || head.starts_with(b"#!");
    ext_hit || magic_hit
}

/// Collect rule sources: YARA Forge, own rules, ClamAV patterns.
pub fn collect_sources(data_dir: &Path, clamav_limit: usize) -> Vec<RuleSource> {
    let mut out = Vec::new();
    let feeds = data_dir.join("feeds");

    // 1. YARA rules inside zip archives in the feed folder (YARA Forge)
    for p in sorted_files(&feeds, |n| n.starts_with("yara") && n.ends_with(".zip")) {
        if let Ok(f) = fs::File::open(&p) {
            if let Ok(mut ar) = zip::ZipArchive::new(std::io::BufReader::new(f)) {
                for i in 0..ar.len() {
                    let Ok(mut e) = ar.by_index(i) else { continue };
                    let name = e.name().to_owned();
                    if !(name.ends_with(".yar") || name.ends_with(".yara")) || e.size() > 64 << 20 {
                        continue;
                    }
                    let mut text = String::new();
                    if e.read_to_string(&mut text).is_ok() {
                        out.push(RuleSource { origin: name, text, names: HashMap::new() });
                    }
                }
            }
        }
    }

    // 2. own rules
    for p in sorted_files(&data_dir.join("yara"), |n| n.ends_with(".yar") || n.ends_with(".yara")) {
        if let Ok(text) = fs::read_to_string(&p) {
            out.push(RuleSource { origin: p.display().to_string(), text, names: HashMap::new() });
        }
    }

    // 3. ClamAV pattern signatures (translated)
    if clamav_limit > 0 {
        if let Some(src) = crate::clamav::rules_from_feeds(&feeds, clamav_limit) {
            out.push(src);
        }
    }
    out
}

fn sorted_files(dir: &Path, filter: impl Fn(&str) -> bool) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file() && p.file_name().is_some_and(|n| filter(&n.to_string_lossy().to_ascii_lowercase())))
        .collect();
    v.sort();
    v
}

/// Split a YARA file into its `import` lines and the individual rule texts.
/// Comments, strings, regular expressions and hex strings are skipped while
/// counting braces, so `{`/`}` inside them do not confuse the splitter.
pub fn split_rules(text: &str) -> (String, Vec<String>) {
    let b = text.as_bytes();
    let mut imports = String::new();
    let mut rules = Vec::new();
    let mut i = 0;
    let mut depth = 0usize;
    let mut rule_start: Option<usize> = None;
    let mut last_sig = b'\n'; // last significant (non-space) byte, for regex detection
    while i < b.len() {
        let c = b[i];
        // comments
        if c == b'/' && b.get(i + 1) == Some(&b'/') {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if c == b'/' && b.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                i += 1;
            }
            i += 2;
            continue;
        }
        // strings
        if c == b'"' {
            i += 1;
            while i < b.len() && b[i] != b'"' {
                if b[i] == b'\\' {
                    i += 1;
                }
                i += 1;
            }
            i += 1;
            last_sig = b'"';
            continue;
        }
        // regular expressions: a '/' right after '=' (string definition) or 'matches'
        if c == b'/' && (last_sig == b'=' || text[..i].trim_end().ends_with("matches")) {
            i += 1;
            while i < b.len() && b[i] != b'/' && b[i] != b'\n' {
                if b[i] == b'\\' {
                    i += 1;
                }
                i += 1;
            }
            i += 1;
            last_sig = b'/';
            continue;
        }
        // top level: imports and rule starts
        if depth == 0 && rule_start.is_none() {
            let rest = &text[i..];
            let at_word_start = i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_');
            if at_word_start && rest.starts_with("import") {
                let end = rest.find('\n').unwrap_or(rest.len());
                imports.push_str(rest[..end].trim());
                imports.push('\n');
                i += end;
                continue;
            }
            if at_word_start && (rest.starts_with("rule") || rest.starts_with("private") || rest.starts_with("global")) {
                rule_start = Some(i);
            }
        }
        if c == b'{' {
            depth += 1;
        } else if c == b'}' {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                if let Some(s) = rule_start.take() {
                    rules.push(text[s..=i].to_owned());
                }
            }
        }
        if !c.is_ascii_whitespace() {
            last_sig = c;
        }
        i += 1;
    }
    (imports, rules)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULES: &str = r#"
import "pe"
// a comment with { brace
rule Evil_Marker : tag1 {
    meta:
        description = "contains } a brace"
    strings:
        $a = "EVIL-MARKER-123"
        $b = { 4D 5A ?? 00 [2-4] 50 45 }
        $c = /ab\/c{2,3}/
    condition:
        $a or $b or $c
}
/* block { comment */
private rule Helper { condition: true }
rule Broken { condition: this is not valid }
rule Pe_Only { condition: uint16(0) == 0x5A4D and pe.number_of_sections > 100 }
"#;

    #[test]
    fn splits_rules_and_imports() {
        let (imports, rules) = split_rules(RULES);
        assert_eq!(imports.trim(), r#"import "pe""#);
        assert_eq!(rules.len(), 4);
        assert!(rules[0].starts_with("rule Evil_Marker"));
        assert!(rules[1].starts_with("private rule Helper"));
    }

    #[test]
    fn compiles_skips_broken_and_scans() {
        let src = RuleSource { origin: "t".into(), text: RULES.into(), names: HashMap::new() };
        let y = YaraRules::compile(&[src]).unwrap();
        assert_eq!((y.rule_count, y.skipped), (3, 1));
        assert_eq!(y.scan(b"xx EVIL-MARKER-123 xx"), ["Evil_Marker"]);
        assert_eq!(y.scan(b"xx abbcc xx"), Vec::<String>::new());
        assert_eq!(y.scan(b"xx ab/ccc xx"), ["Evil_Marker"]);
        assert!(y.scan(b"harmless").is_empty());
    }

    #[test]
    fn candidates() {
        assert!(is_candidate(Path::new("a.exe"), b""));
        assert!(is_candidate(Path::new("noext"), b"MZ\x90\x00"));
        assert!(is_candidate(Path::new("x.bin"), b"\x7fELF"));
        assert!(!is_candidate(Path::new("photo.jpg"), b"\xff\xd8\xff"));
    }
}
