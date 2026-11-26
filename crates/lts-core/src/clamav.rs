//! Translate ClamAV pattern signatures into YARA rules.
//!
//! Supported:
//! - `.ndb` extended signatures: `Name:Target:Offset:HexSig[:minFL[:maxFL]]`
//!   with `??`, nibble wildcards, `*`, `{n}`, `{n-m}`, `{-n}`, `{n-}`, `[n-m]` and `(aa|bb)`;
//!   offsets `*`, `n`, `n,m`, `EOF-n`, `EP+n`/`EP-n` (PE)
//! - `.ldb` logical signatures with hex sub-signatures and expressions using
//!   `&`, `|`, parentheses and per-subsignature counts (`0>2`, `1=1`, `2<3`)
//!
//! Not supported (the signature is skipped): normalized targets (HTML, mail, text),
//! section-relative offsets, negations, PCRE and byte-compare sub-signatures.
//! ClamAV databases contain hundreds of thousands of patterns; `limit` caps how
//! many are translated so memory use stays predictable (daily signatures first).

use crate::yara::RuleSource;
use std::collections::HashMap;
use std::fmt::Write;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

/// Translate a single `.ndb` line into (identifier, original name, YARA rule).
pub fn ndb_to_yara(line: &str, id: usize) -> Option<(String, String, String)> {
    let parts: Vec<&str> = line.trim().split(':').collect();
    if parts.len() < 4 {
        return None;
    }
    let (name, target, offset, sig) = (parts[0], parts[1], parts[2], parts[3]);
    let hex = hex_to_yara(sig)?;
    let mut imports = String::new();
    let anchor = offset_condition(offset, "$a", &mut imports)?;
    let cond = join_conditions(&[target_condition(target)?, anchor]);
    let ident = format!("clamav_{id}");
    let rule = format!("{imports}rule {ident} {{ strings: $a = {{ {hex} }} condition: {cond} }}");
    Some((ident, name.to_owned(), rule))
}

/// Translate a single `.ldb` line.
pub fn ldb_to_yara(line: &str, id: usize) -> Option<(String, String, String)> {
    let parts: Vec<&str> = line.trim().split(';').collect();
    if parts.len() < 4 {
        return None;
    }
    let (name, tdb, expr) = (parts[0], parts[1], parts[2]);
    let subsigs = &parts[3..];
    let target = tdb.split(',').find_map(|kv| kv.strip_prefix("Target:")).unwrap_or("0");
    let mut imports = String::new();
    let mut strings = String::new();
    let mut anchors = Vec::new();
    for (i, sub) in subsigs.iter().enumerate() {
        // `offset:hex` or just `hex`; `::modifiers` (case-insensitive/wide text) are not supported
        if sub.contains("::") || sub.contains('/') || sub.starts_with('(') {
            return None;
        }
        let (offset, hexsig) = match sub.rsplit_once(':') {
            Some((o, h)) => (Some(o), h),
            None => (None, *sub),
        };
        let hex = hex_to_yara(hexsig)?;
        let var = format!("$s{i}");
        writeln!(strings, "{var} = {{ {hex} }}").ok()?;
        if let Some(o) = offset {
            let c = offset_condition(o, &var, &mut imports)?;
            if c != var {
                anchors.push(c);
            }
        }
    }
    let logic = expr_to_yara(expr, subsigs.len())?;
    let mut conds = vec![target_condition(target)?, format!("({logic})")];
    conds.extend(anchors);
    let ident = format!("clamav_{id}");
    let rule = format!("{imports}rule {ident} {{ strings: {strings} condition: {} }}", join_conditions(&conds));
    Some((ident, name.to_owned(), rule))
}

fn join_conditions(c: &[String]) -> String {
    let v: Vec<&str> = c.iter().map(String::as_str).filter(|s| !s.is_empty()).collect();
    if v.is_empty() {
        "true".into()
    } else {
        v.join(" and ")
    }
}

/// Target type → extra condition (`None` = unsupported target).
fn target_condition(t: &str) -> Option<String> {
    Some(match t.trim() {
        "0" | "5" | "10" | "11" | "12" => String::new(), // any file, graphics, PDF, Flash, Java: raw bytes
        "1" => "uint16(0) == 0x5A4D".into(),            // PE
        "2" => "uint32(0) == 0xE011CFD0".into(),        // OLE2
        "6" => "uint32(0) == 0x464C457F".into(),        // ELF
        _ => return None,                               // normalized HTML/mail/text, Mach-O, …
    })
}

/// ClamAV offset → YARA condition for the string `var`.
fn offset_condition(o: &str, var: &str, imports: &mut String) -> Option<String> {
    let o = o.trim();
    if o == "*" || o.is_empty() {
        // anywhere in the file – YARA still needs the string to be referenced
        return Some(var.to_owned());
    }
    if let Some(n) = o.strip_prefix("EOF-") {
        let n: u64 = n.parse().ok()?;
        return Some(format!("{var} at filesize - {n}"));
    }
    if let Some(rest) = o.strip_prefix("EP") {
        let (sign, n) = rest.split_at(1);
        let n: u64 = n.split(',').next()?.parse().ok()?;
        if !imports.contains("\"pe\"") {
            imports.push_str("import \"pe\"\n");
        }
        return Some(match sign {
            "+" => format!("{var} at pe.entry_point + {n}"),
            "-" => format!("{var} at pe.entry_point - {n}"),
            _ => return None,
        });
    }
    if let Some((a, b)) = o.split_once(',') {
        let (a, b): (u64, u64) = (a.parse().ok()?, b.parse().ok()?);
        return Some(format!("{var} in ({a}..{})", a + b));
    }
    let n: u64 = o.parse().ok()?;
    Some(format!("{var} at {n}"))
}

/// ClamAV hex signature → body of a YARA hex string.
pub fn hex_to_yara(sig: &str) -> Option<String> {
    let s = sig.trim().as_bytes();
    if s.is_empty() || s.len() > 4096 {
        return None;
    }
    let mut out = String::new();
    let mut i = 0;
    let mut bytes = 0usize;
    let mut depth = 0i32;
    while i < s.len() {
        let c = s[i];
        match c {
            b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F' | b'?' => {
                let d = *s.get(i + 1)?;
                if !(d.is_ascii_hexdigit() || d == b'?') {
                    return None;
                }
                out.push((c as char).to_ascii_uppercase());
                out.push((d as char).to_ascii_uppercase());
                out.push(' ');
                if c != b'?' || d != b'?' {
                    bytes += 1;
                }
                i += 2;
            }
            b'*' => {
                out.push_str("[-] ");
                i += 1;
            }
            b'{' | b'[' => {
                let close = if c == b'{' { b'}' } else { b']' };
                let end = s[i..].iter().position(|&x| x == close)? + i;
                let inner = std::str::from_utf8(&s[i + 1..end]).ok()?;
                let jump = match inner.split_once('-') {
                    None => format!("[{}]", inner.parse::<u32>().ok()?),
                    Some(("", m)) => format!("[0-{}]", m.parse::<u32>().ok()?),
                    Some((n, "")) => format!("[{}-]", n.parse::<u32>().ok()?),
                    Some((n, m)) => format!("[{}-{}]", n.parse::<u32>().ok()?, m.parse::<u32>().ok()?),
                };
                out.push_str(&jump);
                out.push(' ');
                i = end + 1;
            }
            b'(' => {
                depth += 1;
                out.push_str("( ");
                i += 1;
            }
            b'|' if depth > 0 => {
                out.push_str("| ");
                i += 1;
            }
            b')' if depth > 0 => {
                depth -= 1;
                out.push_str(") ");
                i += 1;
            }
            _ => return None, // negations (!), anchors (B)/(L), … are not supported
        }
    }
    // YARA needs a few fixed bytes to build an efficient atom
    (depth == 0 && bytes >= 4 && !out.starts_with('[') && !out.trim_end().ends_with(']')).then(|| out.trim_end().to_owned())
}

/// Logical expression (`0&1|(2&3)`, `0>2`) → YARA condition.
fn expr_to_yara(expr: &str, n: usize) -> Option<String> {
    let b = expr.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'0'..=b'9' => {
                let start = i;
                while i < b.len() && b[i].is_ascii_digit() {
                    i += 1;
                }
                let idx: usize = expr[start..i].parse().ok()?;
                if idx >= n {
                    return None;
                }
                // optional count: 0>2, 0=1, 0<3 (but not distinct-counts like 0>2,1)
                if i < b.len() && matches!(b[i], b'>' | b'=' | b'<') {
                    let op = match b[i] {
                        b'>' => ">",
                        b'<' => "<",
                        _ => "==",
                    };
                    i += 1;
                    let ns = i;
                    while i < b.len() && b[i].is_ascii_digit() {
                        i += 1;
                    }
                    let num: u32 = expr[ns..i].parse().ok()?;
                    if i < b.len() && b[i] == b',' {
                        return None;
                    }
                    write!(out, "#s{idx} {op} {num}").ok()?;
                } else {
                    write!(out, "$s{idx}").ok()?;
                }
            }
            b'&' => {
                out.push_str(" and ");
                i += 1;
            }
            b'|' => {
                out.push_str(" or ");
                i += 1;
            }
            b'(' => {
                out.push('(');
                i += 1;
            }
            b')' => {
                out.push(')');
                i += 1;
                // counts on groups ("(0|1)>2") are not supported
                if i < b.len() && matches!(b[i], b'>' | b'=' | b'<') {
                    return None;
                }
            }
            b' ' => i += 1,
            _ => return None,
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Translate all ClamAV pattern files in the feed folder (`*.ndb`, `*.ldb`, and
/// the ones inside `*.cvd`/`*.cld`) into one rule source, newest (daily) first.
pub fn rules_from_feeds(feeds: &Path, limit: usize) -> Option<RuleSource> {
    let mut files: Vec<_> = std::fs::read_dir(feeds).ok()?.flatten().map(|e| e.path()).collect();
    // daily before main: newer signatures are the most relevant ones
    files.sort_by_key(|p| {
        let n = p.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
        (!n.contains("daily"), n)
    });
    let mut t = Translator { limit, ..Default::default() };
    for p in files {
        if t.done() {
            break;
        }
        let name = p.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
        let Ok(f) = std::fs::File::open(&p) else { continue };
        if name.ends_with(".ndb") || name.ends_with(".ldb") {
            t.read(&name, BufReader::new(f));
        } else if name.ends_with(".cvd") || name.ends_with(".cld") {
            let _ = t.read_cvd(BufReader::new(f));
        }
    }
    (t.count > 0).then(|| RuleSource { origin: "ClamAV".into(), text: t.text, names: t.names })
}

#[derive(Default)]
struct Translator {
    text: String,
    names: HashMap<String, String>,
    count: usize,
    limit: usize,
}

impl Translator {
    fn done(&self) -> bool {
        self.count >= self.limit
    }

    fn read<R: BufRead>(&mut self, name: &str, r: R) {
        let ldb = name.ends_with(".ldb");
        for line in r.lines().map_while(Result::ok) {
            if self.done() {
                return;
            }
            if line.starts_with('#') || line.trim().is_empty() {
                continue;
            }
            let res = if ldb { ldb_to_yara(&line, self.count) } else { ndb_to_yara(&line, self.count) };
            if let Some((ident, display, rule)) = res {
                self.text.push_str(&rule);
                self.text.push('\n');
                self.names.insert(ident, display);
                self.count += 1;
            }
        }
    }

    fn read_cvd<R: BufRead>(&mut self, mut r: R) -> std::io::Result<()> {
        let mut header = [0u8; 512];
        r.read_exact(&mut header)?;
        if !header.starts_with(b"ClamAV-VDB:") {
            return Ok(());
        }
        let gz = r.fill_buf()?.starts_with(&[0x1f, 0x8b]);
        let reader: Box<dyn Read> = if gz { Box::new(flate2::bufread::GzDecoder::new(r)) } else { Box::new(r) };
        let mut ar = tar::Archive::new(reader);
        for entry in ar.entries()? {
            if self.done() {
                break;
            }
            let entry = entry?;
            let name = entry.path()?.to_string_lossy().to_ascii_lowercase();
            if name.ends_with(".ndb") || name.ends_with(".ldb") {
                self.read(&name, BufReader::new(entry));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::yara::YaraRules;

    fn compile(rules: &[(String, String, String)]) -> YaraRules {
        let text = rules.iter().map(|r| r.2.clone()).collect::<Vec<_>>().join("\n");
        let names = rules.iter().map(|r| (r.0.clone(), r.1.clone())).collect();
        YaraRules::compile(&[RuleSource { origin: "t".into(), text, names }]).expect("compiles")
    }

    #[test]
    fn hex_translation() {
        assert_eq!(hex_to_yara("4d5a??0090").as_deref(), Some("4D 5A ?? 00 90"));
        assert_eq!(hex_to_yara("41424344*45464748{2-4}4949(4a|4b)4c").as_deref(),
            Some("41 42 43 44 [-] 45 46 47 48 [2-4] 49 49 ( 4A | 4B ) 4C"));
        assert_eq!(hex_to_yara("41424344{-3}45").as_deref(), Some("41 42 43 44 [0-3] 45"));
        assert!(hex_to_yara("41!(42)43").is_none(), "negation unsupported");
        assert!(hex_to_yara("4142").is_none(), "too short");
    }

    #[test]
    fn ndb_rules_match() {
        let r = vec![
            ndb_to_yara("Test.Any-1:0:*:6576696c2d70617474*65726e", 0).unwrap(),
            ndb_to_yara("Test.PE-2:1:EP+0:6a006a00e8", 1).unwrap(),
            ndb_to_yara("Test.Eof-3:0:EOF-4:deadbeef", 2).unwrap(),
            ndb_to_yara("Test.Abs-4:0:2:41424344", 3).unwrap(),
        ];
        assert!(ndb_to_yara("Html.X:3:*:414243444546", 4).is_none(), "normalized target");
        let y = compile(&r);
        assert_eq!(y.scan(b"...evil-patt xx ern..."), ["Test.Any-1"]);
        assert_eq!(y.scan(b"xxxx\xde\xad\xbe\xef"), ["Test.Eof-3"]);
        assert_eq!(y.scan(b"__ABCD__"), ["Test.Abs-4"]);
        assert!(y.scan(b"ABCD____").is_empty());
    }

    #[test]
    fn ldb_rules_match() {
        let r = ldb_to_yara("Test.Logic-1;Engine:51-255,Target:0;0&(1|2);41414141;42424242;43434343", 0).unwrap();
        let c = ldb_to_yara("Test.Count-2;Engine:51-255,Target:0;0>1;5a5a5a5a", 1).unwrap();
        assert!(ldb_to_yara("X;Target:0;0;0/regex/i", 2).is_none(), "pcre unsupported");
        assert!(ldb_to_yara("X;Target:0;(0|1)>1;41414141;42424242", 2).is_none(), "group count unsupported");
        let y = compile(&[r, c]);
        assert_eq!(y.scan(b"AAAA CCCC"), ["Test.Logic-1"]);
        assert!(y.scan(b"AAAA").is_empty());
        assert_eq!(y.scan(b"ZZZZ ZZZZ"), ["Test.Count-2"]);
        assert!(y.scan(b"ZZZZ").is_empty());
    }

    #[test]
    fn feed_folder_and_limit() {
        let d = tempfile::tempdir().unwrap();
        let mut ndb = String::new();
        for i in 0..50 {
            writeln!(ndb, "Sig.{i}:0:*:{}", hex(&format!("marker-{i:04}"))).unwrap();
        }
        std::fs::write(d.path().join("main.ndb"), &ndb).unwrap();
        std::fs::write(d.path().join("daily.ldb"), "Daily.1;Engine:51-255,Target:0;0;6461696c792d6d61726b6572\n").unwrap();
        let src = rules_from_feeds(d.path(), 10).unwrap();
        assert_eq!(src.names.len(), 10);
        assert!(src.names.values().any(|n| n == "Daily.1"), "daily signatures come first");
    }

    fn hex(s: &str) -> String {
        s.bytes().map(|b| format!("{b:02x}")).collect()
    }
}
