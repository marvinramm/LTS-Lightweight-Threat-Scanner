//! Importers for signature sources.
//!
//! Supported:
//! - plain hash lists (`.txt`, `.sha256`, `.md5`, `.lst`), e.g. MalwareBazaar exports
//! - MalwareBazaar CSV dumps (`.csv`) – including the malware family name
//! - ClamAV hash signatures (`.hdb`/`.hdu` = MD5, `.hsb`/`.hsu` = SHA-256)
//! - complete ClamAV databases (`.cvd`/`.cld`)
//! - ZIP archives containing any of the above

use crate::db::DbBuilder;
use crate::util::parse_hex;
use serde::Serialize;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Seek};
use std::path::Path;

#[derive(Debug, Clone, Default, Serialize)]
pub struct ImportStats {
    pub source: String,
    pub sha256: u64,
    pub md5: u64,
    pub skipped_lines: u64,
}

impl ImportStats {
    fn add(&mut self, other: &ImportStats) {
        self.sha256 += other.sha256;
        self.md5 += other.md5;
        self.skipped_lines += other.skipped_lines;
    }
}

/// Supported file extensions.
pub fn is_supported(path: &Path) -> bool {
    matches!(ext_of(&path.to_string_lossy()).as_str(),
        "txt" | "sha256" | "md5" | "lst" | "csv" | "hdb" | "hdu" | "hsb" | "hsu" | "cvd" | "cld" | "zip")
}

fn ext_of(name: &str) -> String {
    name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default()
}

/// Import a file based on its extension.
pub fn import_file(path: &Path, b: &mut DbBuilder) -> io::Result<ImportStats> {
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let file = File::open(path)?;
    // Archives on disk are read with random access instead of being buffered in RAM
    let mut stats = if ext_of(&name.to_ascii_lowercase()) == "zip" {
        import_zip_archive(BufReader::with_capacity(1 << 16, file), b)?
    } else {
        import_reader(&name, BufReader::with_capacity(1 << 16, file), b)?
    };
    stats.source = name;
    Ok(stats)
}

/// Import data from a reader; `name` determines the format.
pub fn import_reader<R: Read>(name: &str, reader: R, b: &mut DbBuilder) -> io::Result<ImportStats> {
    let lower = name.to_ascii_lowercase();
    let family = default_family(&lower);
    match ext_of(&lower).as_str() {
        "hdb" | "hdu" => import_clamav_hashes(BufReader::new(reader), b, HashKind::Md5),
        "hsb" | "hsu" => import_clamav_hashes(BufReader::new(reader), b, HashKind::Sha256),
        "cvd" | "cld" => import_cvd(reader, b),
        "csv" => import_bazaar_csv(BufReader::new(reader), b),
        "zip" => import_zip(reader, b),
        _ => import_hash_list(BufReader::new(reader), b, family),
    }
}

fn default_family(lower_name: &str) -> &'static str {
    // names used by the abuse.ch exports (old and v2 API)
    if ["bazaar", "full_sha256", "sha256_full", "sha256_recent", "recent"].iter().any(|n| lower_name.contains(n)) {
        "Malware (MalwareBazaar)"
    } else {
        "Malware (hash list)"
    }
}

#[derive(Clone, Copy)]
enum HashKind {
    Md5,
    Sha256,
}

/// One hash per line; comments (`#`) and extra columns are ignored.
pub fn import_hash_list<R: BufRead>(mut r: R, b: &mut DbBuilder, family: &str) -> io::Result<ImportStats> {
    let id = b.intern(family);
    let mut st = ImportStats::default();
    let mut line = String::new();
    loop {
        line.clear();
        if r.read_line(&mut line)? == 0 {
            break;
        }
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let tok = t
            .split(|c: char| c.is_whitespace() || c == ',' || c == ';' || c == ':')
            .next()
            .unwrap_or("")
            .trim_matches('"');
        match tok.len() {
            64 => match parse_hex::<32>(tok) {
                Some(h) => {
                    b.add_sha256(h, id);
                    st.sha256 += 1
                }
                None => st.skipped_lines += 1,
            },
            32 => match parse_hex::<16>(tok) {
                Some(h) => {
                    b.add_md5(h, id);
                    st.md5 += 1
                }
                None => st.skipped_lines += 1,
            },
            _ => st.skipped_lines += 1,
        }
    }
    Ok(st)
}

/// Split one CSV line (double quotes, `""` escapes) into fields.
fn csv_fields(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            '"' => quoted = !quoted,
            ',' if !quoted => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out.into_iter().map(|f| f.trim().to_owned()).collect()
}

/// MalwareBazaar CSV dump:
/// `first_seen_utc, sha256_hash, md5_hash, sha1_hash, reporter, file_name,
///  file_type_guess, mime_type, signature, …` – the `signature` column holds the
/// malware family (e.g. "AgentTesla"), which becomes the detection name.
pub fn import_bazaar_csv<R: BufRead>(mut r: R, b: &mut DbBuilder) -> io::Result<ImportStats> {
    let generic = b.intern("Malware (MalwareBazaar)");
    let mut st = ImportStats::default();
    let mut line = String::new();
    loop {
        line.clear();
        if r.read_line(&mut line)? == 0 {
            break;
        }
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let f = csv_fields(t);
        let Some(hash) = f.iter().find_map(|x| (x.len() == 64).then(|| parse_hex::<32>(x)).flatten()) else {
            st.skipped_lines += 1;
            continue;
        };
        let id = match f.get(8).map(String::as_str) {
            Some(sig) if !sig.is_empty() && !sig.eq_ignore_ascii_case("n/a") && sig.len() <= 80 => {
                b.intern(&format!("{sig} (MalwareBazaar)"))
            }
            _ => generic,
        };
        b.add_sha256(hash, id);
        st.sha256 += 1;
    }
    Ok(st)
}

/// ClamAV: `HASH:SIZE:NAME[:FLEVEL...]`
fn import_clamav_hashes<R: BufRead>(mut r: R, b: &mut DbBuilder, kind: HashKind) -> io::Result<ImportStats> {
    let mut st = ImportStats::default();
    let mut line = String::new();
    loop {
        line.clear();
        if r.read_line(&mut line)? == 0 {
            break;
        }
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let mut parts = t.splitn(4, ':');
        let (Some(hash), Some(_size), Some(name)) = (parts.next(), parts.next(), parts.next()) else {
            st.skipped_lines += 1;
            continue;
        };
        match (kind, hash.len()) {
            (HashKind::Md5, 32) => {
                if let Some(h) = parse_hex::<16>(hash) {
                    let id = b.intern(name);
                    b.add_md5(h, id);
                    st.md5 += 1;
                    continue;
                }
            }
            (HashKind::Sha256, 64) => {
                if let Some(h) = parse_hex::<32>(hash) {
                    let id = b.intern(name);
                    b.add_sha256(h, id);
                    st.sha256 += 1;
                    continue;
                }
            }
            _ => {}
        }
        // e.g. SHA-1 entries in .hsb – deliberately not supported
        st.skipped_lines += 1;
    }
    Ok(st)
}

/// ClamAV CVD: 512-byte text header followed by a (gzip-compressed) tar archive.
fn import_cvd<R: Read>(mut r: R, b: &mut DbBuilder) -> io::Result<ImportStats> {
    let mut header = [0u8; 512];
    r.read_exact(&mut header)?;
    if !header.starts_with(b"ClamAV-VDB:") {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "not a ClamAV CVD header"));
    }
    let mut r = BufReader::with_capacity(1 << 16, r);
    let gz = r.fill_buf()?.starts_with(&[0x1f, 0x8b]);
    if gz {
        import_tar(flate2::bufread::GzDecoder::new(r), b)
    } else {
        import_tar(r, b)
    }
}

fn import_tar<R: Read>(r: R, b: &mut DbBuilder) -> io::Result<ImportStats> {
    let mut total = ImportStats::default();
    let mut ar = tar::Archive::new(r);
    for entry in ar.entries()? {
        let entry = entry?;
        let name = entry.path()?.to_string_lossy().into_owned();
        let st = match ext_of(&name).as_str() {
            "hdb" | "hdu" => import_clamav_hashes(BufReader::new(entry), b, HashKind::Md5)?,
            "hsb" | "hsu" => import_clamav_hashes(BufReader::new(entry), b, HashKind::Sha256)?,
            _ => continue, // pattern/bytecode signatures are not supported (yet)
        };
        total.add(&st);
    }
    Ok(total)
}

fn import_zip<R: Read>(mut r: R, b: &mut DbBuilder) -> io::Result<ImportStats> {
    // ZIP needs random access; nested archives (rare) are buffered.
    let mut data = Vec::new();
    r.read_to_end(&mut data)?;
    import_zip_archive(io::Cursor::new(data), b)
}

fn import_zip_archive<R: Read + Seek>(r: R, b: &mut DbBuilder) -> io::Result<ImportStats> {
    let mut ar = zip::ZipArchive::new(r).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut total = ImportStats::default();
    for i in 0..ar.len() {
        let f = ar.by_index(i).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if f.is_dir() {
            continue;
        }
        let name = f.name().to_owned();
        if ext_of(&name) == "zip" {
            continue; // no nested archives (zip bomb protection)
        }
        let st = import_reader(&name, f, b)?;
        total.add(&st);
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::SignatureDb;
    use std::io::Write;

    const SHA_A: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
    const MD5_A: &str = "0123456789abcdef0123456789abcdef";

    fn build(b: DbBuilder) -> (tempfile::TempDir, SignatureDb) {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("x.ltsdb");
        b.write(&p, 0).unwrap();
        let db = SignatureDb::open(&p).unwrap();
        (d, db)
    }

    #[test]
    fn hash_list_bazaar_style() {
        let text = format!("################\n# MalwareBazaar\n{SHA_A}\n\n{}\nbroken\n", MD5_A.to_uppercase());
        let mut b = DbBuilder::new();
        let st = import_reader("recent_sha256.txt", text.as_bytes(), &mut b).unwrap();
        assert_eq!((st.sha256, st.md5, st.skipped_lines), (1, 1, 1));
        let (_d, db) = build(b);
        assert_eq!(db.lookup_sha256(&parse_hex(SHA_A).unwrap()), Some("Malware (MalwareBazaar)"));
    }

    #[test]
    fn bazaar_csv_with_family_names() {
        let csv = format!(
            "################\n# \"first_seen_utc\",\"sha256_hash\",\"md5_hash\"\n\
             \"2026-11-01 10:00:00\", \"{SHA_A}\", \"{MD5_A}\", \"x\", \"rep\", \"a, b.exe\", \"exe\", \"application/x-dosexec\", \"AgentTesla\", \"n/a\"\n\
             \"2026-11-01 10:00:00\", \"{}\", \"{MD5_A}\", \"x\", \"rep\", \"c.exe\", \"exe\", \"x\", \"n/a\", \"n/a\"\n",
            "cd".repeat(32)
        );
        let mut b = DbBuilder::new();
        let st = import_reader("full.csv", csv.as_bytes(), &mut b).unwrap();
        assert_eq!((st.sha256, st.md5), (2, 0));
        let (_d, db) = build(b);
        assert_eq!(db.lookup_sha256(&parse_hex(SHA_A).unwrap()), Some("AgentTesla (MalwareBazaar)"));
        assert_eq!(db.lookup_sha256(&[0xcd; 32]), Some("Malware (MalwareBazaar)"));
    }

    #[test]
    fn v2_full_dump_is_labelled_malwarebazaar() {
        assert_eq!(default_family("sha256_full.txt"), "Malware (MalwareBazaar)");
        assert_eq!(default_family("my_list.txt"), "Malware (hash list)");
    }

    #[test]
    fn csv_quoting() {
        assert_eq!(csv_fields(r#""a,b", "c""d" ,e"#), ["a,b", "c\"d", "e"]);
    }

    #[test]
    fn clamav_hdb_hsb() {
        let mut b = DbBuilder::new();
        let hdb = format!("{MD5_A}:68:Win.Test.EICAR_HDB-1:73\n");
        let hsb = format!("{SHA_A}:*:Win.Trojan.Agent-123\n{}:1:Sha1.Ignored\n", "ab".repeat(20));
        import_reader("main.hdb", hdb.as_bytes(), &mut b).unwrap();
        let st = import_reader("main.hsb", hsb.as_bytes(), &mut b).unwrap();
        assert_eq!(st.skipped_lines, 1);
        let (_d, db) = build(b);
        assert_eq!(db.lookup_md5(&parse_hex(MD5_A).unwrap()), Some("Win.Test.EICAR_HDB-1"));
        assert_eq!(db.lookup_sha256(&parse_hex(SHA_A).unwrap()), Some("Win.Trojan.Agent-123"));
    }

    #[test]
    fn clamav_cvd_gz_tar() {
        // build a CVD: 512-byte header + tar.gz with a .hsb and an ignored .ndb
        let mut tar_buf = Vec::new();
        {
            let mut t = tar::Builder::new(&mut tar_buf);
            for (name, body) in [("daily.hsb", format!("{SHA_A}:10:Cvd.Test-1\n")), ("daily.ndb", "Pattern:0:*:deadbeef\n".into())] {
                let mut h = tar::Header::new_gnu();
                h.set_size(body.len() as u64);
                h.set_mode(0o644);
                h.set_cksum();
                t.append_data(&mut h, name, body.as_bytes()).unwrap();
            }
            t.finish().unwrap();
        }
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&tar_buf).unwrap();
        let mut cvd = b"ClamAV-VDB:test".to_vec();
        cvd.resize(512, b' ');
        cvd.extend(gz.finish().unwrap());

        let mut b = DbBuilder::new();
        let st = import_reader("daily.cvd", &cvd[..], &mut b).unwrap();
        assert_eq!(st.sha256, 1);
        let (_d, db) = build(b);
        assert_eq!(db.lookup_sha256(&parse_hex(SHA_A).unwrap()), Some("Cvd.Test-1"));
    }

    #[test]
    fn zip_container() {
        let mut buf = io::Cursor::new(Vec::new());
        {
            let mut z = zip::ZipWriter::new(&mut buf);
            z.start_file("full_sha256.txt", zip::write::SimpleFileOptions::default()).unwrap();
            writeln!(z, "{SHA_A}").unwrap();
            z.finish().unwrap();
        }
        let mut b = DbBuilder::new();
        let st = import_reader("full_sha256.zip", &buf.into_inner()[..], &mut b).unwrap();
        assert_eq!(st.sha256, 1);
    }
}
