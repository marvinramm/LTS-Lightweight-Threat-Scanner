//! Lightweight heuristics that need no additional file reads.
//!
//! They detect common file-name masquerading tricks. Hits are reported as
//! "suspicious", not as confirmed malware.

use std::path::Path;

/// A heuristic hit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeuristicHit {
    pub name: &'static str,
    pub reason: &'static str,
}

const EXEC_EXT: &[&str] = &[
    "exe", "scr", "com", "pif", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "ps1", "msi", "lnk", "cpl",
    "jar",
];

const DOC_EXT: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "jpg", "jpeg", "png", "gif", "bmp", "mp3", "mp4",
    "avi", "mov", "zip", "rar", "7z", "csv", "odt", "html", "htm",
];

/// Checks the file name only.
pub fn check_name(path: &Path) -> Option<HeuristicHit> {
    let name = path.file_name()?.to_string_lossy();

    // Unicode control characters that reverse the displayed extension
    // ("invoice\u{202E}fdp.exe" is displayed as "invoiceexe.pdf").
    if name.chars().any(|c| matches!(c, '\u{202E}' | '\u{202D}' | '\u{2066}' | '\u{2067}' | '\u{2068}')) {
        return Some(HeuristicHit {
            name: "Heuristic.Masquerade.RTLO",
            reason: "File name contains Unicode control characters that disguise the visible extension",
        });
    }

    // Double extension: "Invoice.pdf.exe", also with whitespace padding
    let lower = name.to_lowercase();
    let mut parts = lower.rsplitn(3, '.');
    let last = parts.next()?;
    let second = parts.next()?.trim_end();
    parts.next()?; // there must be a real name part in front
    if EXEC_EXT.contains(&last) && DOC_EXT.contains(&second) {
        return Some(HeuristicHit {
            name: "Heuristic.Masquerade.DoubleExtension",
            reason: "Executable disguised as a document using a double file extension",
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hit(n: &str) -> Option<&'static str> {
        check_name(Path::new(n)).map(|h| h.name)
    }

    #[test]
    fn detects_tricks() {
        assert_eq!(hit("Rechnung.pdf.exe"), Some("Heuristic.Masquerade.DoubleExtension"));
        assert_eq!(hit("Foto.JPG      .scr"), Some("Heuristic.Masquerade.DoubleExtension"));
        assert_eq!(hit("rechnung\u{202E}fdp.exe"), Some("Heuristic.Masquerade.RTLO"));
    }

    #[test]
    fn ignores_normal_files() {
        assert_eq!(hit("setup.exe"), None);
        assert_eq!(hit("archive.tar.gz"), None);
        assert_eq!(hit("report.final.pdf"), None);
        assert_eq!(hit("pdf.exe"), None);
        assert_eq!(hit("node.js"), None);
    }
}
