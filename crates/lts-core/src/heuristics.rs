//! Leichtgewichtige Heuristiken, die ohne zusätzliche Datei-Lesezugriffe auskommen.
//!
//! Sie erkennen typische Tarntricks bei Dateinamen. Treffer werden als
//! „verdächtig“ gemeldet – nicht als sichere Malware.

use std::path::Path;

/// Treffer einer Heuristik.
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

/// Prüft nur den Dateinamen.
pub fn check_name(path: &Path) -> Option<HeuristicHit> {
    let name = path.file_name()?.to_string_lossy();

    // Unicode-Steuerzeichen, mit denen sich die angezeigte Endung umdrehen lässt
    // („rechnung\u{202E}fdp.exe“ wird als „rechnungexe.pdf“ angezeigt).
    if name.chars().any(|c| matches!(c, '\u{202E}' | '\u{202D}' | '\u{2066}' | '\u{2067}' | '\u{2068}')) {
        return Some(HeuristicHit {
            name: "Heuristik.Tarnung.RTLO",
            reason: "Dateiname enthält Unicode-Steuerzeichen, die die sichtbare Dateiendung verfälschen",
        });
    }

    // Doppelte Endung: „Rechnung.pdf.exe“, auch mit Leerzeichen-Polster
    let lower = name.to_lowercase();
    let mut parts = lower.rsplitn(3, '.');
    let last = parts.next()?;
    let second = parts.next()?.trim_end();
    parts.next()?; // es muss einen echten Namensteil davor geben
    if EXEC_EXT.contains(&last) && DOC_EXT.contains(&second) {
        return Some(HeuristicHit {
            name: "Heuristik.Tarnung.DoppelteEndung",
            reason: "Ausführbare Datei tarnt sich mit doppelter Dateiendung als Dokument",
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
        assert_eq!(hit("Rechnung.pdf.exe"), Some("Heuristik.Tarnung.DoppelteEndung"));
        assert_eq!(hit("Foto.JPG      .scr"), Some("Heuristik.Tarnung.DoppelteEndung"));
        assert_eq!(hit("rechnung\u{202E}fdp.exe"), Some("Heuristik.Tarnung.RTLO"));
    }

    #[test]
    fn ignores_normal_files() {
        assert_eq!(hit("setup.exe"), None);
        assert_eq!(hit("archiv.tar.gz"), None);
        assert_eq!(hit("bericht.final.pdf"), None);
        assert_eq!(hit("pdf.exe"), None);
        assert_eq!(hit("node.js"), None);
    }
}
