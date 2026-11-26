//! CISA "Known Exploited Vulnerabilities" (KEV): vulnerabilities that are being
//! exploited in the wild right now. Installed programs are matched by vendor and
//! product name. KEV has no version ranges, so a match means "a recent, actively
//! exploited vulnerability exists for this product – make sure it is up to date".

use super::software::InstalledSoftware;
use super::{Finding, Severity, Status};
use crate::lang::Lang;
use crate::tr;
use serde::Deserialize;
use std::path::Path;

/// Only vulnerabilities added within this many days are reported.
const RECENT_DAYS: i64 = 365;

#[derive(Deserialize)]
struct KevFile {
    vulnerabilities: Vec<KevEntry>,
}

#[derive(Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct KevEntry {
    #[serde(rename = "cveID")]
    pub cve_id: String,
    pub vendor_project: String,
    pub product: String,
    pub vulnerability_name: String,
    pub date_added: String,
    #[serde(default)]
    pub known_ransomware_campaign_use: String,
}

pub fn load(path: &Path) -> Vec<KevEntry> {
    std::fs::read(path).ok().and_then(|b| serde_json::from_slice::<KevFile>(&b).ok()).map(|f| f.vulnerabilities).unwrap_or_default()
}

fn norm(s: &str) -> String {
    let s: String = s.to_lowercase().chars().map(|c| if c.is_alphanumeric() { c } else { ' ' }).collect();
    format!(" {} ", s.split_whitespace().collect::<Vec<_>>().join(" "))
}

/// Days since 1970 for a `YYYY-MM-DD` date (civil calendar, no time zones).
fn days(date: &str) -> Option<i64> {
    let mut it = date.split('-').map(|x| x.parse::<i64>().ok());
    let (y, m, d) = (it.next()??, it.next()??, it.next()??);
    let (y, m) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * m + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

/// Does a KEV entry concern this installed program?
pub fn matches(e: &KevEntry, sw: &InstalledSoftware) -> bool {
    let name = norm(&sw.name);
    let publisher = norm(&sw.publisher);
    let vendor = norm(&e.vendor_project);
    let vendor_ok = name.contains(&vendor) || publisher.contains(&vendor);
    let product = e.product.to_lowercase();
    // Chromium flaws affect every Chromium-based browser
    if product.contains("chromium") {
        return ["google chrome", "microsoft edge", "brave", "opera", "vivaldi", "chromium"].iter().any(|b| name.contains(&format!(" {b} ")));
    }
    if !vendor_ok {
        return false;
    }
    // "Acrobat and Reader", "Exchange Server/Outlook" → alternatives
    product
        .split([',', '/'])
        .flat_map(|p| p.split(" and "))
        .map(norm)
        .filter(|p| p.trim().len() >= 4)
        .any(|p| name.contains(&p))
}

pub fn evaluate(l: Lang, kev: &[KevEntry], installed: &[InstalledSoftware], today_days: i64) -> Option<Finding> {
    if kev.is_empty() {
        return None;
    }
    let recent: Vec<&KevEntry> = kev.iter().filter(|e| days(&e.date_added).is_some_and(|d| today_days - d <= RECENT_DAYS)).collect();
    let mut lines = Vec::new();
    let mut ransomware = false;
    for sw in installed {
        let hits: Vec<&&KevEntry> = recent.iter().filter(|e| matches(e, sw)).collect();
        if hits.is_empty() {
            continue;
        }
        ransomware |= hits.iter().any(|e| e.known_ransomware_campaign_use.eq_ignore_ascii_case("known"));
        let cves: Vec<&str> = hits.iter().take(4).map(|e| e.cve_id.as_str()).collect();
        let more = if hits.len() > 4 { format!(" +{}", hits.len() - 4) } else { String::new() };
        let ver = if sw.version.is_empty() { String::new() } else { format!(" {}", sw.version) };
        lines.push(format!("{}{ver}: {}{more}", sw.name, cves.join(", ")));
    }
    let cat = "Software";
    if lines.is_empty() {
        return Some(Finding::new("kev", cat, tr!(l, "No installed software on the exploited-vulnerabilities list", "Keine installierte Software auf der Liste aktiv ausgenutzter Lücken"),
            Status::Pass, Severity::High,
            tr!(l, format!("Checked against {} vulnerabilities that CISA added in the last 12 months.", recent.len()),
                   format!("Abgeglichen mit {} Schwachstellen, die die CISA in den letzten 12 Monaten aufgenommen hat.", recent.len()))));
    }
    lines.sort();
    lines.dedup();
    let shown = lines.iter().take(10).cloned().collect::<Vec<_>>().join("\n");
    let ransom = if ransomware { tr!(l, "\nSome of them are used in ransomware campaigns.", "\nEinige davon werden in Ransomware-Kampagnen genutzt.") } else { "" };
    Some(
        Finding::new("kev", cat, tr!(l, "Software with actively exploited vulnerabilities", "Software mit aktiv ausgenutzten Schwachstellen"), Status::Warn, Severity::High,
            tr!(l,
                format!("CISA lists recently exploited vulnerabilities for these programs:\n{shown}{ransom}"),
                format!("Die CISA führt aktuell ausgenutzte Schwachstellen für diese Programme:\n{shown}{ransom}")))
        .fix(tr!(l, "Update these programs to the latest version (Help → Check for updates, or `winget upgrade --all`). The list contains no version ranges, so an up-to-date program can still appear here.",
                    "Diese Programme auf die neueste Version aktualisieren (Hilfe → Nach Updates suchen oder `winget upgrade --all`). Die Liste enthält keine Versionsbereiche – auch ein aktuelles Programm kann hier erscheinen.")),
    )
}

pub fn today_days() -> i64 {
    (crate::util::now_unix() / 86_400) as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(vendor: &str, product: &str, date: &str) -> KevEntry {
        KevEntry {
            cve_id: format!("CVE-{product}"),
            vendor_project: vendor.into(),
            product: product.into(),
            vulnerability_name: "x".into(),
            date_added: date.into(),
            known_ransomware_campaign_use: "Unknown".into(),
        }
    }
    fn sw(name: &str, publisher: &str) -> InstalledSoftware {
        InstalledSoftware { name: name.into(), version: "1.0".into(), publisher: publisher.into() }
    }

    #[test]
    fn matching() {
        assert!(!matches(&e("RARLAB", "WinRAR", "2026-01-01"), &sw("WinRAR 7.01 (64-bit)", "win.rar GmbH")), "vendor must match");
        assert!(matches(&e("win.rar", "WinRAR", "2026-01-01"), &sw("WinRAR 7.01 (64-bit)", "win.rar GmbH")));
        assert!(matches(&e("Adobe", "Acrobat and Reader", "2026-01-01"), &sw("Adobe Acrobat (64-bit)", "Adobe")));
        assert!(matches(&e("Google", "Chromium V8", "2026-01-01"), &sw("Microsoft Edge", "Microsoft Corporation")));
        assert!(!matches(&e("Microsoft", "Windows", "2026-01-01"), &sw("Microsoft Visual C++ 2015 Redistributable", "Microsoft Corporation")));
        assert!(!matches(&e("Apache", "HTTP Server", "2026-01-01"), &sw("Apache OpenOffice", "Apache Software Foundation")));
    }

    #[test]
    fn evaluation_and_dates() {
        assert_eq!(days("1970-01-02"), Some(1));
        assert_eq!(days("2026-11-26").unwrap() - days("2025-11-26").unwrap(), 365);
        let kev = vec![e("7-Zip", "7-Zip", "2026-09-01"), e("7-Zip", "7-Zip Old", "2020-01-01")];
        let today = days("2026-11-26").unwrap();
        let f = evaluate(Lang::En, &kev, &[sw("7-Zip 24.08 (x64)", "Igor Pavlov")], today).unwrap();
        assert_eq!(f.status, Status::Warn);
        assert!(f.detail.contains("CVE-7-Zip") && !f.detail.contains("Old"));
        let ok = evaluate(Lang::En, &kev, &[sw("Notepad++", "Notepad++ Team")], today).unwrap();
        assert_eq!(ok.status, Status::Pass);
        assert!(evaluate(Lang::En, &[], &[], today).is_none());
    }
}
