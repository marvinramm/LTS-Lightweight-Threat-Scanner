//! Matches installed software against known vulnerabilities (`rules/software.json`).

use super::{Finding, Severity, Status};
use crate::lang::Lang;
use crate::tr;
use serde::Deserialize;
use std::cmp::Ordering;

#[derive(Debug, Clone)]
pub struct InstalledSoftware {
    pub name: String,
    pub version: String,
    pub publisher: String,
}

#[derive(Debug, Deserialize)]
struct RuleFile {
    rules: Vec<Rule>,
}

#[derive(Debug, Deserialize)]
struct Rule {
    id: String,
    #[serde(rename = "match")]
    pattern: String,
    fixed_in: Option<String>,
    severity: Severity,
    title: String,
    title_de: String,
    cve: Vec<String>,
    remediation: String,
    remediation_de: String,
}

const RULES_JSON: &str = include_str!("../../rules/software.json");

/// Compare version strings such as "7.01.0" or "24.08 (x64)" numerically.
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    let parse = |s: &str| -> Vec<u64> {
        s.split(|c: char| !c.is_ascii_digit()).filter(|p| !p.is_empty()).take(4).filter_map(|p| p.parse().ok()).collect()
    };
    let (mut va, mut vb) = (parse(a), parse(b));
    let n = va.len().max(vb.len());
    va.resize(n, 0);
    vb.resize(n, 0);
    va.cmp(&vb)
}

/// Check installed software against the rules.
pub fn evaluate(l: Lang, installed: &[InstalledSoftware]) -> Vec<Finding> {
    let rules: RuleFile = match serde_json::from_str(RULES_JSON) {
        Ok(r) => r,
        Err(_) => return Vec::new(),
    };
    let mut out = Vec::new();
    for sw in installed {
        let lname = sw.name.to_lowercase();
        for r in &rules.rules {
            if !lname.contains(&r.pattern) {
                continue;
            }
            let version = if sw.version.is_empty() { version_from_name(&sw.name) } else { sw.version.clone() };
            let vulnerable = match &r.fixed_in {
                None => true,
                Some(fixed) => !version.is_empty() && compare_versions(&version, fixed) == Ordering::Less,
            };
            if !vulnerable {
                continue;
            }
            let cves = if r.cve.is_empty() { String::new() } else { format!(" ({})", r.cve.join(", ")) };
            let detail = match &r.fixed_in {
                Some(f) => tr!(l,
                    format!("Installed: {} {} – fixed in version {f}{cves}", sw.name, version),
                    format!("Installiert: {} {} – sicher ab Version {f}{cves}", sw.name, version)),
                None => tr!(l, format!("Installed: {} {}{cves}", sw.name, version), format!("Installiert: {} {}{cves}", sw.name, version)),
            };
            out.push(
                Finding::new(&format!("sw-{}", r.id), "Software", tr!(l, &r.title, &r.title_de), Status::Fail, r.severity, detail)
                    .fix(tr!(l, r.remediation.clone(), r.remediation_de.clone())),
            );
        }
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out.dedup_by(|a, b| a.id == b.id);
    out
}

fn version_from_name(name: &str) -> String {
    name.split_whitespace()
        .find(|t| t.chars().next().is_some_and(|c| c.is_ascii_digit()) && t.contains('.'))
        .unwrap_or("")
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sw(name: &str, version: &str) -> InstalledSoftware {
        InstalledSoftware { name: name.into(), version: version.into(), publisher: String::new() }
    }

    #[test]
    fn versions() {
        assert_eq!(compare_versions("7.01.0", "7.13"), Ordering::Less);
        assert_eq!(compare_versions("7.13.0", "7.13"), Ordering::Equal);
        assert_eq!(compare_versions("24.09", "25.00"), Ordering::Less);
        assert_eq!(compare_versions("0.81.0.0", "0.81"), Ordering::Equal);
        assert_eq!(compare_versions("10.0", "9.99"), Ordering::Greater);
    }

    #[test]
    fn rules_parse_and_match() {
        let f = evaluate(Lang::En, &[
            sw("WinRAR 7.01 (64-bit)", "7.01.0"),
            sw("7-Zip 25.01 (x64)", "25.01"),
            sw("PuTTY release 0.80 (64-bit)", ""),
            sw("Adobe Flash Player 32 NPAPI", "32.0.0.465"),
            sw("Mozilla Firefox", "140.0"),
        ]);
        let ids: Vec<_> = f.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(ids, ["sw-flash-eol", "sw-putty-cve-2024-31497", "sw-winrar-cve-2025-8088"]);
        let de = evaluate(Lang::De, &[sw("WinRAR 7.01 (64-bit)", "7.01.0")]);
        assert!(de[0].detail.starts_with("Installiert:"));
    }
}
