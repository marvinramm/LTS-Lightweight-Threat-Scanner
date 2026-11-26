//! Webhook notifications for unattended servers (ntfy, Gotify, Discord, Slack, generic JSON).

use clap::ValueEnum;
use lts_core::{DetectionKind, ScanSummary};
use std::time::Duration;

#[derive(Clone, Copy, Debug, ValueEnum, PartialEq, Eq)]
pub enum Format {
    /// JSON with title, message, host and the full scan summary
    Generic,
    /// ntfy.sh / self-hosted ntfy topic URL
    Ntfy,
    /// Gotify: `https://gotify.example/message?token=…`
    Gotify,
    /// Discord webhook URL
    Discord,
    /// Slack (or Mattermost) incoming webhook URL
    Slack,
}

#[derive(Clone, Copy, Debug, ValueEnum, PartialEq, Eq)]
pub enum When {
    /// Only if something was found (or the scan failed)
    Detections,
    /// After every scan
    Always,
}

pub fn hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .or_else(|| std::fs::read_to_string("/proc/sys/kernel/hostname").ok())
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown-host".into())
}

/// Human-readable title + message for a scan result.
pub fn describe(s: &ScanSummary) -> (String, String, bool) {
    let host = hostname();
    let malware: Vec<_> = s.detections.iter().filter(|d| matches!(d.kind, DetectionKind::Signature | DetectionKind::Rule)).collect();
    let suspicious = s.detections.len() - malware.len();
    let alarm = !malware.is_empty();
    let title = if alarm {
        format!("LTS on {host}: {} threat(s) found", malware.len())
    } else if suspicious > 0 {
        format!("LTS on {host}: {suspicious} suspicious file(s)")
    } else {
        format!("LTS on {host}: no threats found")
    };
    let mut msg = format!(
        "{} files checked in {:.0} s{}",
        s.files_scanned,
        s.duration_ms as f64 / 1000.0,
        if s.cancelled { " (cancelled)" } else { "" }
    );
    for d in s.detections.iter().take(10) {
        let inner = d.archive_entry.as_deref().map(|e| format!(" ▸ {e}")).unwrap_or_default();
        msg.push_str(&format!("\n• {}{inner} → {}", d.path.display(), d.name));
    }
    if s.detections.len() > 10 {
        msg.push_str(&format!("\n… and {} more", s.detections.len() - 10));
    }
    (title, msg, alarm)
}

#[allow(clippy::result_large_err)] // ureq 2 error type
fn post_json(agent: &ureq::Agent, url: &str, v: serde_json::Value) -> Result<ureq::Response, ureq::Error> {
    agent.post(url).set("Content-Type", "application/json").send_string(&v.to_string())
}

pub fn send(url: &str, format: Format, s: &ScanSummary) -> Result<(), String> {
    let (title, message, alarm) = describe(s);
    let agent = ureq::AgentBuilder::new()
        .try_proxy_from_env(!lts_core::util::bypass_proxy(url))
        .timeout(Duration::from_secs(20))
        .build();
    let res = match format {
        Format::Ntfy => agent
            .post(url)
            .set("Title", &title)
            .set("Priority", if alarm { "urgent" } else { "default" })
            .set("Tags", if alarm { "rotating_light" } else { "white_check_mark" })
            .send_string(&message),
        Format::Gotify => post_json(&agent, url, serde_json::json!({ "title": title, "message": message, "priority": if alarm { 8 } else { 3 } })),
        Format::Discord => post_json(&agent, url, serde_json::json!({ "content": format!("**{title}**\n{message}") })),
        Format::Slack => post_json(&agent, url, serde_json::json!({ "text": format!("*{title}*\n{message}") })),
        Format::Generic => post_json(&agent, url, serde_json::json!({
            "title": title, "message": message, "host": hostname(), "alarm": alarm, "summary": s
        })),
    };
    // never echo the URL (it often contains a token)
    res.map(|_| ()).map_err(|e| match e {
        ureq::Error::Status(code, _) => format!("webhook answered HTTP {code}"),
        ureq::Error::Transport(t) => format!("webhook not reachable ({})", t.kind()),
    })
}
