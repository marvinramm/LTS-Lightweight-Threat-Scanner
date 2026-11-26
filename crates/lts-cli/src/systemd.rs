//! Generate (and optionally install) a systemd service + timer for scheduled scans.

use std::path::{Path, PathBuf};

pub struct Unit {
    pub service: String,
    pub timer: String,
}

pub fn units(exe: &Path, data_dir: &Path, paths: &[PathBuf], on_calendar: &str, extra: &str) -> Unit {
    let targets = if paths.is_empty() { "/".to_owned() } else { paths.iter().map(|p| format!("\"{}\"", p.display())).collect::<Vec<_>>().join(" ") };
    let exe = exe.display();
    let service = format!(
        "[Unit]
Description=LTS – Lightweight Threat Scanner (scheduled scan)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
Environment=LTS_DATA_DIR={data}
# refresh signatures (skipped if younger than 12 h), then scan gently
ExecStartPre=-{exe} update --if-older-than 12
ExecStart={exe} scan {targets} --profile eco --one-file-system --quiet {extra}
# exit code 1 = malware found – not a service failure
SuccessExitStatus=1
Nice=19
IOSchedulingClass=idle
CPUSchedulingPolicy=idle
ProtectSystem=strict
ReadWritePaths={data}
PrivateTmp=true
NoNewPrivileges=true
",
        data = data_dir.display()
    );
    let timer = format!(
        "[Unit]
Description=Run LTS scan {on_calendar}

[Timer]
OnCalendar={on_calendar}
RandomizedDelaySec=30min
Persistent=true

[Install]
WantedBy=timers.target
"
    );
    Unit { service, timer }
}

pub fn install(u: &Unit) -> std::io::Result<()> {
    let dir = Path::new("/etc/systemd/system");
    std::fs::write(dir.join("lts-scan.service"), &u.service)?;
    std::fs::write(dir.join("lts-scan.timer"), &u.timer)?;
    let ok = std::process::Command::new("systemctl").args(["daemon-reload"]).status()?.success()
        && std::process::Command::new("systemctl").args(["enable", "--now", "lts-scan.timer"]).status()?.success();
    if ok {
        Ok(())
    } else {
        Err(std::io::Error::other("systemctl failed"))
    }
}
