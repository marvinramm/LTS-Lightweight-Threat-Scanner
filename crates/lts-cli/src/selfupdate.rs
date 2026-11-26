//! `lts self-update`: replace this binary with the latest GitHub release.
//!
//! The download is verified against the `.sha256` file published next to each
//! binary in the same release (fetched over TLS from GitHub).

use lts_core::audit::software::compare_versions;
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::io::Read;
use std::process::ExitCode;
use std::time::Duration;

const LATEST_RELEASE_API: &str = "https://api.github.com/repos/marvinramm/LTS-Lightweight-Threat-Scanner/releases/latest";
const MAX_BINARY: u64 = 64 * 1024 * 1024;

/// Name of the release asset for this platform.
fn asset_name() -> Option<&'static str> {
    if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        Some("lts-linux-x86_64")
    } else if cfg!(all(windows, target_arch = "x86_64")) {
        Some("lts-windows-x86_64.exe")
    } else {
        None
    }
}

pub fn run(check_only: bool) -> Result<ExitCode, Box<dyn std::error::Error>> {
    let current = lts_core::VERSION;
    let agent = ureq::AgentBuilder::new()
        // honour HTTPS_PROXY / HTTP_PROXY (corporate networks)
        .try_proxy_from_env(true)
        .user_agent(concat!("LTS-Lightweight-Threat-Scanner/", env!("CARGO_PKG_VERSION")))
        .timeout_connect(Duration::from_secs(15))
        .timeout_read(Duration::from_secs(120))
        .build();

    let body = match agent.get(LATEST_RELEASE_API).set("Accept", "application/vnd.github+json").call() {
        Ok(r) => r.into_string()?,
        Err(ureq::Error::Status(404, _)) => {
            println!("No release has been published yet.");
            return Ok(ExitCode::SUCCESS);
        }
        Err(e) => return Err(e.into()),
    };
    let release: serde_json::Value = serde_json::from_str(&body)?;
    let tag = release["tag_name"].as_str().ok_or("unexpected response from GitHub")?;
    let latest = tag.trim_start_matches('v');

    if compare_versions(latest, current) != Ordering::Greater {
        println!("LTS {current} is up to date.");
        return Ok(ExitCode::SUCCESS);
    }
    println!("New version available: {latest} (installed: {current})");
    if check_only {
        return Ok(ExitCode::SUCCESS);
    }

    let name = asset_name().ok_or("no prebuilt binary for this platform – please build from source")?;
    let url_of = |asset: &str| -> Option<String> {
        release["assets"].as_array()?.iter().find(|a| a["name"] == asset)?["browser_download_url"].as_str().map(str::to_owned)
    };
    let bin_url = url_of(name).ok_or_else(|| format!("release {tag} has no asset {name}"))?;
    let sum_url = url_of(&format!("{name}.sha256")).ok_or_else(|| format!("release {tag} has no checksum for {name}"))?;

    let expected = agent.get(&sum_url).call()?.into_string()?;
    let expected = expected.split_whitespace().next().unwrap_or("").to_ascii_lowercase();

    eprintln!("Downloading {name} …");
    let mut data = Vec::new();
    agent.get(&bin_url).call()?.into_reader().take(MAX_BINARY).read_to_end(&mut data)?;
    let actual = lts_core::util::to_hex(&Sha256::digest(&data));
    if actual != expected {
        return Err(format!("checksum mismatch (expected {expected}, got {actual}) – update aborted").into());
    }

    let exe = std::env::current_exe()?;
    let dir = exe.parent().ok_or("cannot determine install directory")?;
    let tmp = dir.join(".lts-update.tmp");
    std::fs::write(&tmp, &data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
    }
    // Windows can't overwrite a running executable, but it can rename it.
    #[cfg(windows)]
    {
        let old = exe.with_extension("old.exe");
        let _ = std::fs::remove_file(&old);
        std::fs::rename(&exe, &old)?;
    }
    std::fs::rename(&tmp, &exe)?;
    println!("Updated {} to LTS {latest}.", exe.display());
    Ok(ExitCode::SUCCESS)
}
