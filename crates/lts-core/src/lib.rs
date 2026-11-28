//! # lts-core
//!
//! Resource-efficient scan engine of **LTS – Lightweight Threat Scanner**.
//!
//! Building blocks:
//! - [`db`]: compact, memory-mapped signature database (SHA-256/MD5)
//! - [`import`]: parsers for MalwareBazaar, ClamAV and custom hash lists
//! - [`scanner`]: parallel file scanner with eco mode, pause/cancel and hash cache
//! - [`audit`]: vulnerability and hardening checks of the operating system
//! - [`quarantine`]: safe quarantine (stored defused, restorable)
//! - [`update`]: updates the databases from public threat-intel feeds

pub mod audit;
pub mod autostart;
pub mod cache;
pub mod clamav;
pub mod config;
pub mod connections;
pub mod db;
pub mod geo;
pub mod heuristics;
pub mod history;
pub mod import;
pub mod lang;
pub mod netscan;
pub mod paths;
pub mod priority;
pub mod processes;
pub mod quarantine;
pub mod scanner;
#[cfg(feature = "update")]
pub mod update;
pub mod util;
pub mod yara;

pub use db::{DbInfo, SignatureDb};
pub use lang::{Lang, LangPref};
pub use scanner::{Detection, DetectionKind, ScanControl, ScanEvent, ScanOptions, ScanProfile, ScanProgress, ScanSummary};

/// Engine version (from Cargo.toml).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
