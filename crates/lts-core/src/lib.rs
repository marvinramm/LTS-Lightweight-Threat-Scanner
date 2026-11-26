//! # lts-core
//!
//! Ressourcenschonende Scan-Engine von **LTS – Lightweight Threat Scanner**.
//!
//! Bausteine:
//! - [`db`]: kompakte, per Memory-Mapping geladene Signaturdatenbank (SHA-256/MD5)
//! - [`import`]: Parser für MalwareBazaar-, ClamAV- und eigene Hashlisten
//! - [`scanner`]: paralleler Datei-Scanner mit Eco-Modus, Pause/Abbruch und Hash-Cache
//! - [`audit`]: Schwachstellen- und Härtungsprüfung des Betriebssystems
//! - [`quarantine`]: sichere Quarantäne (entschärft gespeichert, wiederherstellbar)
//! - [`update`]: Aktualisierung der Datenbanken aus öffentlichen Threat-Intel-Feeds

pub mod audit;
pub mod cache;
pub mod config;
pub mod db;
pub mod heuristics;
pub mod import;
pub mod paths;
pub mod priority;
pub mod quarantine;
pub mod scanner;
#[cfg(feature = "update")]
pub mod update;
pub mod util;

pub use db::{DbInfo, SignatureDb};
pub use scanner::{Detection, DetectionKind, ScanControl, ScanEvent, ScanOptions, ScanProfile, ScanProgress, ScanSummary};

/// Version der Engine (aus Cargo.toml).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
