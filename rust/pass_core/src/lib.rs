//! # pass_core — Bucket PASS 2026 native core
//!
//! Pure-Rust, fully offline security core of the PASS vault in DAYTOOL:
//! key derivation, hybrid post-quantum key wrapping, double AEAD storage, the 4-level
//! password judge, the signed tamper-evident log, lossless metadata stripping, encrypted
//! backups and native anti-tamper checks. Plaintext keys never leave this library: the
//! Kotlin side only holds handles and receives the data it has to display.

pub mod anti_tamper;
pub mod api;
pub mod audit_log;
pub mod backup;
pub mod cash_drive_snapshot;
pub mod crypto;
pub mod error;
pub mod integrity_kdf;
pub mod jni_bridge;
pub mod kdf;
pub mod log_chain;
pub mod media_job;
pub mod media_sanitize;
pub mod password_judge;
pub mod pqc;
pub mod secure;
pub mod util;
pub mod vault;

pub use error::{PassError, Result};

/// Library version reported to the app.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
