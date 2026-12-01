//! # daytool_crypto_common
//!
//! Pure-Rust, zero-network cryptographic & media sanitization primitives shared
//! between Bucket PASS 2026 (`pass_core`) and Rocin'Time (`rocintime_core`).
//!
//! Invariant: this crate MUST NEVER depend on any HTTP, socket, or networking crate.

pub mod dual;
pub mod error;
pub mod media_sanitize;
pub mod secure;

pub use error::{CommonError, Result};
