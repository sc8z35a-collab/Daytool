//! Error types for Rocin'Time v1.0.
//!
//! Error messages never include secrets, passphrases, or key material.

use std::io;

use daytool_crypto_common::CommonError;

#[derive(Debug)]
pub enum RocinError {
    Io(io::Error),
    InvalidInput(String),
    Format(String),
    Crypto(&'static str),
    Tampered(String),
    FecUnrecoverable {
        stripe_index: usize,
        present: usize,
        required: usize,
    },
    SignatureInvalid(&'static str),
    BeaconMismatch(String),
    BudgetExceeded {
        actual_bytes: u64,
        limit_bytes: u64,
    },
    UnsupportedVersion(u16),
    MalformedMedia(String),
}

impl std::fmt::Display for RocinError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::InvalidInput(m) => write!(f, "invalid input: {m}"),
            Self::Format(m) => write!(f, "format error: {m}"),
            Self::Crypto(m) => write!(f, "crypto error: {m}"),
            Self::Tampered(m) => write!(f, "integrity failure: {m}"),
            Self::FecUnrecoverable {
                stripe_index,
                present,
                required,
            } => write!(
                f,
                "FEC unrecoverable on stripe {stripe_index}: {present}/{required} healthy shards"
            ),
            Self::SignatureInvalid(m) => write!(f, "signature verification failed: {m}"),
            Self::BeaconMismatch(m) => write!(f, "beacon verification failed: {m}"),
            Self::BudgetExceeded {
                actual_bytes,
                limit_bytes,
            } => write!(
                f,
                "size budget exceeded: {actual_bytes} bytes > {limit_bytes} bytes limit"
            ),
            Self::UnsupportedVersion(v) => write!(f, "unsupported capsule format version: {v}"),
            Self::MalformedMedia(m) => write!(f, "malformed media: {m}"),
        }
    }
}

impl std::error::Error for RocinError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for RocinError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<CommonError> for RocinError {
    fn from(e: CommonError) -> Self {
        match e {
            CommonError::Io(ioe) => Self::Io(ioe),
            CommonError::Crypto(m) => Self::Crypto(m),
            CommonError::Tampered(m) => Self::Tampered(m),
            CommonError::MalformedMedia(m) => Self::MalformedMedia(m),
            CommonError::Cancelled => Self::InvalidInput("cancelled".into()),
        }
    }
}

pub type Result<T> = std::result::Result<T, RocinError>;
