//! Error type for shared offline cryptographic and media-sanitization primitives.

use std::fmt;

#[derive(Debug)]
pub enum CommonError {
    /// I/O error from filesystem or stream operations.
    Io(std::io::Error),
    /// A cryptographic primitive failed unexpectedly.
    Crypto(&'static str),
    /// Authentication failed (ciphertext, tag, or AAD modified/reordered/truncated).
    Tampered(String),
    /// Media container failed structural validation and was rejected without rewriting.
    MalformedMedia(String),
    /// Operation was cancelled cleanly.
    Cancelled,
}

impl fmt::Display for CommonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CommonError::Io(e) => write!(f, "io: {e}"),
            CommonError::Crypto(m) => write!(f, "crypto: {m}"),
            CommonError::Tampered(m) => write!(f, "tampered: {m}"),
            CommonError::MalformedMedia(m) => write!(f, "malformed media: {m}"),
            CommonError::Cancelled => write!(f, "cancelled"),
        }
    }
}

impl std::error::Error for CommonError {}

impl From<std::io::Error> for CommonError {
    fn from(e: std::io::Error) -> Self {
        CommonError::Io(e)
    }
}

pub type Result<T> = std::result::Result<T, CommonError>;
