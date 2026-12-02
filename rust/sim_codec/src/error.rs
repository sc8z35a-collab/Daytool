use std::fmt;

use daytool_crypto_common::CommonError;

pub type Result<T> = std::result::Result<T, SimCodecError>;

#[derive(Debug)]
pub enum SimCodecError {
    InvalidInput(String),
    QuotaExceeded(String),
    Tampered(String),
    Crypto(&'static str),
    Encode(String),
}

impl fmt::Display for SimCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SimCodecError::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            SimCodecError::QuotaExceeded(msg) => write!(f, "quota exceeded: {msg}"),
            SimCodecError::Tampered(msg) => write!(f, "integrity/tamper failure: {msg}"),
            SimCodecError::Crypto(msg) => write!(f, "crypto error: {msg}"),
            SimCodecError::Encode(msg) => write!(f, "encode error: {msg}"),
        }
    }
}

impl std::error::Error for SimCodecError {}

impl From<CommonError> for SimCodecError {
    fn from(value: CommonError) -> Self {
        match value {
            CommonError::Tampered(m) => SimCodecError::Tampered(m),
            CommonError::Crypto(m) => SimCodecError::Crypto(m),
            other => SimCodecError::InvalidInput(other.to_string()),
        }
    }
}
