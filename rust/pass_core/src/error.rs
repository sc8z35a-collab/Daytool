//! Error type shared by every module of the core.
//!
//! Each variant maps to a stable, machine-readable code (`code()`), which is what the
//! Kotlin / Dart layers switch on. Messages never contain secret material.

use std::fmt;

#[derive(Debug)]
pub enum PassError {
    /// File system failure (message is the OS error, never file contents).
    Io(std::io::Error),
    /// A primitive failed in a way that should not happen with valid inputs.
    Crypto(&'static str),
    /// The master password (or KEK) did not open the key slot.
    WrongPassword,
    /// The recovery code did not open the recovery slot.
    WrongRecoveryCode,
    /// Authentication failed on stored data: it was modified, truncated or reordered.
    Tampered(String),
    /// A stored structure could not be parsed.
    Format(String),
    /// The caller passed something invalid (bad length, bad characters...).
    InvalidInput(String),
    /// The vault is locked: no Root DEK in memory.
    Locked,
    /// Unknown item / job / handle.
    NotFound(String),
    /// The operation was interrupted by a lock or an explicit cancel.
    Cancelled,
    /// Unsupported file type or format version.
    Unsupported(String),
    /// The hardware-attested boot state differs from the one recorded at vault creation.
    AttestationMismatch,
    /// The hardware attestation could not be read now (the vault stays closed).
    AttestationUnavailable,
    /// Media container that cannot be parsed safely (crafted or broken).
    MalformedMedia(String),
    /// Another operation holds the resource.
    Busy,
    /// Not enough free storage for the operation.
    NoSpace,
}

impl PassError {
    /// Stable code for the JSON / JNI boundary.
    pub fn code(&self) -> &'static str {
        match self {
            PassError::Io(_) => "io",
            PassError::Crypto(_) => "crypto",
            PassError::WrongPassword => "wrong_password",
            PassError::WrongRecoveryCode => "wrong_recovery_code",
            PassError::Tampered(_) => "tampered",
            PassError::Format(_) => "format",
            PassError::InvalidInput(_) => "invalid_input",
            PassError::Locked => "locked",
            PassError::NotFound(_) => "not_found",
            PassError::Cancelled => "cancelled",
            PassError::Unsupported(_) => "unsupported",
            PassError::AttestationMismatch => "attestation_mismatch",
            PassError::AttestationUnavailable => "attestation_unavailable",
            PassError::MalformedMedia(_) => "malformed_media",
            PassError::Busy => "busy",
            PassError::NoSpace => "no_space",
        }
    }
}

impl fmt::Display for PassError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PassError::Io(e) => write!(f, "io: {e}"),
            PassError::Crypto(m) => write!(f, "crypto: {m}"),
            PassError::WrongPassword => write!(f, "wrong password"),
            PassError::WrongRecoveryCode => write!(f, "wrong recovery code"),
            PassError::Tampered(m) => write!(f, "tampered: {m}"),
            PassError::Format(m) => write!(f, "format: {m}"),
            PassError::InvalidInput(m) => write!(f, "invalid input: {m}"),
            PassError::Locked => write!(f, "vault locked"),
            PassError::NotFound(m) => write!(f, "not found: {m}"),
            PassError::Cancelled => write!(f, "cancelled"),
            PassError::Unsupported(m) => write!(f, "unsupported: {m}"),
            PassError::AttestationMismatch => write!(f, "attestation mismatch"),
            PassError::AttestationUnavailable => write!(f, "attestation unavailable"),
            PassError::MalformedMedia(m) => write!(f, "malformed media: {m}"),
            PassError::Busy => write!(f, "busy"),
            PassError::NoSpace => write!(f, "no space"),
        }
    }
}

impl std::error::Error for PassError {}

impl From<std::io::Error> for PassError {
    fn from(e: std::io::Error) -> Self {
        if e.raw_os_error() == Some(libc::ENOSPC) {
            return PassError::NoSpace;
        }
        PassError::Io(e)
    }
}

impl From<daytool_crypto_common::CommonError> for PassError {
    fn from(e: daytool_crypto_common::CommonError) -> Self {
        match e {
            daytool_crypto_common::CommonError::Io(io) => PassError::from(io),
            daytool_crypto_common::CommonError::Crypto(m) => PassError::Crypto(m),
            daytool_crypto_common::CommonError::Tampered(m) => PassError::Tampered(m),
            daytool_crypto_common::CommonError::MalformedMedia(m) => PassError::MalformedMedia(m),
            daytool_crypto_common::CommonError::Cancelled => PassError::Cancelled,
        }
    }
}

pub type Result<T> = std::result::Result<T, PassError>;
