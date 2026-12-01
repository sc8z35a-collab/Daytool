//! Structured zero-PII error types for `mangan_core`.
//!
//! Error messages intentionally omit raw user queries, target URLs, hostnames,
//! cookies, and API keys so diagnostics remain strictly zero-PII (Q16:A).

use serde::Serialize;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManganError {
    InvalidInput(&'static str),
    BlockedPolicy(&'static str),
    SsrfBlocked(&'static str),
    ThreatBlocked(&'static str),
    PayloadTooLarge(&'static str),
    CryptoFailed(&'static str),
    DnsWireError(&'static str),
    ProxyError(&'static str),
    Internal(&'static str),
}

impl ManganError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidInput(_) => "invalid_input",
            Self::BlockedPolicy(_) => "blocked_policy",
            Self::SsrfBlocked(_) => "ssrf_blocked",
            Self::ThreatBlocked(_) => "threat_blocked",
            Self::PayloadTooLarge(_) => "payload_too_large",
            Self::CryptoFailed(_) => "crypto_failed",
            Self::DnsWireError(_) => "dns_wire_error",
            Self::ProxyError(_) => "proxy_error",
            Self::Internal(_) => "internal_error",
        }
    }

    pub fn reason(&self) -> &'static str {
        match self {
            Self::InvalidInput(r)
            | Self::BlockedPolicy(r)
            | Self::SsrfBlocked(r)
            | Self::ThreatBlocked(r)
            | Self::PayloadTooLarge(r)
            | Self::CryptoFailed(r)
            | Self::DnsWireError(r)
            | Self::ProxyError(r)
            | Self::Internal(r) => r,
        }
    }
}

impl fmt::Display for ManganError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code(), self.reason())
    }
}

impl std::error::Error for ManganError {}

pub type Result<T> = std::result::Result<T, ManganError>;

#[derive(Serialize)]
struct ErrorPayload<'a> {
    code: &'a str,
    reason: &'a str,
}

pub fn error_json(err: &ManganError) -> Vec<u8> {
    serde_json::to_vec(&ErrorPayload {
        code: err.code(),
        reason: err.reason(),
    })
    .unwrap_or_else(|_| br#"{"code":"internal_error","reason":"serialize_failed"}"#.to_vec())
}
