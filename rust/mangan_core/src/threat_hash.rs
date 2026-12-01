//! Q8:A local offline malicious URL & phishing hash-prefix matcher.
//!
//! Never transmits visited URLs or truncated hashes to external services.
//! Matching runs strictly in-memory against canonicalized host/URL SHA-256 prefixes
//! loaded from built-in baselines and anonymously fetched delta updates.

use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashSet;

use crate::error::{ManganError, Result};

/// Prefix length (16 bytes = 128 bits) provides collision safety with compact memory footprint.
pub const PREFIX_BYTES: usize = 16;
pub const MAX_THREAT_ENTRIES: usize = 500_000;

#[derive(Debug, Clone, Serialize)]
pub struct ThreatCheckVerdict {
    pub blocked: bool,
    pub match_kind: &'static str,
}

pub struct LocalThreatHashStore {
    host_prefixes: HashSet<[u8; PREFIX_BYTES]>,
    url_prefixes: HashSet<[u8; PREFIX_BYTES]>,
}

impl Default for LocalThreatHashStore {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalThreatHashStore {
    pub fn new() -> Self {
        let mut store = Self {
            host_prefixes: HashSet::new(),
            url_prefixes: HashSet::new(),
        };
        // Synthetic test sentinel domains (RFC 2606 `.invalid` / `.test`) for deterministic verification.
        let _ = store.insert_host("malware.mangan.invalid");
        let _ = store.insert_host("phishing.mangan.invalid");
        store
    }

    pub fn len(&self) -> usize {
        self.host_prefixes.len() + self.url_prefixes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn insert_host(&mut self, host: &str) -> Result<()> {
        if self.len() >= MAX_THREAT_ENTRIES {
            return Err(ManganError::PayloadTooLarge(
                "threat_store_capacity_exceeded",
            ));
        }
        let canon = canonicalize_host(host);
        if canon.is_empty() {
            return Err(ManganError::InvalidInput("empty_threat_host"));
        }
        self.host_prefixes.insert(hash_prefix(canon.as_bytes()));
        Ok(())
    }

    pub fn insert_url(&mut self, normalized_url: &str) -> Result<()> {
        if self.len() >= MAX_THREAT_ENTRIES {
            return Err(ManganError::PayloadTooLarge(
                "threat_store_capacity_exceeded",
            ));
        }
        let canon = normalized_url.trim().to_ascii_lowercase();
        if canon.is_empty() {
            return Err(ManganError::InvalidInput("empty_threat_url"));
        }
        self.url_prefixes.insert(hash_prefix(canon.as_bytes()));
        Ok(())
    }

    /// Loads a newline-delimited list of malicious domains, URLs, or pre-hashed 32-hex-char prefixes
    /// (format: `host:<domain>`, `url:<https://...>`, or `sha256p:<32 hex chars>`).
    pub fn load_feed_lines(&mut self, raw: &str) -> Result<usize> {
        let mut added = 0usize;
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('!') {
                continue;
            }
            if let Some(hex) = trimmed.strip_prefix("sha256p:") {
                if self.len() >= MAX_THREAT_ENTRIES {
                    return Err(ManganError::PayloadTooLarge(
                        "threat_store_capacity_exceeded",
                    ));
                }
                let prefix = parse_hex_prefix(hex.trim())?;
                self.host_prefixes.insert(prefix);
                added += 1;
            } else if let Some(u) = trimmed.strip_prefix("url:") {
                self.insert_url(u.trim())?;
                added += 1;
            } else if let Some(h) = trimmed.strip_prefix("host:") {
                self.insert_host(h.trim())?;
                added += 1;
            } else if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
                self.insert_url(trimmed)?;
                added += 1;
            } else {
                self.insert_host(trimmed)?;
                added += 1;
            }
        }
        Ok(added)
    }

    /// Checks both the exact normalized URL and every parent suffix of `host` offline.
    pub fn check(&self, host: &str, normalized_url: Option<&str>) -> ThreatCheckVerdict {
        if let Some(url) = normalized_url {
            let canon_url = url.trim().to_ascii_lowercase();
            if self
                .url_prefixes
                .contains(&hash_prefix(canon_url.as_bytes()))
            {
                return ThreatCheckVerdict {
                    blocked: true,
                    match_kind: "url_hash",
                };
            }
        }

        let canon_host = canonicalize_host(host);
        if canon_host.is_empty() {
            return ThreatCheckVerdict {
                blocked: false,
                match_kind: "none",
            };
        }

        // Check exact host and parent domains (e.g. sub.evil.example -> evil.example)
        let mut cursor: &str = &canon_host;
        loop {
            if self.host_prefixes.contains(&hash_prefix(cursor.as_bytes())) {
                return ThreatCheckVerdict {
                    blocked: true,
                    match_kind: "host_hash",
                };
            }
            match cursor.find('.') {
                Some(idx) if idx + 1 < cursor.len() => {
                    cursor = &cursor[idx + 1..];
                    if !cursor.contains('.') {
                        break;
                    }
                }
                _ => break,
            }
        }

        ThreatCheckVerdict {
            blocked: false,
            match_kind: "none",
        }
    }
}

fn canonicalize_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

pub fn hash_prefix(input: &[u8]) -> [u8; PREFIX_BYTES] {
    let digest = Sha256::digest(input);
    let mut out = [0u8; PREFIX_BYTES];
    out.copy_from_slice(&digest[..PREFIX_BYTES]);
    out
}

fn parse_hex_prefix(hex: &str) -> Result<[u8; PREFIX_BYTES]> {
    if hex.len() != PREFIX_BYTES * 2 {
        return Err(ManganError::InvalidInput("invalid_sha256_prefix_len"));
    }
    let mut out = [0u8; PREFIX_BYTES];
    for i in 0..PREFIX_BYTES {
        let byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|_| ManganError::InvalidInput("invalid_sha256_prefix_hex"))?;
        out[i] = byte;
    }
    Ok(out)
}
