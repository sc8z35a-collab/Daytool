//! Q8:A local offline malicious URL & phishing hash-prefix matcher.
//!
//! Never transmits visited URLs or truncated hashes to external services.
//! Matching runs strictly in-memory against canonicalized host/URL SHA-256 prefixes
//! loaded from built-in baselines and anonymously fetched delta updates.

use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::net::IpAddr;

use crate::error::{ManganError, Result};

/// Prefix length (16 bytes = 128 bits) provides collision safety with compact memory footprint.
pub const PREFIX_BYTES: usize = 16;
pub const MAX_THREAT_ENTRIES: usize = 500_000;
pub const MAX_THREAT_FEED_BYTES: usize = 16 * 1024 * 1024;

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

    pub fn insert_host(&mut self, host: &str) -> Result<bool> {
        let canon = canonicalize_host(host);
        if canon.is_empty() {
            return Err(ManganError::InvalidInput("empty_threat_host"));
        }
        let prefix = hash_prefix(canon.as_bytes());
        if self.host_prefixes.contains(&prefix) {
            return Ok(false);
        }
        if self.len() >= MAX_THREAT_ENTRIES {
            return Err(ManganError::PayloadTooLarge(
                "threat_store_capacity_exceeded",
            ));
        }
        Ok(self.host_prefixes.insert(prefix))
    }

    pub fn insert_url(&mut self, normalized_url: &str) -> Result<bool> {
        let canon = canonicalize_url(normalized_url);
        if canon.is_empty() {
            return Err(ManganError::InvalidInput("empty_threat_url"));
        }
        let prefix = hash_prefix(canon.as_bytes());
        if self.url_prefixes.contains(&prefix) {
            return Ok(false);
        }
        if self.len() >= MAX_THREAT_ENTRIES {
            return Err(ManganError::PayloadTooLarge(
                "threat_store_capacity_exceeded",
            ));
        }
        Ok(self.url_prefixes.insert(prefix))
    }

    /// Loads a newline-delimited list of malicious domains, URLs, or pre-hashed 32-hex-char prefixes
    /// (format: `host:<domain>`, `url:<https://...>`, or `sha256p:<32 hex chars>`).
    pub fn load_feed_lines(&mut self, raw: &str) -> Result<usize> {
        if raw.len() > MAX_THREAT_FEED_BYTES {
            return Err(ManganError::PayloadTooLarge("threat_feed_exceeds_16mib"));
        }
        if raw.as_bytes().contains(&0) {
            return Err(ManganError::InvalidInput("threat_feed_contains_nul"));
        }
        let mut staged_hosts: HashSet<[u8; PREFIX_BYTES]> = HashSet::new();
        let mut staged_urls: HashSet<[u8; PREFIX_BYTES]> = HashSet::new();
        let base_len = self.len();

        let check_capacity = |staged_h: &HashSet<[u8; PREFIX_BYTES]>,
                              staged_u: &HashSet<[u8; PREFIX_BYTES]>|
         -> Result<()> {
            if base_len
                .saturating_add(staged_h.len())
                .saturating_add(staged_u.len())
                >= MAX_THREAT_ENTRIES
            {
                return Err(ManganError::PayloadTooLarge(
                    "threat_store_capacity_exceeded",
                ));
            }
            Ok(())
        };

        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('!') {
                continue;
            }
            if trimmed.chars().any(|c| c.is_control()) {
                return Err(ManganError::InvalidInput("threat_feed_control_chars"));
            }
            let strip_ci = |s: &'static str| -> Option<&str> {
                if trimmed.len() >= s.len()
                    && trimmed.is_char_boundary(s.len())
                    && trimmed[..s.len()].eq_ignore_ascii_case(s)
                {
                    Some(&trimmed[s.len()..])
                } else {
                    None
                }
            };
            if let Some(hex) = strip_ci("sha256p:") {
                let prefix = parse_hex_prefix(hex.trim())?;
                if !self.host_prefixes.contains(&prefix) && !staged_hosts.contains(&prefix) {
                    check_capacity(&staged_hosts, &staged_urls)?;
                    staged_hosts.insert(prefix);
                }
            } else if let Some(u) = strip_ci("url:") {
                let canon = canonicalize_url(u.trim());
                if canon.is_empty() {
                    return Err(ManganError::InvalidInput("empty_threat_url"));
                }
                let prefix = hash_prefix(canon.as_bytes());
                if !self.url_prefixes.contains(&prefix) && !staged_urls.contains(&prefix) {
                    check_capacity(&staged_hosts, &staged_urls)?;
                    staged_urls.insert(prefix);
                }
            } else if let Some(h) = strip_ci("host:") {
                let canon = canonicalize_host(h.trim());
                if canon.is_empty() {
                    return Err(ManganError::InvalidInput("empty_threat_host"));
                }
                let prefix = hash_prefix(canon.as_bytes());
                if !self.host_prefixes.contains(&prefix) && !staged_hosts.contains(&prefix) {
                    check_capacity(&staged_hosts, &staged_urls)?;
                    staged_hosts.insert(prefix);
                }
            } else if strip_ci("https://").is_some() || strip_ci("http://").is_some() {
                let canon = canonicalize_url(trimmed);
                if canon.is_empty() {
                    return Err(ManganError::InvalidInput("empty_threat_url"));
                }
                let prefix = hash_prefix(canon.as_bytes());
                if !self.url_prefixes.contains(&prefix) && !staged_urls.contains(&prefix) {
                    check_capacity(&staged_hosts, &staged_urls)?;
                    staged_urls.insert(prefix);
                }
            } else {
                let canon = canonicalize_host(trimmed);
                if canon.is_empty() {
                    return Err(ManganError::InvalidInput("empty_threat_host"));
                }
                let prefix = hash_prefix(canon.as_bytes());
                if !self.host_prefixes.contains(&prefix) && !staged_hosts.contains(&prefix) {
                    check_capacity(&staged_hosts, &staged_urls)?;
                    staged_hosts.insert(prefix);
                }
            }
        }

        let added = staged_hosts.len() + staged_urls.len();
        self.host_prefixes.extend(staged_hosts);
        self.url_prefixes.extend(staged_urls);
        Ok(added)
    }

    /// Checks both the exact normalized URL and every parent suffix of `host` offline.
    pub fn check(&self, host: &str, normalized_url: Option<&str>) -> ThreatCheckVerdict {
        let mut url_host_fallback = String::new();
        if let Some(url) = normalized_url {
            let canon_url = canonicalize_url(url);
            if !canon_url.is_empty() {
                if self
                    .url_prefixes
                    .contains(&hash_prefix(canon_url.as_bytes()))
                {
                    return ThreatCheckVerdict {
                        blocked: true,
                        match_kind: "url_hash",
                    };
                }
                if let Ok(parsed) = url::Url::parse(&canon_url) {
                    if let Some(h) = parsed.host_str() {
                        url_host_fallback = canonicalize_host(h);
                    }
                }
            }
        }

        let canon_host = canonicalize_host(host);
        if self.check_canonical_host(&canon_host) {
            return ThreatCheckVerdict {
                blocked: true,
                match_kind: "host_hash",
            };
        }
        if !url_host_fallback.is_empty()
            && url_host_fallback != canon_host
            && self.check_canonical_host(&url_host_fallback)
        {
            return ThreatCheckVerdict {
                blocked: true,
                match_kind: "host_hash",
            };
        }

        ThreatCheckVerdict {
            blocked: false,
            match_kind: "none",
        }
    }

    fn check_canonical_host(&self, canon_host: &str) -> bool {
        if canon_host.is_empty() {
            return false;
        }
        // For IP literals, check exact IP only (never walk dot-separated IPv4 octets as domains).
        if canon_host.parse::<IpAddr>().is_ok() {
            return self
                .host_prefixes
                .contains(&hash_prefix(canon_host.as_bytes()));
        }

        // Check exact host and parent domains (e.g. sub.evil.example -> evil.example)
        let mut cursor: &str = canon_host;
        loop {
            if self.host_prefixes.contains(&hash_prefix(cursor.as_bytes())) {
                return true;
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
        false
    }
}

fn canonicalize_host(host: &str) -> String {
    if host
        .chars()
        .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
    {
        return String::new();
    }
    let trimmed = host.trim_matches(' ');
    if trimmed.is_empty()
        || trimmed.len() > 254
        || trimmed.starts_with('.')
        || trimmed.contains("..")
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return String::new();
    }
    if trimmed.starts_with('[') || trimmed.ends_with(']') {
        if !(trimmed.starts_with('[') && trimmed.ends_with(']')) {
            return String::new();
        }
        let inner = &trimmed[1..trimmed.len() - 1];
        let Ok(v6) = inner.parse::<std::net::Ipv6Addr>() else {
            return String::new();
        };
        return match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => v6.to_string(),
        };
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return match ip {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => v4.to_string(),
                None => v6.to_string(),
            },
            IpAddr::V4(v4) => v4.to_string(),
        };
    }
    let clean = trimmed
        .strip_suffix('.')
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    if clean.is_empty() || clean.len() > 253 {
        return String::new();
    }
    clean
}

fn canonicalize_url(raw: &str) -> String {
    if raw
        .chars()
        .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
    {
        return String::new();
    }
    let trimmed = raw.trim_matches(' ');
    if trimmed.is_empty() || trimmed.len() > crate::url_policy::MAX_URL_LEN {
        return String::new();
    }
    if let Ok(mut parsed) = url::Url::parse(trimmed) {
        if !matches!(parsed.scheme(), "https" | "http") {
            return String::new();
        }
        parsed.set_fragment(None);
        if parsed.scheme() == "http" {
            if parsed.port() == Some(80) {
                let _ = parsed.set_port(None);
            }
            if parsed.set_scheme("https").is_err() {
                return String::new();
            }
        }
        if parsed.port() == Some(443) {
            let _ = parsed.set_port(None);
        }
        if let Some(url::Host::Domain(d)) = parsed.host() {
            if d.ends_with("..") {
                return String::new();
            }
            let clean = d.strip_suffix('.').unwrap_or(d).to_ascii_lowercase();
            if clean.is_empty() || clean.len() > 253 {
                return String::new();
            }
            if clean != d {
                let _ = parsed.set_host(Some(&clean));
            }
        }
        // RFC 3986: scheme and host are already lowercased by `Url`, while path/query remain case-sensitive.
        return parsed.into();
    }
    String::new()
}

pub fn hash_prefix(input: &[u8]) -> [u8; PREFIX_BYTES] {
    let digest = Sha256::digest(input);
    let mut out = [0u8; PREFIX_BYTES];
    out.copy_from_slice(&digest[..PREFIX_BYTES]);
    out
}

fn parse_hex_prefix(hex: &str) -> Result<[u8; PREFIX_BYTES]> {
    if hex.len() != PREFIX_BYTES * 2 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ManganError::InvalidInput("invalid_sha256_prefix_hex"));
    }
    let mut out = [0u8; PREFIX_BYTES];
    for i in 0..PREFIX_BYTES {
        let byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|_| ManganError::InvalidInput("invalid_sha256_prefix_hex"))?;
        out[i] = byte;
    }
    Ok(out)
}
