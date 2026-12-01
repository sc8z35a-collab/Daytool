//! Secua Z2 / TEPPEKI L22 — Cross-Anchored Offline Security Audit Log (Novel Idea #3).
//!
//! Append-only, zero-PII, SHA-512 hash-chained + HMAC-SHA256 authenticated audit log for
//! Secua Z2 security events (tamper detection, lockdown, signature mismatch, attestation
//! failure, key rotation, DB encryption migration).
//!
//! Cross-anchoring: each entry may embed the latest PASS engraved-log head hash
//! (`pass_anchor_hex`), and its own head hash can be embedded back into PASS's engraved
//! log so rolling back or truncating either chain independently breaks mutual consistency.

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;

use crate::error::{PassError, Result};
use crate::util::hex;

type HmacSha256 = Hmac<sha2::Sha256>;

const CHAIN_CTX: &[u8] = b"SECUA-Z2-AUDIT-v1";
const ZERO_HASH_HEX: &str = "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
const MAX_DETAIL_CHARS: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecuaAuditEntry {
    pub seq_no: u64,
    pub wall_time_ms: i64,
    pub monotonic_ms: i64,
    pub event_code: String,
    pub severity: String,
    pub layer: String,
    pub detail: String,
    /// Optional SHA-512 head hash of Bucket PASS's engraved log (cross-anchor).
    pub pass_anchor_hex: String,
    pub prev_hash_hex: String,
    pub entry_hash_hex: String,
    pub mac_hex: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecuaAuditVerifyReport {
    pub ok: bool,
    pub count: u64,
    pub last_hash_hex: String,
    pub last_pass_anchor_hex: String,
    pub break_seq_no: Option<u64>,
    pub break_reason: Option<String>,
}

/// Deterministic zero-PII redactor applied to every audit detail before hashing/storage.
pub fn redact_audit_detail(raw: &str) -> String {
    let mut cleaned = String::with_capacity(raw.len().min(MAX_DETAIL_CHARS));
    for ch in raw.chars() {
        if ch.is_control() {
            cleaned.push(' ');
        } else {
            cleaned.push(ch);
        }
    }
    // Strip JWT-like 3-part tokens, emails, and long hex secrets (token-by-token, zero regex cost).
    let redacted_tokens: Vec<String> = cleaned
        .split_whitespace()
        .map(|tok| {
            let trimmed =
                tok.trim_matches(|c: char| matches!(c, ',' | ';' | '"' | '\'' | '(' | ')'));
            if trimmed.starts_with("eyJ") && trimmed.matches('.').count() == 2 {
                "[REDACTED_JWT]".to_string()
            } else if trimmed.contains('@') && trimmed.contains('.') {
                "[REDACTED_EMAIL]".to_string()
            } else if trimmed.len() >= 48 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
                "[REDACTED_HEX]".to_string()
            } else if trimmed.to_ascii_lowercase().starts_with("bearer")
                || trimmed.to_ascii_lowercase().contains("password=")
                || trimmed.to_ascii_lowercase().contains("token=")
                || trimmed.to_ascii_lowercase().contains("secret=")
            {
                "[REDACTED_SECRET]".to_string()
            } else {
                tok.to_string()
            }
        })
        .collect();
    let joined = redacted_tokens.join(" ");
    joined.chars().take(MAX_DETAIL_CHARS).collect()
}

#[allow(clippy::too_many_arguments)]
fn compute_entry_hash(
    seq_no: u64,
    wall_time_ms: i64,
    monotonic_ms: i64,
    event_code: &str,
    severity: &str,
    layer: &str,
    detail: &str,
    pass_anchor_hex: &str,
    prev_hash_hex: &str,
) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(CHAIN_CTX);
    h.update(seq_no.to_le_bytes());
    h.update(wall_time_ms.to_le_bytes());
    h.update(monotonic_ms.to_le_bytes());
    for field in [
        event_code,
        severity,
        layer,
        detail,
        pass_anchor_hex,
        prev_hash_hex,
    ] {
        h.update((field.len() as u32).to_le_bytes());
        h.update(field.as_bytes());
    }
    h.finalize().into()
}

fn compute_mac(hmac_key: &[u8], entry_hash: &[u8; 64]) -> Result<[u8; 32]> {
    if hmac_key.len() < 16 {
        return Err(PassError::InvalidInput("audit hmac key too short".into()));
    }
    let mut mac =
        HmacSha256::new_from_slice(hmac_key).map_err(|_| PassError::Crypto("audit hmac init"))?;
    mac.update(CHAIN_CTX);
    mac.update(entry_hash);
    Ok(mac.finalize().into_bytes().into())
}

pub fn load_entries(path: &Path) -> Result<Vec<SecuaAuditEntry>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let f = File::open(path)?;
    let reader = BufReader::new(f);
    let mut entries = Vec::new();
    for (idx, line_res) in reader.lines().enumerate() {
        let line = line_res?;
        if line.trim().is_empty() {
            continue;
        }
        let entry: SecuaAuditEntry = serde_json::from_str(&line)
            .map_err(|e| PassError::Format(format!("audit line {}: {e}", idx + 1)))?;
        entries.push(entry);
    }
    Ok(entries)
}

/// Appends one zero-PII, hash-chained, HMAC-authenticated entry to [path].
#[allow(clippy::too_many_arguments)]
pub fn append_entry(
    path: &Path,
    hmac_key: &[u8],
    wall_time_ms: i64,
    monotonic_ms: i64,
    event_code: &str,
    severity: &str,
    layer: &str,
    raw_detail: &str,
    pass_anchor_hex: &str,
) -> Result<SecuaAuditEntry> {
    if event_code.is_empty() || event_code.len() > 64 {
        return Err(PassError::InvalidInput("invalid event_code".into()));
    }
    let existing = load_entries(path)?;
    let (seq_no, prev_hash_hex) = match existing.last() {
        Some(last) => (last.seq_no + 1, last.entry_hash_hex.clone()),
        None => (1, ZERO_HASH_HEX.to_string()),
    };
    let detail = redact_audit_detail(raw_detail);
    let anchor = pass_anchor_hex.trim().to_ascii_lowercase();
    let hash_bytes = compute_entry_hash(
        seq_no,
        wall_time_ms,
        monotonic_ms,
        event_code,
        severity,
        layer,
        &detail,
        &anchor,
        &prev_hash_hex,
    );
    let mac_bytes = compute_mac(hmac_key, &hash_bytes)?;
    let entry = SecuaAuditEntry {
        seq_no,
        wall_time_ms,
        monotonic_ms,
        event_code: event_code.to_string(),
        severity: severity.to_string(),
        layer: layer.to_string(),
        detail,
        pass_anchor_hex: anchor,
        prev_hash_hex,
        entry_hash_hex: hex(&hash_bytes),
        mac_hex: hex(&mac_bytes),
    };
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut f = OpenOptions::new().create(true).append(true).open(path)?;
    let line = serde_json::to_string(&entry).map_err(|e| PassError::Format(e.to_string()))?;
    f.write_all(line.as_bytes())?;
    f.write_all(b"\n")?;
    f.sync_all()?;
    Ok(entry)
}

/// Verifies the entire hash chain, MACs, monotonic sequence numbers, and optional expected head
/// / cross-anchor consistency (Fail-Close on any single-bit modification, deletion, or rollback).
pub fn verify_chain(
    path: &Path,
    hmac_key: &[u8],
    expected_min_seq: Option<u64>,
    expected_pass_anchor_hex: Option<&str>,
) -> SecuaAuditVerifyReport {
    let entries = match load_entries(path) {
        Ok(e) => e,
        Err(err) => {
            return SecuaAuditVerifyReport {
                ok: false,
                count: 0,
                last_hash_hex: String::new(),
                last_pass_anchor_hex: String::new(),
                break_seq_no: Some(0),
                break_reason: Some(format!("read_error: {err}")),
            };
        }
    };

    let mut expected_prev = ZERO_HASH_HEX.to_string();
    let mut last_pass_anchor = String::new();
    for (idx, e) in entries.iter().enumerate() {
        let expected_seq = (idx as u64) + 1;
        if e.seq_no != expected_seq {
            return SecuaAuditVerifyReport {
                ok: false,
                count: entries.len() as u64,
                last_hash_hex: expected_prev,
                last_pass_anchor_hex: last_pass_anchor,
                break_seq_no: Some(expected_seq),
                break_reason: Some(format!(
                    "seq_mismatch: expected {expected_seq}, got {}",
                    e.seq_no
                )),
            };
        }
        if e.prev_hash_hex != expected_prev {
            return SecuaAuditVerifyReport {
                ok: false,
                count: entries.len() as u64,
                last_hash_hex: expected_prev,
                last_pass_anchor_hex: last_pass_anchor,
                break_seq_no: Some(e.seq_no),
                break_reason: Some("prev_hash_mismatch".into()),
            };
        }
        let recomputed = compute_entry_hash(
            e.seq_no,
            e.wall_time_ms,
            e.monotonic_ms,
            &e.event_code,
            &e.severity,
            &e.layer,
            &e.detail,
            &e.pass_anchor_hex,
            &e.prev_hash_hex,
        );
        let recomputed_hex = hex(&recomputed);
        if !bool::from(recomputed_hex.as_bytes().ct_eq(e.entry_hash_hex.as_bytes())) {
            return SecuaAuditVerifyReport {
                ok: false,
                count: entries.len() as u64,
                last_hash_hex: expected_prev,
                last_pass_anchor_hex: last_pass_anchor,
                break_seq_no: Some(e.seq_no),
                break_reason: Some("entry_hash_mismatch".into()),
            };
        }
        let mac_ok = compute_mac(hmac_key, &recomputed)
            .map(|m| bool::from(hex(&m).as_bytes().ct_eq(e.mac_hex.as_bytes())))
            .unwrap_or(false);
        if !mac_ok {
            return SecuaAuditVerifyReport {
                ok: false,
                count: entries.len() as u64,
                last_hash_hex: expected_prev,
                last_pass_anchor_hex: last_pass_anchor,
                break_seq_no: Some(e.seq_no),
                break_reason: Some("mac_mismatch".into()),
            };
        }
        expected_prev = e.entry_hash_hex.clone();
        if !e.pass_anchor_hex.is_empty() {
            last_pass_anchor = e.pass_anchor_hex.clone();
        }
    }

    let count = entries.len() as u64;
    if let Some(min_seq) = expected_min_seq {
        if count < min_seq {
            return SecuaAuditVerifyReport {
                ok: false,
                count,
                last_hash_hex: expected_prev,
                last_pass_anchor_hex: last_pass_anchor,
                break_seq_no: Some(count + 1),
                break_reason: Some(format!("truncation_rollback: {count} < {min_seq}")),
            };
        }
    }
    if let Some(exp_anchor) = expected_pass_anchor_hex {
        let norm = exp_anchor.trim().to_ascii_lowercase();
        if !norm.is_empty() && last_pass_anchor != norm {
            return SecuaAuditVerifyReport {
                ok: false,
                count,
                last_hash_hex: expected_prev,
                last_pass_anchor_hex: last_pass_anchor,
                break_seq_no: Some(count),
                break_reason: Some("cross_anchor_mismatch".into()),
            };
        }
    }

    SecuaAuditVerifyReport {
        ok: true,
        count,
        last_hash_hex: expected_prev,
        last_pass_anchor_hex: last_pass_anchor,
        break_seq_no: None,
        break_reason: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_pii_and_tokens_before_engraving() {
        let out = redact_audit_detail(
            "user alice@example.com failed with eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig123 secret=xyz 0123456789abcdef0123456789abcdef0123456789abcdef",
        );
        assert!(!out.contains("alice@example.com"));
        assert!(!out.contains("eyJhbGciOi"));
        assert!(!out.contains("secret=xyz"));
        assert!(!out.contains("0123456789abcdef0123456789abcdef"));
        assert!(out.contains("[REDACTED_EMAIL]"));
        assert!(out.contains("[REDACTED_JWT]"));
        assert!(out.contains("[REDACTED_SECRET]"));
        assert!(out.contains("[REDACTED_HEX]"));
    }

    #[test]
    fn chain_detects_single_bit_tamper_truncation_and_cross_anchor_mismatch() {
        let tmp = std::env::temp_dir().join(format!("secua_audit_test_{}.db", std::process::id()));
        let _ = fs::remove_file(&tmp);
        let key = [0x99u8; 32];

        let e1 = append_entry(
            &tmp,
            &key,
            1000,
            100,
            "AUDIT_INIT",
            "safe",
            "L22",
            "Secua Z2 initialized",
            "aa11",
        )
        .unwrap();
        let e2 = append_entry(
            &tmp,
            &key,
            2000,
            200,
            "TAMPER_LOCKDOWN",
            "critical",
            "L6",
            "Frida detected for user@example.com",
            "bb22",
        )
        .unwrap();
        assert_eq!(e2.prev_hash_hex, e1.entry_hash_hex);
        assert!(!e2.detail.contains("user@example.com"));

        // Clean verify + cross-anchor check passes
        let ok = verify_chain(&tmp, &key, Some(2), Some("bb22"));
        assert!(ok.ok, "{ok:?}");
        assert_eq!(ok.count, 2);

        // Wrong cross-anchor fails
        let bad_anchor = verify_chain(&tmp, &key, Some(2), Some("cc33"));
        assert!(!bad_anchor.ok);
        assert_eq!(
            bad_anchor.break_reason.as_deref(),
            Some("cross_anchor_mismatch")
        );

        // Truncation / rollback detected
        let truncated = verify_chain(&tmp, &key, Some(3), None);
        assert!(!truncated.ok);
        assert!(truncated
            .break_reason
            .unwrap()
            .starts_with("truncation_rollback"));

        // Wrong HMAC key detected
        let wrong_key = verify_chain(&tmp, &[0x11u8; 32], None, None);
        assert!(!wrong_key.ok);
        assert_eq!(wrong_key.break_reason.as_deref(), Some("mac_mismatch"));

        // Single-character tamper inside file detected
        let content = fs::read_to_string(&tmp).unwrap();
        let tampered = content.replacen("Secua Z2 initialized", "Secua Z2 TAMPERED...", 1);
        fs::write(&tmp, tampered).unwrap();
        let tam = verify_chain(&tmp, &key, None, None);
        assert!(!tam.ok);
        assert_eq!(tam.break_reason.as_deref(), Some("entry_hash_mismatch"));

        let _ = fs::remove_file(&tmp);
    }
}
