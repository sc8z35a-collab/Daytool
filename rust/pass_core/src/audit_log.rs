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
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::sync::{Mutex, OnceLock};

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
const MAX_REDACT_SCAN_BYTES: usize = 8 * 1024;
const MAX_AUDIT_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_AUDIT_LINE_BYTES: usize = 16 * 1024;
const MAX_AUDIT_ENTRIES: usize = 200_000;
const MAX_META_FIELD_LEN: usize = 64;
const MAX_ANCHOR_LEN: usize = 256;

fn is_valid_hmac_key(hmac_key: &[u8]) -> bool {
    let acc = hmac_key.iter().fold(0u8, |a, &b| a | b);
    hmac_key.len() >= 16 && !bool::from(acc.ct_eq(&0u8))
}

fn has_control_or_newline(s: &str) -> bool {
    s.chars().any(|c| c.is_control())
}

fn append_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

#[cfg(unix)]
struct FlockGuard(std::os::unix::io::RawFd);

#[cfg(unix)]
impl FlockGuard {
    fn lock_mode(file: &File, op: libc::c_int) -> std::io::Result<Self> {
        use std::os::unix::io::AsRawFd;
        let fd = file.as_raw_fd();
        loop {
            // SAFETY: valid open file descriptor for advisory flock.
            let rc = unsafe { libc::flock(fd, op) };
            if rc == 0 {
                return Ok(Self(fd));
            }
            let err = std::io::Error::last_os_error();
            if err.kind() != std::io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }

    fn lock(file: &File) -> std::io::Result<Self> {
        Self::lock_mode(file, libc::LOCK_EX)
    }

    fn lock_shared(file: &File) -> std::io::Result<Self> {
        Self::lock_mode(file, libc::LOCK_SH)
    }
}

#[cfg(unix)]
impl Drop for FlockGuard {
    fn drop(&mut self) {
        // SAFETY: fd remains open until caller drops File after guard drops.
        unsafe {
            libc::flock(self.0, libc::LOCK_UN);
        }
    }
}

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
    let mut scan_end = raw.len().min(MAX_REDACT_SCAN_BYTES);
    while scan_end > 0 && !raw.is_char_boundary(scan_end) {
        scan_end -= 1;
    }
    let bounded = &raw[..scan_end];
    let mut cleaned = String::with_capacity(bounded.len().min(MAX_DETAIL_CHARS));
    for ch in bounded.chars() {
        if ch.is_control() {
            cleaned.push(' ');
        } else {
            cleaned.push(ch);
        }
    }
    if cleaned.to_ascii_uppercase().contains("-----BEGIN") {
        return "[REDACTED_PEM]".to_string();
    }
    // Strip JWT-like 3-part tokens, emails, bearer/auth secrets, cookies, and long hex secrets.
    let mut redacted_tokens: Vec<String> = Vec::new();
    let mut redact_next_as_secret = false;
    let mut in_cookie_values = false;
    for tok in cleaned.split_whitespace() {
        let trimmed = tok.trim_matches(|c: char| matches!(c, ',' | ';' | '"' | '\'' | '(' | ')'));
        let lower = trimmed.to_ascii_lowercase();
        if redact_next_as_secret {
            redact_next_as_secret = false;
            if lower == "bearer" || lower == "basic" {
                redact_next_as_secret = true;
            }
            redacted_tokens.push("[REDACTED_SECRET]".to_string());
            continue;
        }
        if in_cookie_values {
            if trimmed.contains('=') {
                redacted_tokens.push("[REDACTED_SECRET]".to_string());
                continue;
            }
            in_cookie_values = false;
        }
        if trimmed.starts_with("eyJ") && trimmed.matches('.').count() == 2 {
            redacted_tokens.push("[REDACTED_JWT]".to_string());
        } else if trimmed.contains('@') && trimmed.contains('.') {
            redacted_tokens.push("[REDACTED_EMAIL]".to_string());
        } else if trimmed.len() >= 48 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
            redacted_tokens.push("[REDACTED_HEX]".to_string());
        } else if lower == "cookie:" {
            redact_next_as_secret = true;
            in_cookie_values = true;
            redacted_tokens.push("[REDACTED_SECRET]".to_string());
        } else if matches!(
            lower.as_str(),
            "bearer"
                | "basic"
                | "authorization:"
                | "x-api-key:"
                | "apikey:"
                | "api_key:"
                | "secret:"
                | "token:"
                | "password:"
                | "passwd:"
                | "passphrase:"
        ) {
            redact_next_as_secret = true;
            redacted_tokens.push("[REDACTED_SECRET]".to_string());
        } else if lower.starts_with("bearer")
            || lower.starts_with("basic:")
            || lower.contains("basic=")
            || lower.contains("password=")
            || lower.contains("passwd=")
            || lower.contains("passphrase=")
            || lower.contains("token=")
            || lower.contains("secret=")
            || lower.contains("api_key=")
            || lower.contains("apikey=")
            || lower.contains("cookie=")
            || lower.contains("authorization=")
            || lower.contains("authorization:")
            || lower.contains("x-api-key:")
            || lower.contains("cookie:")
            || lower.contains("password:")
            || lower.contains("passwd:")
            || lower.contains("passphrase:")
            || lower.contains("token:")
            || lower.contains("secret:")
            || lower.contains("api_key:")
            || lower.contains("apikey:")
        {
            if lower.contains("cookie:") {
                in_cookie_values = true;
            }
            redacted_tokens.push("[REDACTED_SECRET]".to_string());
        } else {
            redacted_tokens.push(tok.to_string());
        }
    }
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
    if !is_valid_hmac_key(hmac_key) {
        return Err(PassError::InvalidInput("invalid audit hmac key".into()));
    }
    let mut mac =
        HmacSha256::new_from_slice(hmac_key).map_err(|_| PassError::Crypto("audit hmac init"))?;
    mac.update(CHAIN_CTX);
    mac.update(entry_hash);
    Ok(mac.finalize().into_bytes().into())
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_line: usize,
) -> Result<usize> {
    buf.clear();
    let mut total = 0usize;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(total);
        }
        let newline_pos = available.iter().position(|&b| b == b'\n');
        let take = match newline_pos {
            Some(pos) => pos + 1,
            None => available.len(),
        };
        if total.saturating_add(take) > max_line {
            return Err(PassError::Format(
                "audit log line exceeds size limit".into(),
            ));
        }
        buf.extend_from_slice(&available[..take]);
        reader.consume(take);
        total += take;
        if newline_pos.is_some() {
            return Ok(total);
        }
    }
}

fn load_entries_from_file(f: &File) -> Result<Vec<SecuaAuditEntry>> {
    let meta = f.metadata()?;
    if !meta.file_type().is_file() {
        return Err(PassError::Format("audit log is not a regular file".into()));
    }
    if meta.len() > MAX_AUDIT_FILE_BYTES {
        return Err(PassError::Format("audit log exceeds size limit".into()));
    }
    let mut reader = BufReader::new(f.take(MAX_AUDIT_FILE_BYTES + 1));
    let mut entries = Vec::new();
    let mut total_bytes: u64 = 0;
    let mut line_bytes = Vec::with_capacity(512);
    let mut line_no = 0usize;
    loop {
        let n = read_bounded_line(&mut reader, &mut line_bytes, MAX_AUDIT_LINE_BYTES)?;
        if n == 0 {
            break;
        }
        line_no += 1;
        total_bytes = total_bytes.saturating_add(n as u64);
        if total_bytes > MAX_AUDIT_FILE_BYTES {
            return Err(PassError::Format("audit log exceeds size limit".into()));
        }
        let line = std::str::from_utf8(&line_bytes)
            .map_err(|_| PassError::Format(format!("audit line {line_no}: invalid utf-8")))?;
        if line.trim().is_empty() {
            continue;
        }
        if entries.len() >= MAX_AUDIT_ENTRIES {
            return Err(PassError::Format("audit log exceeds entry limit".into()));
        }
        let entry: SecuaAuditEntry = serde_json::from_str(line)
            .map_err(|e| PassError::Format(format!("audit line {line_no}: {e}")))?;
        entries.push(entry);
    }
    Ok(entries)
}

pub fn load_entries(path: &Path) -> Result<Vec<SecuaAuditEntry>> {
    let _proc_guard = append_lock().lock().unwrap_or_else(|p| p.into_inner());
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let f = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    #[cfg(unix)]
    let _file_lock = FlockGuard::lock_shared(&f)?;
    load_entries_from_file(&f)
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
    if event_code.is_empty()
        || event_code.len() > MAX_META_FIELD_LEN
        || has_control_or_newline(event_code)
    {
        return Err(PassError::InvalidInput("invalid event_code".into()));
    }
    if severity.len() > MAX_META_FIELD_LEN
        || layer.len() > MAX_META_FIELD_LEN
        || has_control_or_newline(severity)
        || has_control_or_newline(layer)
    {
        return Err(PassError::InvalidInput(
            "invalid audit metadata length or chars".into(),
        ));
    }
    let anchor = pass_anchor_hex.trim().to_ascii_lowercase();
    if anchor.len() > MAX_ANCHOR_LEN || !anchor.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PassError::InvalidInput("invalid pass_anchor_hex".into()));
    }
    if !is_valid_hmac_key(hmac_key) {
        return Err(PassError::InvalidInput("invalid audit hmac key".into()));
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let _proc_guard = append_lock().lock().unwrap_or_else(|p| p.into_inner());
    let mut opts = OpenOptions::new();
    opts.read(true).create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = opts.open(path)?;
    #[cfg(unix)]
    let _file_lock = FlockGuard::lock(&f)?;

    let cur_meta = f.metadata()?;
    if !cur_meta.file_type().is_file() {
        return Err(PassError::Format("audit log is not a regular file".into()));
    }
    let cur_len = cur_meta.len();
    let existing = load_entries_from_file(&f)?;
    if existing.len() >= MAX_AUDIT_ENTRIES {
        return Err(PassError::Format("audit log exceeds entry limit".into()));
    }
    let (seq_no, prev_hash_hex) = match existing.last() {
        Some(last) => {
            // Verify tail sequence, prev linkage, entry hash, and MAC before chaining onto it
            // so a corrupted tail or wrong-key append fails closed instead of extending an invalid chain.
            if last.seq_no != existing.len() as u64 {
                return Err(PassError::Tampered("corrupted audit tail sequence".into()));
            }
            if last.entry_hash_hex.len() != 128
                || last.mac_hex.len() != 64
                || last.prev_hash_hex.len() != 128
            {
                return Err(PassError::Tampered("corrupted audit tail format".into()));
            }
            let expected_tail_prev = if existing.len() == 1 {
                ZERO_HASH_HEX
            } else {
                existing[existing.len() - 2].entry_hash_hex.as_str()
            };
            if !bool::from(
                last.prev_hash_hex
                    .as_bytes()
                    .ct_eq(expected_tail_prev.as_bytes()),
            ) {
                return Err(PassError::Tampered("corrupted audit tail linkage".into()));
            }
            let recomputed = compute_entry_hash(
                last.seq_no,
                last.wall_time_ms,
                last.monotonic_ms,
                &last.event_code,
                &last.severity,
                &last.layer,
                &last.detail,
                &last.pass_anchor_hex,
                &last.prev_hash_hex,
            );
            let recomputed_hex = hex(&recomputed);
            if !bool::from(
                recomputed_hex
                    .as_bytes()
                    .ct_eq(last.entry_hash_hex.as_bytes()),
            ) {
                return Err(PassError::Tampered("corrupted audit tail hash".into()));
            }
            let tail_mac = compute_mac(hmac_key, &recomputed)?;
            if !bool::from(hex(&tail_mac).as_bytes().ct_eq(last.mac_hex.as_bytes())) {
                return Err(PassError::Tampered("corrupted audit tail mac".into()));
            }
            (
                last.seq_no
                    .checked_add(1)
                    .ok_or_else(|| PassError::Format("audit sequence overflow".into()))?,
                last.entry_hash_hex.clone(),
            )
        }
        None => (1, ZERO_HASH_HEX.to_string()),
    };
    let detail = redact_audit_detail(raw_detail);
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
    let mut line = serde_json::to_string(&entry).map_err(|e| PassError::Format(e.to_string()))?;
    line.push('\n');
    if line.len() > MAX_AUDIT_LINE_BYTES
        || cur_len.saturating_add(line.len() as u64) > MAX_AUDIT_FILE_BYTES
    {
        return Err(PassError::Format("audit log exceeds size limit".into()));
    }
    f.write_all(line.as_bytes())?;
    f.sync_all()?;
    if let Some(parent) = path.parent() {
        crate::util::sync_dir(parent);
    }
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
    if !is_valid_hmac_key(hmac_key) {
        return SecuaAuditVerifyReport {
            ok: false,
            count: 0,
            last_hash_hex: String::new(),
            last_pass_anchor_hex: String::new(),
            break_seq_no: Some(0),
            break_reason: Some("invalid_hmac_key".into()),
        };
    }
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
        if e.event_code.is_empty()
            || has_control_or_newline(&e.event_code)
            || has_control_or_newline(&e.severity)
            || has_control_or_newline(&e.layer)
            || has_control_or_newline(&e.detail)
            || e.pass_anchor_hex.len() > MAX_ANCHOR_LEN
            || !e.pass_anchor_hex.bytes().all(|b| b.is_ascii_hexdigit())
            || e.prev_hash_hex.len() != 128
            || e.entry_hash_hex.len() != 128
            || e.mac_hex.len() != 64
        {
            return SecuaAuditVerifyReport {
                ok: false,
                count: entries.len() as u64,
                last_hash_hex: expected_prev,
                last_pass_anchor_hex: last_pass_anchor,
                break_seq_no: Some(e.seq_no),
                break_reason: Some("malformed_entry_fields".into()),
            };
        }
        if !bool::from(e.prev_hash_hex.as_bytes().ct_eq(expected_prev.as_bytes())) {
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
        if !norm.is_empty() && !bool::from(last_pass_anchor.as_bytes().ct_eq(norm.as_bytes())) {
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

    #[test]
    fn redacts_bearer_and_cookie_headers_and_fails_close_on_short_key() {
        let out = redact_audit_detail(
            "Authorization: Bearer tok_live_abc123 Cookie: sid=secret999 api_key=sk_12345",
        );
        assert!(!out.contains("tok_live_abc123"), "{out}");
        assert!(!out.contains("secret999"), "{out}");
        assert!(!out.contains("sk_12345"), "{out}");

        let tmp = std::env::temp_dir().join(format!(
            "secua_audit_empty_{}.db",
            crate::util::new_id().unwrap()
        ));
        let _ = fs::remove_file(&tmp);
        let rep = verify_chain(&tmp, &[0u8; 4], None, None);
        assert!(!rep.ok);
        assert_eq!(rep.break_reason.as_deref(), Some("invalid_hmac_key"));
    }

    #[test]
    fn concurrent_append_preserves_valid_chain() {
        let tmp = std::env::temp_dir().join(format!(
            "secua_audit_conc_{}.db",
            crate::util::new_id().unwrap()
        ));
        let _ = fs::remove_file(&tmp);
        let key = [0x42u8; 32];
        std::thread::scope(|s| {
            for t in 0..4 {
                let p = tmp.clone();
                s.spawn(move || {
                    for i in 0..5 {
                        append_entry(
                            &p,
                            &key,
                            1000 + i,
                            i,
                            "CONC_EVT",
                            "safe",
                            "L1",
                            &format!("t{t}-{i}"),
                            "",
                        )
                        .unwrap();
                    }
                });
            }
        });
        let rep = verify_chain(&tmp, &key, Some(20), None);
        assert!(rep.ok, "{rep:?}");
        assert_eq!(rep.count, 20);
        let _ = fs::remove_file(&tmp);
    }
}
