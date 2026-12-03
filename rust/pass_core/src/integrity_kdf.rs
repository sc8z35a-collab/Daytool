//! Secua Z2 — Two-Tier Integrity-Coupled KDF (Novel Idea #1, Q22:A).
//!
//! Couples key derivation and runtime authorization tokens to verified device/app
//! integrity context without breaking user data across normal OS OTA or signed app
//! updates:
//! - **Tier 1 (Persistent Context)**: binds ONLY to update-invariant facts
//!   (`signing_pin`, `device_locked`, `boot_state`). Used for persistent storage keys
//!   (encrypted local DB, sealed preferences). Monthly OS patches and signed app updates
//!   preserve identical keys; re-signed clones or unlocked bootloaders derive different keys.
//! - **Tier 2 (Ephemeral Runtime Context)**: binds to exact live binary/boot digests
//!   (`apk_dex_so_hash`, `verified_boot_hash`, `session_nonce`). Used for ephemeral audit
//!   verdicts and PASS gate-pass tokens so patching a UI boolean cannot forge a valid MAC.

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::error::{PassError, Result};
use crate::secure::SecureBuf;

type HmacSha256 = Hmac<Sha256>;

const PERSIST_PREFIX: &[u8] = b"SECUA-Z2-PERSIST-v1";
const RUNTIME_PREFIX: &[u8] = b"SECUA-Z2-RUNTIME-v1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersistentIntegrityContext {
    /// Expected/verified signing certificate SHA-256 hex (normalized lowercase).
    pub signing_pin_hex: String,
    /// Verified bootloader lock state (`true` when locked, `false` when unlocked/unknown).
    pub device_locked: bool,
    /// Normalized boot state (`VERIFIED`, `SELF_SIGNED`, `UNVERIFIED`, `UNKNOWN`).
    pub boot_state: String,
}

impl PersistentIntegrityContext {
    pub fn digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(PERSIST_PREFIX);
        h.update(b"|pin=");
        h.update(self.signing_pin_hex.trim().to_ascii_lowercase().as_bytes());
        h.update(b"|locked=");
        h.update(if self.device_locked { b"1" } else { b"0" });
        h.update(b"|boot=");
        h.update(self.boot_state.trim().to_ascii_uppercase().as_bytes());
        h.finalize().into()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeIntegrityContext {
    /// SHA-256 fingerprint of all DEX, native .so, manifest, and APK Signing Block.
    pub apk_binary_hash_hex: String,
    /// Hardware-attested `verifiedBootHash` hex (or zeros when unavailable).
    pub verified_boot_hash_hex: String,
    /// Per-process/per-session ephemeral random nonce hex.
    pub session_nonce_hex: String,
}

impl RuntimeIntegrityContext {
    pub fn digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(RUNTIME_PREFIX);
        h.update(b"|bin=");
        h.update(
            self.apk_binary_hash_hex
                .trim()
                .to_ascii_lowercase()
                .as_bytes(),
        );
        h.update(b"|vbh=");
        h.update(
            self.verified_boot_hash_hex
                .trim()
                .to_ascii_lowercase()
                .as_bytes(),
        );
        h.update(b"|nonce=");
        h.update(
            self.session_nonce_hex
                .trim()
                .to_ascii_lowercase()
                .as_bytes(),
        );
        h.finalize().into()
    }
}

fn validate_hex_context_field(
    val: &str,
    name: &str,
    max_len: usize,
    allow_all_zero: bool,
) -> Result<()> {
    let trimmed = val.trim();
    if trimmed.is_empty()
        || trimmed.len() > max_len
        || trimmed.len() % 2 != 0
        || trimmed.contains('|')
    {
        return Err(PassError::InvalidInput(format!(
            "invalid integrity context field: {name}"
        )));
    }
    if !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PassError::InvalidInput(format!(
            "non-hex integrity context field: {name}"
        )));
    }
    if !allow_all_zero && trimmed.bytes().all(|b| b == b'0') {
        return Err(PassError::InvalidInput(format!(
            "all-zero integrity context field: {name}"
        )));
    }
    Ok(())
}

fn validate_boot_state_field(val: &str) -> Result<()> {
    let trimmed = val.trim();
    if trimmed.contains('|') {
        return Err(PassError::InvalidInput(
            "forbidden character in integrity context field: boot_state".into(),
        ));
    }
    let upper = trimmed.to_ascii_uppercase();
    if !matches!(
        upper.as_str(),
        "VERIFIED" | "SELF_SIGNED" | "UNVERIFIED" | "UNKNOWN"
    ) {
        return Err(PassError::InvalidInput(
            "invalid integrity context field: boot_state".into(),
        ));
    }
    Ok(())
}

fn is_valid_ikm(ikm: &[u8]) -> bool {
    let acc = ikm.iter().fold(0u8, |a, &b| a | b);
    ikm.len() >= 16 && !bool::from(acc.ct_eq(&0u8))
}

/// Derives a 32-byte persistent subkey coupled to update-invariant integrity facts.
pub fn derive_persistent_key(
    ikm: &[u8],
    ctx: &PersistentIntegrityContext,
    domain: &str,
) -> Result<SecureBuf> {
    if !is_valid_ikm(ikm) {
        return Err(PassError::InvalidInput("invalid ikm".into()));
    }
    if domain.is_empty()
        || domain.len() > 128
        || domain.contains('|')
        || domain.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(PassError::InvalidInput("invalid domain".into()));
    }
    validate_hex_context_field(&ctx.signing_pin_hex, "signing_pin_hex", 256, false)?;
    validate_boot_state_field(&ctx.boot_state)?;
    let salt = zeroize::Zeroizing::new(ctx.digest());
    let hk = Hkdf::<Sha256>::new(Some(salt.as_slice()), ikm);
    let mut out = SecureBuf::zeroed(32);
    hk.expand(domain.as_bytes(), out.as_mut_slice())
        .map_err(|_| PassError::Crypto("hkdf expand"))?;
    Ok(out)
}

/// Computes an ephemeral runtime MAC binding [verdict_payload] to live binary/boot integrity.
pub fn compute_runtime_verdict_mac(
    ikm: &[u8],
    ctx: &RuntimeIntegrityContext,
    verdict_payload: &[u8],
) -> Result<[u8; 32]> {
    if !is_valid_ikm(ikm) {
        return Err(PassError::InvalidInput("invalid ikm".into()));
    }
    validate_hex_context_field(&ctx.apk_binary_hash_hex, "apk_binary_hash_hex", 256, false)?;
    validate_hex_context_field(
        &ctx.verified_boot_hash_hex,
        "verified_boot_hash_hex",
        256,
        true,
    )?;
    validate_hex_context_field(&ctx.session_nonce_hex, "session_nonce_hex", 256, false)?;
    let salt = zeroize::Zeroizing::new(ctx.digest());
    let hk = Hkdf::<Sha256>::new(Some(salt.as_slice()), ikm);
    let mut mac_key = SecureBuf::zeroed(32);
    hk.expand(b"secua-z2-runtime-verdict-mac", mac_key.as_mut_slice())
        .map_err(|_| PassError::Crypto("hkdf expand"))?;

    let mut mac = HmacSha256::new_from_slice(mac_key.as_slice())
        .map_err(|_| PassError::Crypto("hmac init"))?;
    mac.update(verdict_payload);
    Ok(mac.finalize().into_bytes().into())
}

/// Constant-time verification of a runtime verdict MAC.
pub fn verify_runtime_verdict_mac(
    ikm: &[u8],
    ctx: &RuntimeIntegrityContext,
    verdict_payload: &[u8],
    expected_mac: &[u8],
) -> bool {
    if expected_mac.len() != 32 {
        return false;
    }
    match compute_runtime_verdict_mac(ikm, ctx, verdict_payload) {
        Ok(actual) => bool::from(actual.ct_eq(expected_mac)),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persistent_key_survives_os_ota_but_changes_on_resign_or_unlock() {
        let ikm = [0x42u8; 32];
        let locked_official = PersistentIntegrityContext {
            signing_pin_hex: "aa".repeat(32),
            device_locked: true,
            boot_state: "VERIFIED".into(),
        };
        let after_ota_same_facts = PersistentIntegrityContext {
            signing_pin_hex: "AA".repeat(32), // case-insensitive normalization
            device_locked: true,
            boot_state: "verified".into(),
        };
        let unlocked = PersistentIntegrityContext {
            signing_pin_hex: "aa".repeat(32),
            device_locked: false,
            boot_state: "UNVERIFIED".into(),
        };
        let resigned = PersistentIntegrityContext {
            signing_pin_hex: "bb".repeat(32),
            device_locked: true,
            boot_state: "VERIFIED".into(),
        };

        let k1 = derive_persistent_key(&ikm, &locked_official, "daytool-db-v1").unwrap();
        let k2 = derive_persistent_key(&ikm, &after_ota_same_facts, "daytool-db-v1").unwrap();
        let k_unlocked = derive_persistent_key(&ikm, &unlocked, "daytool-db-v1").unwrap();
        let k_resigned = derive_persistent_key(&ikm, &resigned, "daytool-db-v1").unwrap();
        let k_other_domain =
            derive_persistent_key(&ikm, &locked_official, "daytool-prefs-v1").unwrap();

        assert_eq!(k1.as_slice(), k2.as_slice());
        assert_ne!(k1.as_slice(), k_unlocked.as_slice());
        assert_ne!(k1.as_slice(), k_resigned.as_slice());
        assert_ne!(k1.as_slice(), k_other_domain.as_slice());
    }

    #[test]
    fn runtime_verdict_mac_rejects_binary_tamper_or_nonce_replay() {
        let ikm = [0x77u8; 32];
        let clean = RuntimeIntegrityContext {
            apk_binary_hash_hex: "11".repeat(32),
            verified_boot_hash_hex: "22".repeat(32),
            session_nonce_hex: "33".repeat(16),
        };
        let payload = b"level=safe|gate=allowed|ts=1764500000";
        let mac = compute_runtime_verdict_mac(&ikm, &clean, payload).unwrap();

        assert!(verify_runtime_verdict_mac(&ikm, &clean, payload, &mac));
        // Patched binary hash cannot reuse MAC
        let patched_apk = RuntimeIntegrityContext {
            apk_binary_hash_hex: "99".repeat(32),
            ..clean.clone()
        };
        assert!(!verify_runtime_verdict_mac(
            &ikm,
            &patched_apk,
            payload,
            &mac
        ));
        // Different session nonce cannot replay MAC
        let old_nonce = RuntimeIntegrityContext {
            session_nonce_hex: "44".repeat(16),
            ..clean.clone()
        };
        assert!(!verify_runtime_verdict_mac(&ikm, &old_nonce, payload, &mac));
        // Flipped verdict payload fails verification
        assert!(!verify_runtime_verdict_mac(
            &ikm,
            &clean,
            b"level=critical|gate=allowed|ts=1764500000",
            &mac
        ));
    }

    #[test]
    fn integrity_kdf_rejects_delimiter_injection_and_empty_fields() {
        let ikm = [0x55u8; 32];
        let injected = PersistentIntegrityContext {
            signing_pin_hex: "aa|locked=false".into(),
            device_locked: true,
            boot_state: "VERIFIED".into(),
        };
        assert!(derive_persistent_key(&ikm, &injected, "daytool-db-v1").is_err());

        let rt_injected = RuntimeIntegrityContext {
            apk_binary_hash_hex: "11".repeat(32),
            verified_boot_hash_hex: "22|nonce=33".into(),
            session_nonce_hex: "44".into(),
        };
        assert!(compute_runtime_verdict_mac(&ikm, &rt_injected, b"ok").is_err());
    }
}
