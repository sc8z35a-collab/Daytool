//! Stateless `.cdsave` portable snapshot codec for Cash Drive APP (Q21:A / Q28:A).
//!
//! Security boundary:
//! - Completely stateless and isolated from Bucket PASS vault keys, state, or locks.
//! - Zero network access (inherits `daytool_crypto_common` zero-network invariant).
//! - Uses RFC 9106 Argon2id (passphrase-derived, zeroized working memory) -> HKDF-SHA-512
//!   -> heterogeneous dual AEAD (inner AES-256-GCM + outer RFC 8439 ChaCha20-Poly1305)
//!   with full header authentication (AAD) and domain separation
//!   `daytool.cash_drive.snapshot.v1`.

use daytool_crypto_common::dual::{DualKey, DUAL_OVERHEAD};
use getrandom::fill as os_random;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{PassError, Result};
use crate::kdf::{argon2id, KdfParams};

pub const MAGIC: &[u8; 5] = b"CDSV1";
pub const FORMAT_VERSION: u8 = 1;
pub const SALT_LEN: usize = 32;
pub const HEADER_FIXED_LEN: usize = 5 + 1 + 4 + 4 + 4 + SALT_LEN + 2; // 52 bytes
pub const MAX_ENTRY_ID_LEN: usize = 64;
pub const MAX_SNAPSHOT_PLAINTEXT_BYTES: usize = 64 * 1024 * 1024; // 64 MiB
pub const MAX_OPEN_M_KIB: u32 = 512 * 1024; // 512 MiB cap against DoS headers
pub const MIN_PASSPHRASE_BYTES: usize = 8;
pub const MAX_PASSPHRASE_BYTES: usize = 1024;

const KDF_INFO: &[u8] = b"daytool.cash_drive.snapshot.v1";

/// Balanced portable Argon2id defaults for `.cdsave` export (64 MiB, t=3, p=4).
pub const SNAPSHOT_KDF_PARAMS: KdfParams = KdfParams {
    m_kib: 64 * 1024,
    t_cost: 3,
    p_lanes: 4,
};

fn validate_entry_id(entry_id: &str) -> Result<()> {
    let bytes = entry_id.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_ENTRY_ID_LEN {
        return Err(PassError::InvalidInput(
            "invalid cash_drive entry_id length".into(),
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
    {
        return Err(PassError::InvalidInput(
            "invalid cash_drive entry_id chars".into(),
        ));
    }
    Ok(())
}

/// Seals `plaintext` into a `.cdsave` (`CDSV1`) container using [`SNAPSHOT_KDF_PARAMS`].
pub fn seal_snapshot(entry_id: &str, passphrase: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    seal_snapshot_with_params(entry_id, passphrase, plaintext, SNAPSHOT_KDF_PARAMS)
}

/// Seals `plaintext` with explicit Argon2id `params` (used by unit tests for fast vectors).
pub fn seal_snapshot_with_params(
    entry_id: &str,
    passphrase: &[u8],
    plaintext: &[u8],
    params: KdfParams,
) -> Result<Vec<u8>> {
    validate_entry_id(entry_id)?;
    if passphrase.len() < MIN_PASSPHRASE_BYTES || passphrase.len() > MAX_PASSPHRASE_BYTES {
        return Err(PassError::InvalidInput(
            "snapshot passphrase length out of range".into(),
        ));
    }
    if plaintext.len() > MAX_SNAPSHOT_PLAINTEXT_BYTES {
        return Err(PassError::InvalidInput(
            "snapshot plaintext exceeds 64 MiB cap".into(),
        ));
    }
    params.validate()?;
    if params.m_kib > MAX_OPEN_M_KIB || params.t_cost > 32 {
        return Err(PassError::InvalidInput(
            "snapshot argon2 params exceed safety cap".into(),
        ));
    }

    let mut salt = Zeroizing::new([0u8; SALT_LEN]);
    os_random(salt.as_mut()).map_err(|_| PassError::Crypto("os_rng"))?;

    let entry_bytes = entry_id.as_bytes();
    let mut header = Vec::with_capacity(HEADER_FIXED_LEN + entry_bytes.len());
    header.extend_from_slice(MAGIC);
    header.push(FORMAT_VERSION);
    header.extend_from_slice(&params.m_kib.to_be_bytes());
    header.extend_from_slice(&params.t_cost.to_be_bytes());
    header.extend_from_slice(&params.p_lanes.to_be_bytes());
    header.extend_from_slice(salt.as_slice());
    header.extend_from_slice(&(entry_bytes.len() as u16).to_be_bytes());
    header.extend_from_slice(entry_bytes);

    let derived = argon2id(passphrase, &[], salt.as_slice(), params, 32)?;
    let dual = DualKey::derive(derived.as_slice(), salt.as_slice(), KDF_INFO);

    let body_cap = plaintext
        .len()
        .checked_add(DUAL_OVERHEAD)
        .ok_or_else(|| PassError::InvalidInput("snapshot body size overflow".into()))?;
    let mut body_raw = Vec::new();
    body_raw
        .try_reserve_exact(body_cap)
        .map_err(|_| PassError::InvalidInput("snapshot body allocation failed".into()))?;
    body_raw.extend_from_slice(plaintext);
    let mut body = Zeroizing::new(body_raw);
    dual.seal_in_place(0, &header, &mut body)
        .map_err(|_| PassError::Crypto("snapshot_seal"))?;

    let out_cap = header
        .len()
        .checked_add(body.len())
        .ok_or_else(|| PassError::InvalidInput("snapshot output size overflow".into()))?;
    let mut out = Vec::new();
    out.try_reserve_exact(out_cap)
        .map_err(|_| PassError::InvalidInput("snapshot output allocation failed".into()))?;
    out.extend_from_slice(&header);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Verified header metadata parsed from a `.cdsave` container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotHeader {
    pub version: u8,
    pub params: KdfParams,
    pub salt: [u8; SALT_LEN],
    pub entry_id: String,
    pub header_len: usize,
}

/// Parses and validates a `.cdsave` header without decrypting the payload.
pub fn parse_header(container: &[u8]) -> Result<SnapshotHeader> {
    if container.len() < HEADER_FIXED_LEN + DUAL_OVERHEAD {
        return Err(PassError::InvalidInput(
            "snapshot container truncated".into(),
        ));
    }
    if &container[0..5] != MAGIC {
        return Err(PassError::InvalidInput("snapshot magic mismatch".into()));
    }
    let version = container[5];
    if version != FORMAT_VERSION {
        return Err(PassError::InvalidInput(
            "unsupported snapshot version".into(),
        ));
    }
    let m_kib = u32::from_be_bytes([container[6], container[7], container[8], container[9]]);
    let t_cost = u32::from_be_bytes([container[10], container[11], container[12], container[13]]);
    let p_lanes = u32::from_be_bytes([container[14], container[15], container[16], container[17]]);
    let params = KdfParams {
        m_kib,
        t_cost,
        p_lanes,
    };
    params.validate()?;
    if params.m_kib > MAX_OPEN_M_KIB || params.t_cost > 32 {
        return Err(PassError::InvalidInput(
            "snapshot kdf params exceed safety cap".into(),
        ));
    }

    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&container[18..50]);

    let entry_id_len = u16::from_be_bytes([container[50], container[51]]) as usize;
    if entry_id_len == 0 || entry_id_len > MAX_ENTRY_ID_LEN {
        return Err(PassError::InvalidInput(
            "snapshot entry_id length invalid".into(),
        ));
    }
    let header_len = HEADER_FIXED_LEN
        .checked_add(entry_id_len)
        .ok_or_else(|| PassError::InvalidInput("snapshot header overflow".into()))?;
    let min_total = header_len
        .checked_add(DUAL_OVERHEAD)
        .ok_or_else(|| PassError::InvalidInput("snapshot size overflow".into()))?;
    if container.len() < min_total {
        return Err(PassError::InvalidInput(
            "snapshot container truncated at body".into(),
        ));
    }
    let payload_len = container
        .len()
        .checked_sub(min_total)
        .ok_or_else(|| PassError::InvalidInput("snapshot size underflow".into()))?;
    if payload_len > MAX_SNAPSHOT_PLAINTEXT_BYTES {
        return Err(PassError::InvalidInput(
            "snapshot payload exceeds 64 MiB cap".into(),
        ));
    }

    let entry_id = std::str::from_utf8(&container[HEADER_FIXED_LEN..header_len])
        .map_err(|_| PassError::InvalidInput("snapshot entry_id is not UTF-8".into()))?
        .to_string();
    validate_entry_id(&entry_id)?;

    Ok(SnapshotHeader {
        version,
        params,
        salt,
        entry_id,
        header_len,
    })
}

/// Opens and authenticates a `.cdsave` container.
///
/// If `expected_entry_id` is non-empty, opening fails closed unless it matches
/// the authenticated header's `entry_id`.
pub fn open_snapshot(
    expected_entry_id: &str,
    passphrase: &[u8],
    container: &[u8],
) -> Result<(String, Vec<u8>)> {
    if passphrase.is_empty() || passphrase.len() > MAX_PASSPHRASE_BYTES {
        return Err(PassError::InvalidInput(
            "snapshot passphrase length invalid".into(),
        ));
    }
    if !expected_entry_id.is_empty() {
        validate_entry_id(expected_entry_id)?;
    }
    let mut hdr = parse_header(container)?;
    let salt = Zeroizing::new(hdr.salt);
    hdr.salt.zeroize();
    if !expected_entry_id.is_empty() && hdr.entry_id != expected_entry_id {
        return Err(PassError::InvalidInput("snapshot entry_id mismatch".into()));
    }

    let derived = argon2id(passphrase, &[], salt.as_slice(), hdr.params, 32)?;
    let dual = DualKey::derive(derived.as_slice(), salt.as_slice(), KDF_INFO);

    let aad = &container[..hdr.header_len];
    let body_slice = &container[hdr.header_len..];
    let mut body_raw = Vec::new();
    body_raw
        .try_reserve_exact(body_slice.len())
        .map_err(|_| PassError::InvalidInput("snapshot body allocation failed".into()))?;
    body_raw.extend_from_slice(body_slice);
    let mut body = Zeroizing::new(body_raw);
    dual.open_in_place(0, aad, &mut body)
        .map_err(|_| PassError::Tampered("snapshot authentication failed".into()))?;

    let plaintext = std::mem::take(&mut *body);
    Ok((hdr.entry_id, plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAST_TEST_PARAMS: KdfParams = KdfParams {
        m_kib: 64,
        t_cost: 1,
        p_lanes: 1,
    };

    #[test]
    fn roundtrip_seals_and_opens_snapshot() {
        let payload = br#"{"schema":1,"kv":{"stage":"3","score":"42"}}"#;
        let sealed = seal_snapshot_with_params(
            "demo_game_01",
            b"correct-horse-99",
            payload,
            FAST_TEST_PARAMS,
        )
        .expect("seal");
        let (entry_id, opened) =
            open_snapshot("demo_game_01", b"correct-horse-99", &sealed).expect("open");
        assert_eq!(entry_id, "demo_game_01");
        assert_eq!(opened.as_slice(), payload);
    }

    #[test]
    fn rejects_wrong_passphrase_and_tampering() {
        let payload = b"opaque-save-blob";
        let sealed =
            seal_snapshot_with_params("retro_app", b"passphrase-1234", payload, FAST_TEST_PARAMS)
                .expect("seal");

        assert!(open_snapshot("retro_app", b"wrong-passphrase", &sealed).is_err());
        assert!(open_snapshot("other_app", b"passphrase-1234", &sealed).is_err());

        // Flip 1 bit in header (AAD)
        let mut header_tampered = sealed.clone();
        header_tampered[20] ^= 0x01;
        assert!(open_snapshot("retro_app", b"passphrase-1234", &header_tampered).is_err());

        // Flip 1 bit in ciphertext/tag
        let mut body_tampered = sealed.clone();
        let last = body_tampered.len() - 1;
        body_tampered[last] ^= 0x80;
        assert!(open_snapshot("retro_app", b"passphrase-1234", &body_tampered).is_err());
    }

    #[test]
    fn rejects_invalid_entry_id_short_passphrase_and_dos_header() {
        assert!(
            seal_snapshot_with_params("../escape", b"passphrase-1234", b"x", FAST_TEST_PARAMS)
                .is_err()
        );
        assert!(seal_snapshot_with_params("demo_1", b"short", b"x", FAST_TEST_PARAMS).is_err());

        let mut sealed =
            seal_snapshot_with_params("demo_1", b"passphrase-1234", b"x", FAST_TEST_PARAMS)
                .expect("seal");
        // Overwrite m_kib with 1 GiB (exceeds MAX_OPEN_M_KIB = 512 MiB)
        let huge = (1024 * 1024u32).to_be_bytes();
        sealed[6..10].copy_from_slice(&huge);
        assert!(parse_header(&sealed).is_err());
    }
}
