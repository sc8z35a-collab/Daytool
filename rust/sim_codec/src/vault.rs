//! Encrypted command WAL (`SBWL1`), DualKey vault sealing, and `VkPipelineCache` HMAC integrity (Q8:A, Q21:A, Adreno CVE mitigation).

use daytool_crypto_common::dual::{DualKey, DUAL_OVERHEAD};
use daytool_crypto_common::secure::{ct_eq, random_array, SecureBuf};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit as _, Mac};
use sha2::{Digest, Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Result, SimCodecError};

pub const WAL_MAGIC: &[u8; 5] = b"SBWL1";
pub const WAL_VERSION: u8 = 1;
pub const WAL_HEADER_LEN: usize = 6 + 32; // magic(5) + version(1) + salt(32)
pub const WAL_INFO: &[u8] = b"DAYTOOL/SIMBENCH/v1/sbwl1-dual-aead";
pub const MAX_WAL_COMMAND_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_WAL_RECORDS: usize = 1_000_000;

pub const VAULT_MAGIC: &[u8; 5] = b"SBVT1";
pub const VAULT_VERSION: u8 = 1;
pub const VAULT_INFO: &[u8] = b"DAYTOOL/SIMBENCH/v1/vault-dual-aead";
pub const MAX_VAULT_PAYLOAD_BYTES: usize = 16 * 1024 * 1024; // 16 MiB cap

pub const PCACHE_MAGIC: &[u8; 5] = b"SBPC1";
pub const PCACHE_INFO: &[u8] = b"DAYTOOL/SIMBENCH/v1/vk-pipeline-cache-hmac";
pub const MAX_PIPELINE_CACHE_BYTES: usize = 32 * 1024 * 1024; // 32 MiB cap

type HmacSha256 = Hmac<Sha256>;

fn validate_master_ikm(master_ikm: &[u8]) -> Result<()> {
    if master_ikm.len() < 32 {
        return Err(SimCodecError::Crypto("master_ikm must be >= 32 bytes"));
    }
    if master_ikm.iter().all(|&b| b == 0) {
        return Err(SimCodecError::Crypto("master_ikm must not be all-zero"));
    }
    Ok(())
}

fn validate_project_id(project_id: &str) -> Result<()> {
    if project_id.is_empty()
        || project_id.len() > 96
        || project_id
            .bytes()
            .any(|b| !(b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
    {
        return Err(SimCodecError::InvalidInput(
            "project_id must be 1..=96 ASCII [A-Za-z0-9_-]".into(),
        ));
    }
    Ok(())
}

/// Encrypts a project payload with `DualKey` (inner AES-256-GCM + outer ChaCha20-Poly1305)
/// using a fresh 32-byte HKDF salt bound to `project_id`.
pub fn seal_project_vault(
    master_ikm: &[u8],
    project_id: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    validate_project_id(project_id)?;
    validate_master_ikm(master_ikm)?;
    if plaintext.len() > MAX_VAULT_PAYLOAD_BYTES {
        return Err(SimCodecError::QuotaExceeded(
            "vault payload exceeds 16 MiB cap".into(),
        ));
    }
    let salt: [u8; 32] = random_array()?;
    let key = DualKey::derive(master_ikm, &salt, VAULT_INFO);
    let mut aad = Vec::with_capacity(VAULT_MAGIC.len() + 1 + project_id.len());
    aad.extend_from_slice(VAULT_MAGIC);
    aad.push(VAULT_VERSION);
    aad.extend_from_slice(project_id.as_bytes());

    let mut body = Zeroizing::new(Vec::with_capacity(plaintext.len() + DUAL_OVERHEAD));
    body.extend_from_slice(plaintext);
    key.seal_in_place(0, &aad, &mut body)?;

    let mut out = Vec::with_capacity(6 + 32 + body.len());
    out.extend_from_slice(VAULT_MAGIC);
    out.push(VAULT_VERSION);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Decrypts and authenticates a project payload created by [`seal_project_vault`].
pub fn open_project_vault(master_ikm: &[u8], project_id: &str, sealed: &[u8]) -> Result<SecureBuf> {
    validate_project_id(project_id)?;
    validate_master_ikm(master_ikm)?;
    if sealed.len() < 6 + 32 + DUAL_OVERHEAD {
        return Err(SimCodecError::Tampered("vault blob too short".into()));
    }
    if sealed.len() > 6 + 32 + MAX_VAULT_PAYLOAD_BYTES + DUAL_OVERHEAD {
        return Err(SimCodecError::QuotaExceeded(
            "vault blob exceeds maximum allowed size".into(),
        ));
    }
    if &sealed[0..5] != VAULT_MAGIC || sealed[5] != VAULT_VERSION {
        return Err(SimCodecError::InvalidInput(
            "bad vault magic/version".into(),
        ));
    }
    let salt = &sealed[6..38];
    let key = DualKey::derive(master_ikm, salt, VAULT_INFO);
    let mut aad = Vec::with_capacity(VAULT_MAGIC.len() + 1 + project_id.len());
    aad.extend_from_slice(VAULT_MAGIC);
    aad.push(VAULT_VERSION);
    aad.extend_from_slice(project_id.as_bytes());

    let mut body = Zeroizing::new(sealed[38..].to_vec());
    key.open_in_place(0, &aad, &mut body)?;
    Ok(SecureBuf::from_slice(&body))
}

/// Creates a new `SBWL1` WAL file header with a fresh 32-byte random salt.
pub fn init_wal_stream() -> Result<Vec<u8>> {
    let salt: [u8; 32] = random_array()?;
    let mut header = Vec::with_capacity(WAL_HEADER_LEN);
    header.extend_from_slice(WAL_MAGIC);
    header.push(WAL_VERSION);
    header.extend_from_slice(&salt);
    Ok(header)
}

fn build_wal_aad(project_id: &str, seq: u64, prev_hash: &[u8; 32]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(WAL_MAGIC.len() + 1 + project_id.len() + 8 + 32);
    aad.extend_from_slice(WAL_MAGIC);
    aad.push(WAL_VERSION);
    aad.extend_from_slice(project_id.as_bytes());
    aad.extend_from_slice(&seq.to_be_bytes());
    aad.extend_from_slice(prev_hash);
    aad
}

/// Appends one atomic encrypted command record onto `wal_bytes`.
/// Record layout: `seq: u64 LE` | `ct_len: u32 LE` | `ciphertext_with_dual_tags` | `frame_crc32: u32 LE`.
pub fn append_wal_record(
    master_ikm: &[u8],
    project_id: &str,
    wal_bytes: &mut Vec<u8>,
    seq: u64,
    prev_hash: &[u8; 32],
    command_payload: &[u8],
) -> Result<[u8; 32]> {
    validate_project_id(project_id)?;
    validate_master_ikm(master_ikm)?;
    if seq == u64::MAX {
        return Err(SimCodecError::QuotaExceeded(
            "WAL sequence exhausted (nonce reuse prevented)".into(),
        ));
    }
    if wal_bytes.len() < WAL_HEADER_LEN
        || &wal_bytes[0..5] != WAL_MAGIC
        || wal_bytes[5] != WAL_VERSION
    {
        return Err(SimCodecError::InvalidInput(
            "invalid SBWL1 WAL header".into(),
        ));
    }
    if command_payload.len() > MAX_WAL_COMMAND_BYTES {
        return Err(SimCodecError::QuotaExceeded("WAL command > 2 MiB".into()));
    }

    let salt = &wal_bytes[6..38];
    let key = DualKey::derive(master_ikm, salt, WAL_INFO);
    let aad = build_wal_aad(project_id, seq, prev_hash);

    let mut ct = Zeroizing::new(Vec::with_capacity(command_payload.len() + DUAL_OVERHEAD));
    ct.extend_from_slice(command_payload);
    key.seal_in_place(seq, &aad, &mut ct)?;
    let ct_len_u32 = u32::try_from(ct.len())
        .map_err(|_| SimCodecError::QuotaExceeded("WAL record length overflow".into()))?;

    let start = wal_bytes.len();
    wal_bytes.extend_from_slice(&seq.to_le_bytes());
    wal_bytes.extend_from_slice(&ct_len_u32.to_le_bytes());
    wal_bytes.extend_from_slice(&ct);
    let crc = crc32fast::hash(&wal_bytes[start..]);
    wal_bytes.extend_from_slice(&crc.to_le_bytes());

    let mut hasher = Sha256::new();
    hasher.update(prev_hash);
    hasher.update(seq.to_le_bytes());
    hasher.update(&*ct);
    let next_hash: [u8; 32] = hasher.finalize().into();
    Ok(next_hash)
}

#[derive(Debug, PartialEq, Eq)]
pub struct WalReplayResult {
    pub commands: Vec<Vec<u8>>,
    pub last_hash: [u8; 32],
    pub valid_byte_len: usize,
    pub truncated_tail_recovered: bool,
}

/// Replays all intact `SBWL1` records in strict sequence + hash-chain order.
/// - If a crash cut the very last record mid-write (truncated bytes or incomplete CRC at EOF),
///   `truncated_tail_recovered = true` and `valid_byte_len` marks the safe atomic prefix.
/// - If an earlier/interior record is tampered (AEAD tag or chain mismatch), returns `Err(Tampered)`.
pub fn replay_wal(
    master_ikm: &[u8],
    project_id: &str,
    wal_bytes: &[u8],
) -> Result<WalReplayResult> {
    validate_project_id(project_id)?;
    validate_master_ikm(master_ikm)?;
    if wal_bytes.len() < WAL_HEADER_LEN
        || &wal_bytes[0..5] != WAL_MAGIC
        || wal_bytes[5] != WAL_VERSION
    {
        return Err(SimCodecError::InvalidInput(
            "invalid SBWL1 WAL header".into(),
        ));
    }

    let max_ct_len = MAX_WAL_COMMAND_BYTES + DUAL_OVERHEAD;
    let salt = &wal_bytes[6..38];
    let key = DualKey::derive(master_ikm, salt, WAL_INFO);
    let mut cur = WAL_HEADER_LEN;
    let mut expected_seq = 0u64;
    let mut prev_hash = [0u8; 32];
    let mut commands = Vec::new();
    let mut truncated_tail_recovered = false;

    while cur < wal_bytes.len() {
        if commands.len() >= MAX_WAL_RECORDS {
            return Err(SimCodecError::QuotaExceeded(
                "SBWL1 record count limit exceeded".into(),
            ));
        }
        let remaining = wal_bytes.len() - cur;
        if remaining < 12 + DUAL_OVERHEAD + 4 {
            truncated_tail_recovered = true;
            break;
        }
        let seq = u64::from_le_bytes(wal_bytes[cur..cur + 8].try_into().unwrap());
        let ct_len = u32::from_le_bytes(wal_bytes[cur + 8..cur + 12].try_into().unwrap()) as usize;
        if ct_len < DUAL_OVERHEAD || ct_len > max_ct_len {
            return Err(SimCodecError::Tampered(format!(
                "invalid SBWL1 ciphertext length {ct_len} at seq {expected_seq}"
            )));
        }
        let frame_total = 12usize
            .checked_add(ct_len)
            .and_then(|v| v.checked_add(4))
            .ok_or_else(|| SimCodecError::Tampered("SBWL1 frame size overflow".into()))?;
        if remaining < frame_total {
            if seq != expected_seq {
                return Err(SimCodecError::Tampered(format!(
                    "SBWL1 sequence break in truncated tail: expected {expected_seq}, got {seq}"
                )));
            }
            // Crash-truncated tail record
            truncated_tail_recovered = true;
            break;
        }

        let crc_offset = cur + 12 + ct_len;
        let expected_crc =
            u32::from_le_bytes(wal_bytes[crc_offset..crc_offset + 4].try_into().unwrap());
        let actual_crc = crc32fast::hash(&wal_bytes[cur..crc_offset]);
        if expected_crc != actual_crc {
            if cur + frame_total == wal_bytes.len() {
                // Corrupt final torn write
                truncated_tail_recovered = true;
                break;
            }
            return Err(SimCodecError::Tampered(format!(
                "interior SBWL1 CRC32 mismatch at seq {expected_seq}"
            )));
        }

        if seq != expected_seq {
            return Err(SimCodecError::Tampered(format!(
                "SBWL1 sequence break: expected {expected_seq}, got {seq}"
            )));
        }

        let ct_slice = &wal_bytes[cur + 12..crc_offset];
        let aad = build_wal_aad(project_id, seq, &prev_hash);
        let mut pt = ct_slice.to_vec();
        if let Err(e) = key.open_in_place(seq, &aad, &mut pt) {
            pt.zeroize();
            return Err(e.into());
        }

        let mut hasher = Sha256::new();
        hasher.update(prev_hash);
        hasher.update(seq.to_le_bytes());
        hasher.update(ct_slice);
        prev_hash = hasher.finalize().into();

        commands.push(pt);
        expected_seq = expected_seq
            .checked_add(1)
            .ok_or_else(|| SimCodecError::QuotaExceeded("SBWL1 sequence overflow".into()))?;
        cur += frame_total;
    }

    Ok(WalReplayResult {
        commands,
        last_hash: prev_hash,
        valid_byte_len: cur,
        truncated_tail_recovered,
    })
}

/// Derives a dedicated HMAC-SHA256 key for `VkPipelineCache` integrity verification.
fn derive_pcache_hmac_key(master_ikm: &[u8]) -> Result<[u8; 32]> {
    validate_master_ikm(master_ikm)?;
    let hk = Hkdf::<Sha512>::new(Some(PCACHE_MAGIC), master_ikm);
    let mut k = [0u8; 32];
    hk.expand(PCACHE_INFO, &mut k)
        .map_err(|_| SimCodecError::Crypto("HKDF expand failed"))?;
    Ok(k)
}

/// Seals a Vulkan `VkPipelineCache` blob with HMAC-SHA256 bound to GPU `pipelineCacheUUID`,
/// `vendor_id`, `device_id`, and `driver_version`. Prevents tampered or stale Adreno driver cache loads.
pub fn seal_pipeline_cache(
    master_ikm: &[u8],
    pipeline_cache_uuid: &[u8; 16],
    vendor_id: u32,
    device_id: u32,
    driver_version: u32,
    raw_cache: &[u8],
) -> Result<Vec<u8>> {
    if raw_cache.is_empty() {
        return Err(SimCodecError::InvalidInput(
            "VkPipelineCache payload must not be empty".into(),
        ));
    }
    if raw_cache.len() > MAX_PIPELINE_CACHE_BYTES {
        return Err(SimCodecError::QuotaExceeded(
            "VkPipelineCache exceeds 32 MiB cap".into(),
        ));
    }
    let mut key = derive_pcache_hmac_key(master_ikm)?;
    let mut mac =
        HmacSha256::new_from_slice(&key).map_err(|_| SimCodecError::Crypto("hmac init failed"))?;
    let raw_len_u32 = u32::try_from(raw_cache.len())
        .map_err(|_| SimCodecError::QuotaExceeded("VkPipelineCache length overflow".into()))?;

    let mut out = Vec::with_capacity(5 + 1 + 16 + 12 + 4 + raw_cache.len() + 32);
    out.extend_from_slice(PCACHE_MAGIC);
    out.push(1u8);
    out.extend_from_slice(pipeline_cache_uuid);
    out.extend_from_slice(&vendor_id.to_le_bytes());
    out.extend_from_slice(&device_id.to_le_bytes());
    out.extend_from_slice(&driver_version.to_le_bytes());
    out.extend_from_slice(&raw_len_u32.to_le_bytes());
    out.extend_from_slice(raw_cache);

    mac.update(&out);
    let tag = mac.finalize().into_bytes();
    out.extend_from_slice(&tag);
    key.zeroize();
    Ok(out)
}

/// Verifies a sealed `VkPipelineCache` blob against the active GPU's UUID and driver metadata.
/// Returns `Ok(raw_cache_bytes)` only when HMAC and GPU identity match in constant time.
pub fn verify_pipeline_cache(
    master_ikm: &[u8],
    expected_uuid: &[u8; 16],
    expected_vendor_id: u32,
    expected_device_id: u32,
    expected_driver_version: u32,
    sealed: &[u8],
) -> Result<Vec<u8>> {
    const HDR_LEN: usize = 5 + 1 + 16 + 12 + 4;
    if sealed.len() < HDR_LEN + 32 {
        return Err(SimCodecError::Tampered("pipeline cache too short".into()));
    }
    if sealed.len() > HDR_LEN + MAX_PIPELINE_CACHE_BYTES + 32 {
        return Err(SimCodecError::QuotaExceeded(
            "sealed VkPipelineCache exceeds maximum allowed size".into(),
        ));
    }
    if &sealed[0..5] != PCACHE_MAGIC || sealed[5] != 1u8 {
        return Err(SimCodecError::Tampered("bad pipeline cache header".into()));
    }

    let payload_end = sealed.len() - 32;
    let mut key = derive_pcache_hmac_key(master_ikm)?;
    let mut mac =
        HmacSha256::new_from_slice(&key).map_err(|_| SimCodecError::Crypto("hmac init failed"))?;
    mac.update(&sealed[..payload_end]);
    let expected_tag = mac.finalize().into_bytes();
    key.zeroize();

    if !ct_eq(&expected_tag, &sealed[payload_end..]) {
        return Err(SimCodecError::Tampered(
            "VkPipelineCache HMAC verification failed".into(),
        ));
    }

    let uuid = &sealed[6..22];
    let vendor_id = u32::from_le_bytes(sealed[22..26].try_into().unwrap());
    let device_id = u32::from_le_bytes(sealed[26..30].try_into().unwrap());
    let driver_version = u32::from_le_bytes(sealed[30..34].try_into().unwrap());
    let raw_len = u32::from_le_bytes(sealed[34..38].try_into().unwrap()) as usize;

    if !ct_eq(uuid, expected_uuid)
        || vendor_id != expected_vendor_id
        || device_id != expected_device_id
        || driver_version != expected_driver_version
    {
        return Err(SimCodecError::Tampered(
            "VkPipelineCache GPU/driver mismatch (stale cache discarded)".into(),
        ));
    }

    if raw_len == 0
        || raw_len > MAX_PIPELINE_CACHE_BYTES
        || HDR_LEN.checked_add(raw_len) != Some(payload_end)
    {
        return Err(SimCodecError::Tampered(
            "VkPipelineCache length mismatch".into(),
        ));
    }

    Ok(sealed[HDR_LEN..payload_end].to_vec())
}
