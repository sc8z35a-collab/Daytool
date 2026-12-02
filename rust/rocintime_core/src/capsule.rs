//! High-level Rocin'Time v1.0 `.zip` (ZIP64 Store) capsule seal, mandatory readback
//! verification, non-decrypting scrub/repair (Idea 1), parallel bit-rot health gauge (Idea 10),
//! dual PQC manifest/WASM signing (Idea 9), and normal / carved / multi-copy merge unlock (Idea 8).

use std::io::Cursor;

use daytool_crypto_common::secure::{random_array, SecureBuf};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};

use crate::archive::{
    decode_archive, encode_archive_unpadded, pad_archive_csprng, sanitize_item, ArchiveInputItem,
    ArchiveRecoveredItem, EntryType,
};
use crate::container::{
    inspect_container_health, locate_or_carve_container, scrub_and_repair_containers,
    seal_rtime_container, unlock_and_decrypt_containers, ContainerHealthReport,
    SealContainerParams, Superblock,
};
use crate::error::{Result, RocinError};
use crate::kdf::{
    create_zero_oracle_slots, format_recovery_sheet, parse_recovery_sheet,
    unwrap_k_user_with_passphrase, unwrap_k_user_with_recovery, Argon2Config,
};
use crate::params::{
    quicknet_round_to_unix, CapsuleGeometry, LockDuration, ProtectionMode, DRAND_CHAIN_HASH_HEX,
    DRAND_DEFAULT_RELAYS, DRAND_NETWORK_ID, DRAND_PUBLIC_KEY_G2, DRAND_SCHEME_ID, FORMAT_VERSION,
    MAX_MEDIA_SIZE_MULTIPLIER, MAX_TEXT_SIZE_MULTIPLIER,
};
use crate::signing::{
    DualPqKeypair, DualPqPublicKey, DualPqSignature, CTX_MANIFEST_V1, CTX_WASM_V1,
};
use crate::tlock_ibe::{
    seal_k_time_with_pk, unseal_quicknet_k_time, BlsfulBackend, PairingBackend,
};
use crate::zip64::{Zip64Reader, Zip64Writer};

/// Embedded single-source formal specification (`SPEC_V1.md`, Idea 6).
pub const EMBEDDED_SPEC_V1_MD: &str = include_str!("../../../docs/rocintime/SPEC_V1.md");

/// Embedded single-source Known Answer Test vectors (`KAT_VECTORS.json`, Idea 6).
pub const EMBEDDED_KAT_VECTORS_JSON: &str =
    include_str!("../../../docs/rocintime/KAT_VECTORS.json");

/// Neutral, machine-friendly 2036 recovery guide embedded as `README_2036.txt`.
pub const README_2036_TEMPLATE: &str = "\
Rocin'Time v1.0 Digital Time Capsule (10-Year Fixed Lock)\n\
=========================================================\n\
This ZIP64 archive (Store / Method 0) contains a cryptographically time-locked capsule.\n\
Original filenames, file types, counts, and exact lengths are hidden inside `capsule.rtime`.\n\
\n\
How to unlock on or after `unlock_utc_unix` (see `manifest.json`):\n\
1. Obtain the 48-byte compressed BLS12-381 G1 beacon signature for `unlock_round` from\n\
   drand quicknet (chain_hash: 52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971):\n\
   - https://api.drand.sh/52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971/public/<unlock_round>\n\
   - https://drand.cloudflare.com/52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971/public/<unlock_round>\n\
2. Unlock using any of three independent paths:\n\
   (a) DAYTOOL / Rocin'Time app or standalone `rocintime-cli`\n\
   (b) Embedded `decryptor.wasm` (if present; verify ML-DSA-65 + SLH-DSA signature & SHA-512 first)\n\
       in a minimal-capability WASI runtime (no network, read-only input directory)\n\
   (c) Independent re-implementation directly from `SPEC_V1.md` + `KAT_VECTORS.json`.\n\
3. If the ZIP directory is damaged, feed the raw `.zip` file directly into carving mode.\n\
   If multiple damaged copies exist, supply all copies together to multi-copy merge rescue.\n";

/// IETF `aipref`-aligned neutral machine-readable preference declaration in `manifest.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiPreferences {
    pub standard: String,
    pub before_unlock_utc: String,
    pub after_unlock_utc: String,
}

impl Default for AiPreferences {
    fn default() -> Self {
        Self {
            standard: "ietf-aipref-draft".into(),
            before_unlock_utc: "no-ai-training, no-automated-analysis".into(),
            after_unlock_utc: "owner-authorized-decryption-assist-allowed".into(),
        }
    }
}

/// Hex-encoded Dual PQC signature block (ML-DSA-65 + SLH-DSA-SHA2-128s, Idea 9).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DualPqSigHex {
    pub mldsa65_sig_hex: String,
    pub slh_dsa_sha2_128s_sig_hex: String,
}

/// Optional metadata for embedded `decryptor.wasm` (Idea 2 + Idea 9).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmbeddedWasmMeta {
    pub filename: String,
    pub sha512_hex: String,
    pub size_bytes: u64,
    pub dual_pqc_signature: Option<DualPqSigHex>,
}

/// Public verification-only `manifest.json` core (zero original filename/type/count leakage).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestCore {
    pub format_version: u16,
    pub layer_depth: u8,
    pub capsule_id_hex: String,
    pub protection_mode: String,
    pub is_test_only_domain: bool,
    pub beacon_network: String,
    pub beacon_scheme: String,
    pub beacon_chain_hash: String,
    pub created_round: u64,
    pub unlock_round: u64,
    pub unlock_utc_unix: u64,
    pub geometry_tier: String,
    pub chunk_plain_bytes: usize,
    pub interleave_stripes: usize,
    pub fec_redundancy_percent: u8,
    pub capsule_rtime_bytes: u64,
    pub capsule_rtime_sha512_hex: String,
    pub capsule_merkle_root_hex: String,
    pub spec_sha256_hex: String,
    pub kat_sha256_hex: String,
    pub embedded_wasm: Option<EmbeddedWasmMeta>,
    pub ai_preferences: AiPreferences,
    pub default_relays: Vec<String>,
}

/// Complete `manifest.json` wrapper including optional Dual PQC signature over `ManifestCore`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapsuleManifest {
    pub core: ManifestCore,
    pub manifest_signer_mldsa65_pk_hex: Option<String>,
    pub manifest_signer_slh_dsa_pk_hex: Option<String>,
    pub manifest_dual_pqc_sig: Option<DualPqSigHex>,
}

/// User-supplied credentials for sealing a capsule.
pub enum SealSecret<'a> {
    /// Default 2-factor AND protection (`K_time` AND `K_user`).
    TwoFactorPassphrase {
        passphrase: &'a [u8],
        argon2: Argon2Config,
    },
    /// Opt-in timelock-only mode (requires explicit `acknowledge_non_pq_and_public_unlock = true`).
    TimelockOnly {
        acknowledge_non_pq_and_public_unlock: bool,
    },
}

/// User-supplied credentials for unlocking a capsule.
pub enum UnlockSecret<'a> {
    Passphrase(&'a [u8]),
    RecoverySheet(&'a [String; 4]),
    TimelockOnly,
}

/// Sealing configuration.
pub struct SealOptions<'a> {
    pub current_round: u64,
    pub lock_duration: LockDuration,
    pub secret: SealSecret<'a>,
    /// Override `drand` G2 public key (defaults to hardcoded `DRAND_PUBLIC_KEY_G2` when `None`).
    pub beacon_pk_g2_override: Option<[u8; 96]>,
    /// Optional lossless media sanitization (default `true`).
    pub sanitize_media: bool,
    /// Optional `decryptor.wasm` payload to embed (Idea 2).
    pub optional_wasm: Option<&'a [u8]>,
    /// Optional Dual PQC signer (ML-DSA-65 + SLH-DSA-SHA2-128s, Idea 9) for manifest & WASM.
    pub pqc_signer: Option<&'a DualPqKeypair>,
    /// Enforce storage budget (`<= 3.0x` media for `>= 60 KiB`, `<= 30.0x` text for `>= 10 KiB`).
    pub enforce_size_budget: bool,
}

/// Output produced by [`seal_capsule_zip`].
pub struct SealedCapsuleOutput {
    pub zip_bytes: Vec<u8>,
    pub manifest: CapsuleManifest,
    /// Printable 4-line Crockford Base32 256-bit recovery sheet (present in TwoFactorAnd mode).
    pub recovery_sheet: Option<[String; 4]>,
    /// Verified readback health report produced immediately after export.
    pub readback_health: ContainerHealthReport,
}

/// Output produced by [`unlock_capsule_zip`] or [`merge_rescue_capsule_zips`].
pub struct UnlockedCapsuleOutput {
    pub items: Vec<ArchiveRecoveredItem>,
    pub superblock: Superblock,
    pub repaired_shards: usize,
    pub used_carving: bool,
}

/// Seals items into a Store-only ZIP64 capsule and immediately executes **mandatory full
/// readback verification** before returning.
pub fn seal_capsule_zip(
    raw_items: &[ArchiveInputItem],
    opts: SealOptions<'_>,
) -> Result<SealedCapsuleOutput> {
    if raw_items.is_empty() {
        return Err(RocinError::InvalidInput("no input items provided".into()));
    }

    let items: Vec<ArchiveInputItem> = if opts.sanitize_media {
        raw_items
            .iter()
            .map(sanitize_item)
            .collect::<Result<Vec<_>>>()?
    } else {
        raw_items.to_vec()
    };

    let orig_content_bytes: u64 = items.iter().try_fold(0u64, |acc, i| {
        acc.checked_add(i.data.len() as u64)
            .ok_or_else(|| RocinError::Format("total input size overflow".into()))
    })?;
    let is_text_only = items.iter().all(|i| i.entry_type == EntryType::TextUtf8);

    let mut archive_bytes = zeroize::Zeroizing::new(encode_archive_unpadded(&items)?);
    let geom = CapsuleGeometry::plan(
        archive_bytes.len() as u64,
        orig_content_bytes.max(1),
        is_text_only,
    )?;
    let target_padded_usize = usize::try_from(geom.padded_plain_len)
        .map_err(|_| RocinError::Format("padded archive length exceeds platform usize".into()))?;
    pad_archive_csprng(&mut archive_bytes, target_padded_usize)?;

    let unlock_round = opts
        .lock_duration
        .compute_unlock_round(opts.current_round)?;
    let unlock_utc_sec = quicknet_round_to_unix(unlock_round);
    let capsule_id: [u8; 16] = random_array()?;
    let capsule_salt: [u8; 32] = random_array()?;

    let beacon_pk = opts.beacon_pk_g2_override.unwrap_or(DRAND_PUBLIC_KEY_G2);
    let (k_time, timelock_ct) = seal_k_time_with_pk(&beacon_pk, unlock_round)?;

    let (protection_mode, k_user_opt, user_slots, recovery_sheet) = match opts.secret {
        SealSecret::TwoFactorPassphrase { passphrase, argon2 } => {
            let (k_user, rc_secret, slots) =
                create_zero_oracle_slots(passphrase, k_time.as_slice(), &capsule_salt, argon2)?;
            let mut rc_arr = zeroize::Zeroizing::new([0u8; 32]);
            rc_arr.copy_from_slice(rc_secret.as_slice());
            let sheet = format_recovery_sheet(&rc_arr);
            (
                ProtectionMode::TwoFactorAnd,
                Some(k_user),
                Some(slots),
                Some(sheet),
            )
        }
        SealSecret::TimelockOnly {
            acknowledge_non_pq_and_public_unlock,
        } => {
            if !acknowledge_non_pq_and_public_unlock {
                return Err(RocinError::InvalidInput(
                    "TimelockOnly mode requires explicit non-PQ/public-unlock consent".into(),
                ));
            }
            (ProtectionMode::TimelockOnly, None, None, None)
        }
    };

    let (rtime_bytes, sb) = seal_rtime_container(SealContainerParams {
        geometry: geom,
        protection_mode,
        lock_duration: opts.lock_duration,
        created_round: opts.current_round,
        unlock_round,
        unlock_utc_sec,
        capsule_id,
        capsule_salt,
        timelock_ct,
        k_time: k_time.as_slice(),
        k_user: k_user_opt.as_ref().map(SecureBuf::as_slice),
        user_slots,
        padded_archive: &archive_bytes,
    })?;
    // Immediately drop/zeroize plaintext archive & secrets once sealed.
    drop(archive_bytes);
    drop(k_time);
    drop(k_user_opt);

    let rtime_sha512: [u8; 64] = Sha512::digest(&rtime_bytes).into();
    let spec_sha256: [u8; 32] = Sha256::digest(EMBEDDED_SPEC_V1_MD.as_bytes()).into();
    let kat_sha256: [u8; 32] = Sha256::digest(EMBEDDED_KAT_VECTORS_JSON.as_bytes()).into();

    let embedded_wasm = if let Some(wasm) = opts.optional_wasm {
        let wasm_sha512: [u8; 64] = Sha512::digest(wasm).into();
        let wasm_sig = if let Some(signer) = opts.pqc_signer {
            let sig = signer.sign(wasm, CTX_WASM_V1)?;
            Some(sig_to_hex(&sig))
        } else {
            None
        };
        Some(EmbeddedWasmMeta {
            filename: "decryptor.wasm".into(),
            sha512_hex: hex_encode(&wasm_sha512),
            size_bytes: wasm.len() as u64,
            dual_pqc_signature: wasm_sig,
        })
    } else {
        None
    };

    let core = ManifestCore {
        format_version: FORMAT_VERSION,
        layer_depth: sb.layer_depth,
        capsule_id_hex: hex_encode(&sb.capsule_id),
        protection_mode: match sb.protection_mode {
            ProtectionMode::TwoFactorAnd => "two-factor-and".into(),
            ProtectionMode::TimelockOnly => "timelock-only".into(),
        },
        is_test_only_domain: sb.is_test_only_domain,
        beacon_network: DRAND_NETWORK_ID.into(),
        beacon_scheme: DRAND_SCHEME_ID.into(),
        beacon_chain_hash: DRAND_CHAIN_HASH_HEX.into(),
        created_round: sb.created_round,
        unlock_round: sb.unlock_round,
        unlock_utc_unix: sb.unlock_utc_sec,
        geometry_tier: geom.tier.name().into(),
        chunk_plain_bytes: geom.chunk_plain_len,
        interleave_stripes: geom.interleave_stripes,
        fec_redundancy_percent: 100,
        capsule_rtime_bytes: rtime_bytes.len() as u64,
        capsule_rtime_sha512_hex: hex_encode(&rtime_sha512),
        capsule_merkle_root_hex: hex_encode(&sb.capsule_merkle_root),
        spec_sha256_hex: hex_encode(&spec_sha256),
        kat_sha256_hex: hex_encode(&kat_sha256),
        embedded_wasm,
        ai_preferences: AiPreferences::default(),
        default_relays: DRAND_DEFAULT_RELAYS.iter().map(|s| (*s).into()).collect(),
    };

    let (manifest_pk_ml, manifest_pk_slh, manifest_sig) = if let Some(signer) = opts.pqc_signer {
        let canonical_core = serde_json::to_vec(&core)
            .map_err(|e| RocinError::Format(format!("manifest serialize error: {e}")))?;
        let sig = signer.sign(&canonical_core, CTX_MANIFEST_V1)?;
        let pk = signer.public_key();
        (
            Some(hex_encode(&pk.mldsa65_pk)),
            Some(hex_encode(&pk.slh_dsa_pk)),
            Some(sig_to_hex(&sig)),
        )
    } else {
        (None, None, None)
    };

    let manifest = CapsuleManifest {
        core,
        manifest_signer_mldsa65_pk_hex: manifest_pk_ml,
        manifest_signer_slh_dsa_pk_hex: manifest_pk_slh,
        manifest_dual_pqc_sig: manifest_sig,
    };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| RocinError::Format(format!("manifest json error: {e}")))?;

    let mut zip_bytes = Vec::with_capacity(rtime_bytes.len() + 64 * 1024);
    {
        let mut zw = Zip64Writer::new(Cursor::new(&mut zip_bytes));
        zw.write_bytes_entry("manifest.json", &manifest_bytes)?;
        zw.write_bytes_entry("capsule.rtime", &rtime_bytes)?;
        zw.write_bytes_entry("SPEC_V1.md", EMBEDDED_SPEC_V1_MD.as_bytes())?;
        zw.write_bytes_entry("KAT_VECTORS.json", EMBEDDED_KAT_VECTORS_JSON.as_bytes())?;
        zw.write_bytes_entry("README_2036.txt", README_2036_TEMPLATE.as_bytes())?;
        if let Some(wasm) = opts.optional_wasm {
            zw.write_bytes_entry("decryptor.wasm", wasm)?;
        }
        let _ = zw.finish()?;
    }

    // Budget enforcement check (realistic thresholds: >= 60 KiB media <= 3.0x, >= 10 KiB text <= 30.0x).
    if opts.enforce_size_budget && opts.optional_wasm.is_none() {
        let actual = zip_bytes.len() as u64;
        if !is_text_only && orig_content_bytes >= 60 * 1024 {
            let limit = (orig_content_bytes as f64 * MAX_MEDIA_SIZE_MULTIPLIER) as u64;
            if actual > limit {
                return Err(RocinError::BudgetExceeded {
                    actual_bytes: actual,
                    limit_bytes: limit,
                });
            }
        } else if is_text_only && orig_content_bytes >= 10 * 1024 {
            let limit = (orig_content_bytes as f64 * MAX_TEXT_SIZE_MULTIPLIER) as u64;
            if actual > limit {
                return Err(RocinError::BudgetExceeded {
                    actual_bytes: actual,
                    limit_bytes: limit,
                });
            }
        }
    }

    // Mandatory immediate full readback self-verification!
    let expected_pk = opts.pqc_signer.map(DualPqKeypair::public_key);
    let readback_health = verify_capsule_zip_readback(&zip_bytes, expected_pk.as_ref())?;
    if !readback_health.recoverable || readback_health.needs_repair {
        return Err(RocinError::Tampered(
            "mandatory readback verification detected anomalies".into(),
        ));
    }

    Ok(SealedCapsuleOutput {
        zip_bytes,
        manifest,
        recovery_sheet,
        readback_health,
    })
}

fn checked_zip_entry_slice(zip_bytes: &[u8], data_offset: u64, size: u64) -> Option<&[u8]> {
    let start = usize::try_from(data_offset).ok()?;
    let len = usize::try_from(size).ok()?;
    let end = start.checked_add(len)?;
    zip_bytes.get(start..end)
}

/// Mandatory full readback verification of an exported ZIP64 capsule.
///
/// Verifies ZIP64 structure, CRC-32 of every entry, `manifest.json` consistency & optional
/// Dual PQC signatures (manifest + WASM), `capsule.rtime` SHA-512, all 3 Superblock copies,
/// and all Super-Stripe shard hashes!
pub fn verify_capsule_zip_readback(
    zip_bytes: &[u8],
    trusted_pqc_pk: Option<&DualPqPublicKey>,
) -> Result<ContainerHealthReport> {
    let mut zr = Zip64Reader::open(Cursor::new(zip_bytes))?;
    for entry in zr.entries().to_vec() {
        if !zr.verify_entry_crc(&entry.name)? {
            return Err(RocinError::Tampered(format!(
                "ZIP64 CRC-32 verification failed for {}",
                entry.name
            )));
        }
    }

    let manifest_raw = zr.read_entry_bytes("manifest.json", 4 * 1024 * 1024)?;
    let manifest: CapsuleManifest = serde_json::from_slice(&manifest_raw)
        .map_err(|e| RocinError::Format(format!("invalid manifest.json: {e}")))?;

    if let Some(pk) = trusted_pqc_pk {
        verify_manifest_dual_pqc(&manifest, pk)?;
    }

    let rtime_info = zr
        .find_entry("capsule.rtime")
        .ok_or_else(|| RocinError::Format("missing capsule.rtime entry".into()))?
        .clone();
    if manifest.core.capsule_rtime_bytes != rtime_info.size {
        return Err(RocinError::Tampered(
            "capsule.rtime byte length does not match manifest.json".into(),
        ));
    }
    let rtime_slice =
        checked_zip_entry_slice(zip_bytes, rtime_info.data_offset, rtime_info.size)
            .ok_or_else(|| RocinError::Format("capsule.rtime slice out of ZIP bounds".into()))?;
    let actual_sha512: [u8; 64] = Sha512::digest(rtime_slice).into();
    if hex_encode(&actual_sha512) != manifest.core.capsule_rtime_sha512_hex {
        return Err(RocinError::Tampered(
            "capsule.rtime SHA-512 does not match manifest.json".into(),
        ));
    }

    if let Some(ref wasm_meta) = manifest.core.embedded_wasm {
        if wasm_meta.filename != "decryptor.wasm" {
            return Err(RocinError::Tampered(
                "embedded_wasm.filename must be decryptor.wasm".into(),
            ));
        }
        let wasm_bytes = zr.read_entry_bytes(&wasm_meta.filename, 32 * 1024 * 1024)?;
        if wasm_meta.size_bytes != wasm_bytes.len() as u64 {
            return Err(RocinError::Tampered(
                "embedded WASM byte length does not match manifest.json".into(),
            ));
        }
        let wasm_sha512: [u8; 64] = Sha512::digest(&wasm_bytes).into();
        if hex_encode(&wasm_sha512) != wasm_meta.sha512_hex {
            return Err(RocinError::Tampered(
                "embedded WASM SHA-512 mismatch".into(),
            ));
        }
        if let Some(pk) = trusted_pqc_pk {
            let sig_hex =
                wasm_meta
                    .dual_pqc_signature
                    .as_ref()
                    .ok_or(RocinError::SignatureInvalid(
                        "missing dual PQC signature on embedded WASM",
                    ))?;
            let sig = hex_to_sig(sig_hex)?;
            if !pk.verify(&wasm_bytes, CTX_WASM_V1, &sig) {
                return Err(RocinError::SignatureInvalid(
                    "embedded WASM dual PQC signature invalid",
                ));
            }
        }
    }

    let health = inspect_container_health(rtime_slice)?;
    let loc = locate_or_carve_container(rtime_slice)?;
    let expected_mode = match loc.superblock.protection_mode {
        ProtectionMode::TwoFactorAnd => "two-factor-and",
        ProtectionMode::TimelockOnly => "timelock-only",
    };
    if hex_encode(&loc.superblock.capsule_merkle_root) != manifest.core.capsule_merkle_root_hex
        || hex_encode(&loc.superblock.capsule_id) != manifest.core.capsule_id_hex
        || loc.superblock.unlock_round != manifest.core.unlock_round
        || loc.superblock.is_test_only_domain != manifest.core.is_test_only_domain
        || expected_mode != manifest.core.protection_mode
    {
        return Err(RocinError::Tampered(
            "Superblock metadata does not match manifest.json".into(),
        ));
    }
    Ok(health)
}

/// Verifies the Dual PQC signature (ML-DSA-65 + SLH-DSA-SHA2-128s) embedded in `manifest.json`.
pub fn verify_manifest_dual_pqc(
    manifest: &CapsuleManifest,
    trusted_pk: &DualPqPublicKey,
) -> Result<()> {
    if let Some(ref pk_ml_hex) = manifest.manifest_signer_mldsa65_pk_hex {
        let embedded_ml = hex_decode(pk_ml_hex)?;
        if embedded_ml != trusted_pk.mldsa65_pk {
            return Err(RocinError::SignatureInvalid(
                "manifest signer ML-DSA-65 public key does not match trusted key",
            ));
        }
    }
    if let Some(ref pk_slh_hex) = manifest.manifest_signer_slh_dsa_pk_hex {
        let embedded_slh = hex_decode(pk_slh_hex)?;
        if embedded_slh != trusted_pk.slh_dsa_pk {
            return Err(RocinError::SignatureInvalid(
                "manifest signer SLH-DSA public key does not match trusted key",
            ));
        }
    }
    let sig_hex = manifest
        .manifest_dual_pqc_sig
        .as_ref()
        .ok_or(RocinError::SignatureInvalid("manifest is unsigned"))?;
    let sig = hex_to_sig(sig_hex)?;
    let canonical_core = serde_json::to_vec(&manifest.core)
        .map_err(|e| RocinError::Format(format!("manifest re-encode error: {e}")))?;
    if !trusted_pk.verify(&canonical_core, CTX_MANIFEST_V1, &sig) {
        return Err(RocinError::SignatureInvalid(
            "manifest dual PQC (ML-DSA-65 + SLH-DSA) signature invalid",
        ));
    }
    Ok(())
}

/// Idea 10: Parallel bit-rot health scan of a `.zip` capsule (automatically falls back
/// to carving if the outer ZIP header/directory is corrupted!).
pub fn inspect_capsule_zip_health(zip_bytes: &[u8]) -> Result<ContainerHealthReport> {
    if let Ok(zr) = Zip64Reader::open(Cursor::new(zip_bytes)) {
        if let Some(info) = zr.find_entry("capsule.rtime") {
            if let Some(slice) = checked_zip_entry_slice(zip_bytes, info.data_offset, info.size) {
                if let Ok(h) = inspect_container_health(slice) {
                    return Ok(h);
                }
            }
        }
    }
    // ZIP header damaged -> carve directly from raw `.zip` bytes!
    inspect_container_health(zip_bytes)
}

/// Idea 1 (+ Idea 8): Non-decrypting Scrub & Repair producing a brand-new pristine ZIP64 capsule
/// without requiring any passphrase, recovery code, or future beacon signature!
pub fn scrub_and_repair_capsule_zip(
    damaged_copies: &[&[u8]],
    optional_pqc_signer: Option<&DualPqKeypair>,
) -> Result<(Vec<u8>, usize, ContainerHealthReport)> {
    let (repaired_rtime, sb, repaired_shards) = scrub_and_repair_containers(damaged_copies)?;
    let geom = sb.geometry()?;
    let rtime_sha512: [u8; 64] = Sha512::digest(&repaired_rtime).into();
    let spec_sha256: [u8; 32] = Sha256::digest(EMBEDDED_SPEC_V1_MD.as_bytes()).into();
    let kat_sha256: [u8; 32] = Sha256::digest(EMBEDDED_KAT_VECTORS_JSON.as_bytes()).into();

    let core = ManifestCore {
        format_version: sb.format_version,
        layer_depth: sb.layer_depth,
        capsule_id_hex: hex_encode(&sb.capsule_id),
        protection_mode: match sb.protection_mode {
            ProtectionMode::TwoFactorAnd => "two-factor-and".into(),
            ProtectionMode::TimelockOnly => "timelock-only".into(),
        },
        is_test_only_domain: sb.is_test_only_domain,
        beacon_network: DRAND_NETWORK_ID.into(),
        beacon_scheme: DRAND_SCHEME_ID.into(),
        beacon_chain_hash: DRAND_CHAIN_HASH_HEX.into(),
        created_round: sb.created_round,
        unlock_round: sb.unlock_round,
        unlock_utc_unix: sb.unlock_utc_sec,
        geometry_tier: geom.tier.name().into(),
        chunk_plain_bytes: geom.chunk_plain_len,
        interleave_stripes: geom.interleave_stripes,
        fec_redundancy_percent: 100,
        capsule_rtime_bytes: repaired_rtime.len() as u64,
        capsule_rtime_sha512_hex: hex_encode(&rtime_sha512),
        capsule_merkle_root_hex: hex_encode(&sb.capsule_merkle_root),
        spec_sha256_hex: hex_encode(&spec_sha256),
        kat_sha256_hex: hex_encode(&kat_sha256),
        embedded_wasm: None,
        ai_preferences: AiPreferences::default(),
        default_relays: DRAND_DEFAULT_RELAYS.iter().map(|s| (*s).into()).collect(),
    };

    let (pk_ml, pk_slh, m_sig) = if let Some(signer) = optional_pqc_signer {
        let canonical = serde_json::to_vec(&core)
            .map_err(|e| RocinError::Format(format!("manifest serialize error: {e}")))?;
        let sig = signer.sign(&canonical, CTX_MANIFEST_V1)?;
        let pk = signer.public_key();
        (
            Some(hex_encode(&pk.mldsa65_pk)),
            Some(hex_encode(&pk.slh_dsa_pk)),
            Some(sig_to_hex(&sig)),
        )
    } else {
        (None, None, None)
    };

    let manifest = CapsuleManifest {
        core,
        manifest_signer_mldsa65_pk_hex: pk_ml,
        manifest_signer_slh_dsa_pk_hex: pk_slh,
        manifest_dual_pqc_sig: m_sig,
    };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| RocinError::Format(format!("manifest json error: {e}")))?;

    let mut fresh_zip = Vec::with_capacity(repaired_rtime.len() + 64 * 1024);
    {
        let mut zw = Zip64Writer::new(Cursor::new(&mut fresh_zip));
        zw.write_bytes_entry("manifest.json", &manifest_bytes)?;
        zw.write_bytes_entry("capsule.rtime", &repaired_rtime)?;
        zw.write_bytes_entry("SPEC_V1.md", EMBEDDED_SPEC_V1_MD.as_bytes())?;
        zw.write_bytes_entry("KAT_VECTORS.json", EMBEDDED_KAT_VECTORS_JSON.as_bytes())?;
        zw.write_bytes_entry("README_2036.txt", README_2036_TEMPLATE.as_bytes())?;
        let _ = zw.finish()?;
    }

    let expected_pk = optional_pqc_signer.map(DualPqKeypair::public_key);
    let health = verify_capsule_zip_readback(&fresh_zip, expected_pk.as_ref())?;
    if !health.recoverable || health.needs_repair || health.healthy_superblock_copies != 3 {
        return Err(RocinError::Tampered(
            "scrubbed capsule readback verification detected anomalies".into(),
        ));
    }
    Ok((fresh_zip, repaired_shards, health))
}

/// Unlocks a single `.zip` capsule (with automatic ZIP-bypass carving if the ZIP header is destroyed).
pub fn unlock_capsule_zip(
    zip_bytes: &[u8],
    round_sig_g1: &[u8; 48],
    secret: UnlockSecret<'_>,
    lock_duration: LockDuration,
    beacon_pk_g2_override: Option<[u8; 96]>,
) -> Result<UnlockedCapsuleOutput> {
    merge_rescue_capsule_zips(
        &[zip_bytes],
        round_sig_g1,
        secret,
        lock_duration,
        beacon_pk_g2_override,
    )
}

/// Idea 8 + Carving: Unlocks a capsule from 1 or more `.zip` copies (normal or severely damaged).
pub fn merge_rescue_capsule_zips(
    zip_copies: &[&[u8]],
    round_sig_g1: &[u8; 48],
    secret: UnlockSecret<'_>,
    lock_duration: LockDuration,
    beacon_pk_g2_override: Option<[u8; 96]>,
) -> Result<UnlockedCapsuleOutput> {
    if zip_copies.is_empty() {
        return Err(RocinError::InvalidInput("no ZIP copies provided".into()));
    }

    let mut used_carving = false;
    let mut rtime_views: Vec<&[u8]> = Vec::with_capacity(zip_copies.len());
    for &z in zip_copies {
        let extracted = Zip64Reader::open(Cursor::new(z)).ok().and_then(|zr| {
            let info = zr.find_entry("capsule.rtime")?;
            checked_zip_entry_slice(z, info.data_offset, info.size)
        });
        if let Some(view) = extracted {
            rtime_views.push(view);
        } else {
            used_carving = true;
            rtime_views.push(z);
        }
    }

    // Locate Superblock from any copy to obtain unlock_round, IBE slot, and user slots.
    let loc = rtime_views
        .iter()
        .find_map(|v| locate_or_carve_container(v).ok())
        .ok_or_else(|| {
            RocinError::Format("no valid Superblock found in any supplied copy".into())
        })?;
    let sb = &loc.superblock;
    if sb.is_test_only_domain != lock_duration.is_test_only() {
        return Err(RocinError::Tampered(
            "production/test domain separation mismatch".into(),
        ));
    }
    let slot0 = sb
        .timelock_slots
        .first()
        .ok_or_else(|| RocinError::Format("empty timelock_slots".into()))?;

    let k_time = if let Some(pk) = beacon_pk_g2_override {
        BlsfulBackend::ibe_unseal(&pk, slot0.unlock_round, round_sig_g1, &slot0.ciphertext)?
    } else {
        unseal_quicknet_k_time(slot0.unlock_round, round_sig_g1, &slot0.ciphertext)?
    };

    let k_user_opt: Option<SecureBuf> = match (sb.protection_mode, secret) {
        (ProtectionMode::TwoFactorAnd, UnlockSecret::Passphrase(pw)) => {
            let us = sb
                .user_slots
                .as_ref()
                .ok_or_else(|| RocinError::Format("missing user slots".into()))?;
            Some(unwrap_k_user_with_passphrase(
                us,
                pw,
                k_time.as_slice(),
                &sb.capsule_salt,
            )?)
        }
        (ProtectionMode::TwoFactorAnd, UnlockSecret::RecoverySheet(lines)) => {
            let us = sb
                .user_slots
                .as_ref()
                .ok_or_else(|| RocinError::Format("missing user slots".into()))?;
            let rc_secret = parse_recovery_sheet(lines)?;
            Some(unwrap_k_user_with_recovery(
                us,
                rc_secret.as_slice(),
                k_time.as_slice(),
                &sb.capsule_salt,
            )?)
        }
        (ProtectionMode::TimelockOnly, UnlockSecret::TimelockOnly) => None,
        (ProtectionMode::TwoFactorAnd, UnlockSecret::TimelockOnly) => {
            return Err(RocinError::InvalidInput(
                "capsule requires TwoFactorAnd passphrase or recovery sheet".into(),
            ));
        }
        (ProtectionMode::TimelockOnly, _) => {
            return Err(RocinError::InvalidInput(
                "capsule is TimelockOnly; do not supply passphrase".into(),
            ));
        }
    };

    let (padded_plain_raw, sb_out, repaired_shards) = unlock_and_decrypt_containers(
        &rtime_views,
        k_time.as_slice(),
        k_user_opt.as_ref().map(SecureBuf::as_slice),
        lock_duration,
    )?;
    let padded_plain = zeroize::Zeroizing::new(padded_plain_raw);
    let items = decode_archive(&padded_plain)?;

    Ok(UnlockedCapsuleOutput {
        items,
        superblock: sb_out,
        repaired_shards,
        used_carving,
    })
}

fn sig_to_hex(sig: &DualPqSignature) -> DualPqSigHex {
    DualPqSigHex {
        mldsa65_sig_hex: hex_encode(&sig.mldsa65_sig),
        slh_dsa_sha2_128s_sig_hex: hex_encode(&sig.slh_dsa_sig),
    }
}

fn hex_to_sig(h: &DualPqSigHex) -> Result<DualPqSignature> {
    Ok(DualPqSignature {
        mldsa65_sig: hex_decode(&h.mldsa65_sig_hex)?,
        slh_dsa_sig: hex_decode(&h.slh_dsa_sha2_128s_sig_hex)?,
    })
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0F) as usize] as char);
    }
    s
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>> {
    if s.len() % 2 != 0 {
        return Err(RocinError::Format("odd hex string length".into()));
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for i in (0..bytes.len()).step_by(2) {
        let hi = from_hex_nibble(bytes[i])?;
        let lo = from_hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn from_hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(RocinError::Format("invalid hex digit".into())),
    }
}
