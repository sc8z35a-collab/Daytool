//! Exhaustive Phase 1 DoD integration test suite for `rocintime_core`.
//!
//! Proves:
//! 1. Crypto KATs (genuine `drand quicknet` round 1000 sig + 32 B IBE, Argon2id, Dual-AEAD,
//!    ML-DSA-65 + SLH-DSA-SHA2-128s dual PQC signature).
//! 2. Zero-oracle 2-factor protection (no offline passphrase oracle without `K_time`).
//! 3. 10-year compile-time constant enforcement & `test-short-lock` domain separation.
//! 4. Bit-rot survival: 50% shard destruction & 4-stripe continuous burst -> 100% recovery;
//!    51% destruction / 1-bit AAD tamper / truncation -> rejected.
//! 5. ZIP64 Store validity + ZIP Central Directory total destruction -> carving 100% recovery.
//! 6. Multi-copy merge rescue: 2 copies each with 75% non-overlapping destruction -> 100% recovery.
//! 7. Non-decrypting scrub/repair + parallel bit-rot health gauge accuracy.
//! 8. Strict size budget enforcement: JPEG/Video `<= 3.0x`, Text (`>= 10 KiB`) `<= 30.0x`.

use std::io::Cursor;

use blsful::inner_types::{ExpandMsgXmd, G1Affine, G1Projective, G2Affine, G2Projective, Scalar};
use rocintime_core::archive::{diagnose_2036_compatibility, ArchiveInputItem, EntryType};
use rocintime_core::capsule::{
    hex_encode, inspect_capsule_zip_health, merge_rescue_capsule_zips,
    scrub_and_repair_capsule_zip, seal_capsule_zip, unlock_capsule_zip,
    verify_capsule_zip_readback, SealOptions, SealSecret, UnlockSecret,
};
use rocintime_core::container::locate_or_carve_container;
use rocintime_core::kdf::Argon2Config;
use rocintime_core::params::{
    LockDuration, DRAND_PUBLIC_KEY_G2, LOCK_ROUNDS_10Y, MAX_MEDIA_SIZE_MULTIPLIER,
    MAX_TEXT_SIZE_MULTIPLIER,
};
use rocintime_core::signing::DualPqKeypair;
use rocintime_core::tlock_ibe::{
    quicknet_round_digest, BlsfulBackend, PairingBackend, QUICKNET_G1_DST,
};
use rocintime_core::zip64::Zip64Reader;
use sha2::Sha256;

/// Deterministic synthetic BLS12-381 beacon for 10-year E2E unlock tests
/// (mirrors `drand quicknet`'s exact G1-sig / G2-pk / RFC 9380 scheme).
struct SyntheticBeacon {
    sk: Scalar,
    pk_g2: [u8; 96],
}

impl SyntheticBeacon {
    fn new(seed: u64) -> Self {
        let sk = Scalar::from(seed);
        let pk_g2: [u8; 96] = G2Affine::from(&(G2Projective::GENERATOR * sk)).to_compressed();
        Self { sk, pk_g2 }
    }

    fn sign_round(&self, round: u64) -> [u8; 48] {
        let msg = quicknet_round_digest(round);
        let q = G1Projective::hash::<ExpandMsgXmd<Sha256>>(&msg, QUICKNET_G1_DST);
        G1Affine::from(&(q * self.sk)).to_compressed()
    }
}

/// Minimal valid baseline JPEG (SOI + APP1 EXIF + DQT/SOF/SOS minimal bytes + EOI)
/// padded in entropy scan bytes to reach arbitrary test sizes while staying JPEG-valid for sanitizer.
fn synthetic_jpeg_bytes(target_size: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(target_size + 64);
    v.extend_from_slice(&[0xFF, 0xD8]); // SOI
                                        // APP1 EXIF metadata segment that sanitizer must strip
    let exif_payload = b"Exif\0\0GPS_SECRET_LOCATION_TOKYO";
    let app1_len = (exif_payload.len() + 2) as u16;
    v.extend_from_slice(&[0xFF, 0xE1]);
    v.extend_from_slice(&app1_len.to_be_bytes());
    v.extend_from_slice(exif_payload);
    // Minimal SOS marker (0xFF 0xDA)
    let sos = [0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00];
    v.extend_from_slice(&sos);
    // Entropy-coded data (avoid 0xFF so no false markers)
    let fill_len = target_size.saturating_sub(v.len() + 2);
    for i in 0..fill_len {
        v.push(((i * 73 + 19) % 254) as u8);
    }
    v.extend_from_slice(&[0xFF, 0xD9]); // EOI
    v
}

/// Minimal valid MP4 ISOBMFF (`ftyp` + `mdat` + `moov/avc1`) for sanitizer & Tier 1 tests.
fn synthetic_mp4_bytes(target_size: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(target_size + 128);
    // ftyp box (24 B)
    v.extend_from_slice(&24u32.to_be_bytes());
    v.extend_from_slice(b"ftypisom");
    v.extend_from_slice(&0x0000_0200u32.to_be_bytes());
    v.extend_from_slice(b"isommp41");

    // moov box (24 B) containing avc1 FourCC for 2036 codec diagnostic
    v.extend_from_slice(&24u32.to_be_bytes());
    v.extend_from_slice(b"moov");
    v.extend_from_slice(&16u32.to_be_bytes());
    v.extend_from_slice(b"free");
    v.extend_from_slice(b"avc1mp4a");

    // mdat box filling remaining size
    let mdat_payload_len = target_size.saturating_sub(v.len() + 8).max(16);
    let mdat_total = (mdat_payload_len + 8) as u32;
    v.extend_from_slice(&mdat_total.to_be_bytes());
    v.extend_from_slice(b"mdat");
    for i in 0..mdat_payload_len {
        v.push(((i * 37 + 11) & 0xFF) as u8);
    }
    v
}

#[test]
fn e2e_10_year_2fa_seal_dual_pqc_verify_passphrase_and_recovery_unlock() {
    let beacon = SyntheticBeacon::new(0x1337_C0DE_2036);
    let current_round = 35_000_000u64;
    let expected_unlock_round = current_round + LOCK_ROUNDS_10Y;
    let signer = DualPqKeypair::from_seeds(&[0x10; 32], &[0x20; 16], &[0x30; 16], &[0x40; 16]);
    let pk = signer.public_key();

    let text_item = ArchiveInputItem {
        entry_type: EntryType::TextUtf8,
        name: "time_letter.txt".into(),
        mime: "text/plain; charset=utf-8".into(),
        data: "2036年11月30日の自分へ — Rocin'Time 10年固定タイムカプセル"
            .as_bytes()
            .to_vec(),
    };
    let jpeg_item = ArchiveInputItem {
        entry_type: EntryType::Jpeg,
        name: "photo.jpg".into(),
        mime: "image/jpeg".into(),
        data: synthetic_jpeg_bytes(90 * 1024),
    };
    assert_eq!(diagnose_2036_compatibility(&jpeg_item).score, 100);

    let fake_wasm = b"\x00asm\x01\x00\x00\x00rocintime-wasm-stub";
    let sealed = seal_capsule_zip(
        &[text_item.clone(), jpeg_item.clone()],
        SealOptions {
            current_round,
            lock_duration: LockDuration::FixedTenYears,
            secret: SealSecret::TwoFactorPassphrase {
                passphrase: b"Correct-2036-Horse-Battery!",
                argon2: Argon2Config::fast_test(),
            },
            beacon_pk_g2_override: Some(beacon.pk_g2),
            sanitize_media: true,
            optional_wasm: Some(fake_wasm),
            pqc_signer: Some(&signer),
            enforce_size_budget: true,
        },
    )
    .expect("seal + mandatory readback must succeed");

    // 1. Verify exact 10-year unlock round and zero filename leakage in manifest.json
    assert_eq!(sealed.manifest.core.unlock_round, expected_unlock_round);
    let manifest_str = serde_json::to_string(&sealed.manifest).unwrap();
    assert!(!manifest_str.contains("time_letter.txt"));
    assert!(!manifest_str.contains("photo.jpg"));
    assert!(manifest_str.contains("ietf-aipref-draft"));

    // 2. Verify readback + ML-DSA-65 + SLH-DSA dual PQC signatures
    let rb = verify_capsule_zip_readback(&sealed.zip_bytes, Some(&pk)).unwrap();
    assert!(rb.recoverable && !rb.needs_repair && rb.healthy_superblock_copies == 3);

    // 3. Wrong round signature (before 2036) MUST fail even with correct passphrase
    let early_sig = beacon.sign_round(expected_unlock_round - 1);
    assert!(unlock_capsule_zip(
        &sealed.zip_bytes,
        &early_sig,
        UnlockSecret::Passphrase(b"Correct-2036-Horse-Battery!"),
        LockDuration::FixedTenYears,
        Some(beacon.pk_g2),
    )
    .is_err());

    // 4. Correct 2036 signature + wrong passphrase MUST fail
    let unlock_sig = beacon.sign_round(expected_unlock_round);
    assert!(unlock_capsule_zip(
        &sealed.zip_bytes,
        &unlock_sig,
        UnlockSecret::Passphrase(b"Wrong-Passphrase"),
        LockDuration::FixedTenYears,
        Some(beacon.pk_g2),
    )
    .is_err());

    // 5. Correct 2036 signature + correct passphrase -> recovers sanitized items!
    let unlocked = unlock_capsule_zip(
        &sealed.zip_bytes,
        &unlock_sig,
        UnlockSecret::Passphrase(b"Correct-2036-Horse-Battery!"),
        LockDuration::FixedTenYears,
        Some(beacon.pk_g2),
    )
    .unwrap();
    assert!(!unlocked.used_carving);
    assert_eq!(unlocked.items.len(), 2);
    assert_eq!(unlocked.items[0].name, "time_letter.txt");
    assert_eq!(unlocked.items[0].data, text_item.data);
    // Verify EXIF GPS secret was losslessly stripped during sanitization!
    assert!(!unlocked.items[1]
        .data
        .windows(b"GPS_SECRET".len())
        .any(|w| w == b"GPS_SECRET"));

    // 6. Recovery sheet unlock ALSO recovers the exact same items!
    let sheet = sealed.recovery_sheet.as_ref().unwrap();
    let unlocked_rc = unlock_capsule_zip(
        &sealed.zip_bytes,
        &unlock_sig,
        UnlockSecret::RecoverySheet(sheet),
        LockDuration::FixedTenYears,
        Some(beacon.pk_g2),
    )
    .unwrap();
    assert_eq!(unlocked_rc.items, unlocked.items);
}

#[test]
fn bit_rot_50pct_burst_carving_scrub_health_gauge_and_multi_copy_merge_rescue() {
    let beacon = SyntheticBeacon::new(0xBEEF_CAFE_2036);
    let current_round = 40_000_000u64;
    let unlock_round = current_round + LOCK_ROUNDS_10Y;
    let unlock_sig = beacon.sign_round(unlock_round);

    // 1.4 MiB synthetic MP4 triggers Tier 1 (STANDARD: 64 KiB chunks, 4-stripe interleave, 100% RS-FEC).
    let mp4 = synthetic_mp4_bytes(1400 * 1024);
    let item = ArchiveInputItem {
        entry_type: EntryType::Video,
        name: "clip_2026.mp4".into(),
        mime: "video/mp4".into(),
        data: mp4.clone(),
    };
    let report = diagnose_2036_compatibility(&item);
    assert!(report.score >= 90);

    let sealed = seal_capsule_zip(
        &[item],
        SealOptions {
            current_round,
            lock_duration: LockDuration::FixedTenYears,
            secret: SealSecret::TimelockOnly {
                acknowledge_non_pq_and_public_unlock: true,
            },
            beacon_pk_g2_override: Some(beacon.pk_g2),
            sanitize_media: true,
            optional_wasm: None,
            pqc_signer: None,
            enforce_size_budget: true,
        },
    )
    .unwrap();

    // Verify strict <= 3.0x media size budget!
    let ratio = sealed.zip_bytes.len() as f64 / mp4.len() as f64;
    assert!(
        ratio <= MAX_MEDIA_SIZE_MULTIPLIER,
        "1.4 MiB MP4 ZIP ratio {ratio:.3}x > 3.0x"
    );

    let zr = Zip64Reader::open(Cursor::new(&sealed.zip_bytes)).unwrap();
    let rtime_entry = zr.find_entry("capsule.rtime").unwrap().clone();
    let rtime_off = rtime_entry.data_offset as usize;
    let loc = locate_or_carve_container(
        &sealed.zip_bytes[rtime_off..rtime_off + rtime_entry.size as usize],
    )
    .unwrap();
    let geom = loc.geometry;
    assert_eq!(geom.interleave_stripes, 4);
    let (_, ss_offsets, _) = geom.layout_offsets().unwrap();
    let ss0_start = rtime_off + ss_offsets[0] as usize;
    let (k, _) = geom.super_stripe_km(0).unwrap();
    let total_shards = geom.interleave_stripes * 2 * k;
    let shard_len = geom.shard_len;

    // --- TEST A: Destroy ENTIRE ZIP Central Directory & EOCD + Superblock Copy #0 + 30% continuous burst! ---
    let mut burst_zip = sealed.zip_bytes.clone();
    let len = burst_zip.len();
    // Wipe ZIP EOCD & Central Directory (last 4 KiB)
    for b in &mut burst_zip[len - 4096..len] {
        *b = 0xDE;
    }
    // Wipe ZIP Local File Header + Superblock Copy #0 completely!
    for b in &mut burst_zip[0..rtime_off + geom.superblock_len] {
        *b = 0xAD;
    }
    // Wipe 30% continuous burst inside Super-Stripe #0
    let burst_30 = (total_shards * shard_len * 3) / 10;
    for b in &mut burst_zip[ss0_start..ss0_start + burst_30] {
        *b = 0x00;
    }

    // Parallel health gauge (Idea 10) works via carving even with destroyed ZIP header & SB #0!
    let h30 = inspect_capsule_zip_health(&burst_zip).unwrap();
    assert!(h30.recoverable);
    assert!(h30.needs_repair);
    assert_eq!(h30.healthy_superblock_copies, 2); // Copy #1 & #2 survived
    assert!(h30.health_ratio < 0.75 && h30.health_ratio > 0.65);

    // Non-decrypting Scrub & Repair (Idea 1) repairs everything WITHOUT unlock_sig!
    let (repaired_zip, repaired_count, fresh_health) =
        scrub_and_repair_capsule_zip(&[&burst_zip], None).unwrap();
    assert!(repaired_count > 0);
    assert!(fresh_health.recoverable && !fresh_health.needs_repair);
    assert_eq!(fresh_health.healthy_superblock_copies, 3);

    // Carving unlock directly from the destroyed burst_zip ALSO recovers 100% of MP4!
    let carved = unlock_capsule_zip(
        &burst_zip,
        &unlock_sig,
        UnlockSecret::TimelockOnly,
        LockDuration::FixedTenYears,
        Some(beacon.pk_g2),
    )
    .unwrap();
    assert!(carved.used_carving);
    assert_eq!(carved.items[0].data, mp4);

    // And the scrubbed fresh ZIP unlocks normally (no carving needed)!
    let normal_after_scrub = unlock_capsule_zip(
        &repaired_zip,
        &unlock_sig,
        UnlockSecret::TimelockOnly,
        LockDuration::FixedTenYears,
        Some(beacon.pk_g2),
    )
    .unwrap();
    assert!(!normal_after_scrub.used_carving);
    assert_eq!(normal_after_scrub.items[0].data, mp4);

    // --- TEST B: Exact 50% continuous burst across 4-stripe interleave -> 100% recovery; +1 shard -> FAIL ---
    let mut burst_50 = sealed.zip_bytes.clone();
    let half_bytes = (total_shards / 2) * shard_len;
    let start_50 = ss0_start + (total_shards / 4) * shard_len;
    for b in &mut burst_50[start_50..start_50 + half_bytes] {
        *b = 0xFF;
    }
    let h50 = inspect_capsule_zip_health(&burst_50).unwrap();
    assert!(h50.recoverable);
    assert_eq!(h50.worst_stripe_margin, 0);
    let u50 = unlock_capsule_zip(
        &burst_50,
        &unlock_sig,
        UnlockSecret::TimelockOnly,
        LockDuration::FixedTenYears,
        Some(beacon.pk_g2),
    )
    .unwrap();
    assert_eq!(u50.items[0].data, mp4);

    // Destroy 1 additional shard -> >50% in stripe 0 -> unrecoverable!
    let mut burst_51 = burst_50.clone();
    burst_51[ss0_start] ^= 0x55;
    let h51 = inspect_capsule_zip_health(&burst_51).unwrap();
    assert!(!h51.recoverable);
    assert!(h51.worst_stripe_margin < 0);
    assert!(unlock_capsule_zip(
        &burst_51,
        &unlock_sig,
        UnlockSecret::TimelockOnly,
        LockDuration::FixedTenYears,
        Some(beacon.pk_g2),
    )
    .is_err());

    // --- TEST C: Idea 8 Multi-Copy Merge Rescue (2 copies each 75% destroyed, non-overlapping) ---
    let mut copy_a = sealed.zip_bytes.clone();
    let mut copy_b = sealed.zip_bytes.clone();
    // Wipe ZIP headers on BOTH copies too to prove combined carving + multi-copy merge!
    for b in &mut copy_a[len - 2048..len] {
        *b = 0x11;
    }
    for b in &mut copy_b[len - 2048..len] {
        *b = 0x22;
    }
    for slot in 0..(2 * k) {
        for s in 0..geom.interleave_stripes {
            let flat = slot * geom.interleave_stripes + s;
            let off = ss0_start + flat * shard_len;
            // copy_a keeps only first 25% of slots (0..k/2) -> 75% damaged
            if slot >= k / 2 {
                copy_a[off] ^= 0xAA;
            }
            // copy_b keeps only disjoint 25%..50%+1 slots (k/2..k) -> 75% damaged
            if slot < k / 2 || slot >= k {
                copy_b[off] ^= 0xBB;
            }
        }
    }
    // Neither copy can unlock alone!
    assert!(unlock_capsule_zip(
        &copy_a,
        &unlock_sig,
        UnlockSecret::TimelockOnly,
        LockDuration::FixedTenYears,
        Some(beacon.pk_g2),
    )
    .is_err());
    assert!(unlock_capsule_zip(
        &copy_b,
        &unlock_sig,
        UnlockSecret::TimelockOnly,
        LockDuration::FixedTenYears,
        Some(beacon.pk_g2),
    )
    .is_err());

    // Merged rescue succeeds with 100% lossless recovery!
    let merged = merge_rescue_capsule_zips(
        &[&copy_a, &copy_b],
        &unlock_sig,
        UnlockSecret::TimelockOnly,
        LockDuration::FixedTenYears,
        Some(beacon.pk_g2),
    )
    .unwrap();
    assert!(merged.used_carving);
    assert_eq!(merged.items[0].data, mp4);
}

#[test]
fn size_budget_verification_text_and_jpeg() {
    let beacon = SyntheticBeacon::new(0x9999);
    // 10 KiB text capsule must be <= 30.0x
    let text_10k = vec![b'A'; 10 * 1024];
    let sealed_txt = seal_capsule_zip(
        &[ArchiveInputItem {
            entry_type: EntryType::TextUtf8,
            name: "diary.txt".into(),
            mime: "text/plain; charset=utf-8".into(),
            data: text_10k.clone(),
        }],
        SealOptions {
            current_round: 1000,
            lock_duration: LockDuration::FixedTenYears,
            secret: SealSecret::TimelockOnly {
                acknowledge_non_pq_and_public_unlock: true,
            },
            beacon_pk_g2_override: Some(beacon.pk_g2),
            sanitize_media: true,
            optional_wasm: None,
            pqc_signer: None,
            enforce_size_budget: true,
        },
    )
    .unwrap();
    let txt_ratio = sealed_txt.zip_bytes.len() as f64 / text_10k.len() as f64;
    assert!(
        txt_ratio <= MAX_TEXT_SIZE_MULTIPLIER,
        "10 KiB text ratio {txt_ratio:.2}x > 30.0x"
    );

    // 100 KiB JPEG capsule must be <= 3.0x
    let jpeg_100k = synthetic_jpeg_bytes(100 * 1024);
    let sealed_jpg = seal_capsule_zip(
        &[ArchiveInputItem {
            entry_type: EntryType::Jpeg,
            name: "memory.jpg".into(),
            mime: "image/jpeg".into(),
            data: jpeg_100k.clone(),
        }],
        SealOptions {
            current_round: 1000,
            lock_duration: LockDuration::FixedTenYears,
            secret: SealSecret::TimelockOnly {
                acknowledge_non_pq_and_public_unlock: true,
            },
            beacon_pk_g2_override: Some(beacon.pk_g2),
            sanitize_media: true,
            optional_wasm: None,
            pqc_signer: None,
            enforce_size_budget: true,
        },
    )
    .unwrap();
    let jpg_ratio = sealed_jpg.zip_bytes.len() as f64 / jpeg_100k.len() as f64;
    assert!(
        jpg_ratio <= MAX_MEDIA_SIZE_MULTIPLIER,
        "100 KiB JPEG ratio {jpg_ratio:.2}x > 3.0x"
    );
}

#[test]
fn kat_vectors_json_matches_implementation_byte_for_byte() {
    use daytool_crypto_common::dual::{open_small, seal_small, DualKey};
    use rocintime_core::capsule::{hex_decode, EMBEDDED_KAT_VECTORS_JSON};
    use rocintime_core::kdf::{derive_argon2id, format_recovery_sheet, parse_recovery_sheet};
    use rocintime_core::signing::CTX_MANIFEST_V1;
    use sha2::Digest;

    let v: serde_json::Value = serde_json::from_str(EMBEDDED_KAT_VECTORS_JSON).unwrap();

    // 1. Genuine drand quicknet Round 1000 IBE KAT
    let ibe = &v["drand_quicknet_round_1000_ibe"];
    let round = ibe["round"].as_u64().unwrap();
    let sig_bytes: [u8; 48] = hex_decode(ibe["signature_g1_hex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let k_time: [u8; 32] = hex_decode(ibe["k_time_hex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let sigma: [u8; 32] = hex_decode(ibe["sigma_hex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let ct = BlsfulBackend::ibe_seal_deterministic(&DRAND_PUBLIC_KEY_G2, round, &k_time, &sigma)
        .unwrap();
    assert_eq!(
        hex_encode(&ct.u),
        ibe["expected_u_g2_hex"].as_str().unwrap()
    );
    assert_eq!(hex_encode(&ct.v), ibe["expected_v_hex"].as_str().unwrap());
    assert_eq!(hex_encode(&ct.w), ibe["expected_w_hex"].as_str().unwrap());
    let rec = BlsfulBackend::ibe_unseal(&DRAND_PUBLIC_KEY_G2, round, &sig_bytes, &ct).unwrap();
    assert_eq!(rec.as_slice(), &k_time);

    // 2. Recovery sheet CRC-16 KAT
    let rs = &v["recovery_sheet_crc16"];
    let secret: [u8; 32] = hex_decode(rs["secret_hex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let sheet = format_recovery_sheet(&secret);
    let parsed = parse_recovery_sheet(&sheet).unwrap();
    assert_eq!(parsed.as_slice(), &secret);
    let expected_lines: Vec<String> = rs["lines"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap().to_string())
        .collect();
    assert_eq!(sheet.to_vec(), expected_lines);

    // 3. Argon2id + Dual-AEAD KAT
    let kd = &v["argon2id_hkdf_dual_aead"];
    let salt: [u8; 32] = hex_decode(kd["salt_hex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let cfg = Argon2Config {
        m_kib: kd["m_kib"].as_u64().unwrap() as u32,
        t_cost: kd["t_cost"].as_u64().unwrap() as u32,
        p_lanes: kd["p_lanes"].as_u64().unwrap() as u32,
    };
    let a2 = derive_argon2id(
        kd["passphrase_utf8"].as_str().unwrap().as_bytes(),
        &salt,
        cfg,
    )
    .unwrap();
    assert_eq!(
        hex_encode(a2.as_slice()),
        kd["expected_argon2id_hex"].as_str().unwrap()
    );
    let dk = DualKey::derive(
        a2.as_slice(),
        &salt,
        kd["hkdf_info_utf8"].as_str().unwrap().as_bytes(),
    );
    let aad = kd["aad_utf8"].as_str().unwrap().as_bytes();
    let pt = kd["plaintext_utf8"].as_str().unwrap().as_bytes();
    let dual_ct = seal_small(&dk, aad, pt).unwrap();
    assert_eq!(
        hex_encode(&dual_ct),
        kd["expected_dual_ct_hex"].as_str().unwrap()
    );
    let dual_pt = open_small(&dk, aad, &dual_ct).unwrap();
    assert_eq!(dual_pt.as_slice(), pt);
    // 1-bit AAD tamper must fail Dual-AEAD verification
    assert!(open_small(&dk, b"RT1/kat-aaE", &dual_ct).is_err());

    // 4. Dual PQC (ML-DSA-65 + SLH-DSA-SHA2-128s) KAT
    let pq = &v["dual_pqc_signatures"];
    let kp = DualPqKeypair::from_seeds(&[0x11; 32], &[0x22; 16], &[0x33; 16], &[0x44; 16]);
    let pk = kp.public_key();
    let msg = pq["message_utf8"].as_str().unwrap().as_bytes();
    let sig = kp.sign_deterministic(msg, CTX_MANIFEST_V1).unwrap();
    assert!(pk.verify(msg, CTX_MANIFEST_V1, &sig));
    let mldsa_pk_sha: [u8; 32] = Sha256::digest(&pk.mldsa65_pk).into();
    let mldsa_sig_sha: [u8; 32] = Sha256::digest(&sig.mldsa65_sig).into();
    let slh_sig_sha: [u8; 32] = Sha256::digest(&sig.slh_dsa_sig).into();
    assert_eq!(
        hex_encode(&mldsa_pk_sha),
        pq["expected_mldsa_pk_sha256_hex"].as_str().unwrap()
    );
    assert_eq!(
        hex_encode(&pk.slh_dsa_pk),
        pq["expected_slh_pk_hex"].as_str().unwrap()
    );
    assert_eq!(
        hex_encode(&mldsa_sig_sha),
        pq["expected_mldsa_sig_sha256_hex"].as_str().unwrap()
    );
    assert_eq!(
        hex_encode(&slh_sig_sha),
        pq["expected_slh_sig_sha256_hex"].as_str().unwrap()
    );
}

#[test]
fn python3_zipfile_standard_interop_and_truncation_rejection() {
    use std::process::Command;

    let beacon = SyntheticBeacon::new(0x7777_8888);
    let current_round = 20_000_000u64;
    let unlock_sig = beacon.sign_round(current_round + LOCK_ROUNDS_10Y);

    let sealed = seal_capsule_zip(
        &[ArchiveInputItem {
            entry_type: EntryType::TextUtf8,
            name: "interop.txt".into(),
            mime: "text/plain; charset=utf-8".into(),
            data: b"Standard PKWARE ZIP64 Store interoperability proof".to_vec(),
        }],
        SealOptions {
            current_round,
            lock_duration: LockDuration::FixedTenYears,
            secret: SealSecret::TimelockOnly {
                acknowledge_non_pq_and_public_unlock: true,
            },
            beacon_pk_g2_override: Some(beacon.pk_g2),
            sanitize_media: true,
            optional_wasm: None,
            pqc_signer: None,
            enforce_size_budget: false,
        },
    )
    .unwrap();

    // Verify exported ZIP64 with standard Python 3 `zipfile` module!
    let tmp_path = std::env::temp_dir().join("rocintime_v1_interop_test.zip");
    std::fs::write(&tmp_path, &sealed.zip_bytes).unwrap();
    let py = Command::new("python3")
        .arg("-c")
        .arg(
            "import sys, zipfile, json, hashlib; \
             zf = zipfile.ZipFile(sys.argv[1], 'r'); \
             assert zf.testzip() is None, 'CRC check failed'; \
             names = set(zf.namelist()); \
             assert {'manifest.json','capsule.rtime','SPEC_V1.md','KAT_VECTORS.json','README_2036.txt'}.issubset(names); \
             assert all(info.compress_type == zipfile.ZIP_STORED for info in zf.infolist()); \
             m = json.loads(zf.read('manifest.json')); \
             rt = zf.read('capsule.rtime'); \
             assert hashlib.sha512(rt).hexdigest() == m['core']['capsule_rtime_sha512_hex']; \
             print('PYTHON_ZIP64_OK')",
        )
        .arg(&tmp_path)
        .output()
        .expect("python3 must run");
    let _ = std::fs::remove_file(&tmp_path);
    assert!(
        py.status.success(),
        "python3 zipfile verification failed: stdout={} stderr={}",
        String::from_utf8_lossy(&py.stdout),
        String::from_utf8_lossy(&py.stderr)
    );

    // Truncating capsule in half MUST fail cleanly (no panic, returns Err)
    let truncated = &sealed.zip_bytes[..sealed.zip_bytes.len() / 2];
    assert!(unlock_capsule_zip(
        truncated,
        &unlock_sig,
        UnlockSecret::TimelockOnly,
        LockDuration::FixedTenYears,
        Some(beacon.pk_g2),
    )
    .is_err());
}

#[test]
fn streaming_file_seal_scrub_unlock_and_python_cross_decrypt() {
    use rocintime_core::streaming::{
        diagnose_file_2036_compatibility, inspect_file_summary_streaming, scrub_files_streaming,
        seal_files_streaming, unlock_files_streaming, write_temp_input, StreamSealOptions,
    };

    let base_dir = std::env::temp_dir().join("rocintime_streaming_e2e");
    let _ = std::fs::remove_dir_all(&base_dir);
    std::fs::create_dir_all(&base_dir).unwrap();

    let beacon = SyntheticBeacon::new(0x2036_1010);
    let current_round = 38_000_000u64;
    let unlock_round = current_round + LOCK_ROUNDS_10Y;
    let unlock_sig = beacon.sign_round(unlock_round);

    let text_item = ArchiveInputItem {
        entry_type: EntryType::TextUtf8,
        name: "note_2036.txt".into(),
        mime: "text/plain; charset=utf-8".into(),
        data: "Streaming 10-year capsule test — 日本語UTF-8検証"
            .as_bytes()
            .to_vec(),
    };
    let jpeg_item = ArchiveInputItem {
        entry_type: EntryType::Jpeg,
        name: "pic_2026.jpg".into(),
        mime: "image/jpeg".into(),
        data: synthetic_jpeg_bytes(96 * 1024),
    };
    let in_text = write_temp_input(&base_dir, &text_item).unwrap();
    let in_jpeg = write_temp_input(&base_dir, &jpeg_item).unwrap();

    let compat = diagnose_file_2036_compatibility(&in_jpeg.path, EntryType::Jpeg).unwrap();
    assert_eq!(compat.score, 100);

    let fake_616k_wasm = vec![0x00u8; 616 * 1024];
    let zip_path = base_dir.join("streamed.zip");
    let sealed = seal_files_streaming(
        &[in_text, in_jpeg],
        &zip_path,
        StreamSealOptions {
            current_round,
            lock_duration: LockDuration::FixedTenYears,
            secret: SealSecret::TwoFactorPassphrase {
                passphrase: b"Stream-2036-Pass!",
                argon2: Argon2Config::fast_test(),
            },
            beacon_pk_g2_override: Some(beacon.pk_g2),
            sanitize_media: true,
            enforce_size_budget: true,
            optional_wasm: Some(&fake_616k_wasm),
            optional_wasm_sig: None,
            auto_embed_wasm_within_budget: true,
        },
        None,
    )
    .unwrap();
    // 96 KiB JPEG + tiny text MUST auto-skip 616 KiB WASM to stay strictly <= 3.0x!
    assert!(sealed.manifest.core.embedded_wasm.is_none());
    assert_eq!(sealed.readback_health.healthy_superblock_copies, 3);
    assert!(!sealed.readback_health.needs_repair);

    // 1.4 MiB MP4 MUST auto-embed 616 KiB WASM AND remain strictly <= 3.0x!
    let mp4_item = ArchiveInputItem {
        entry_type: EntryType::Video,
        name: "budget_1400k.mp4".into(),
        mime: "video/mp4".into(),
        data: synthetic_mp4_bytes(1400 * 1024),
    };
    let in_mp4 = write_temp_input(&base_dir, &mp4_item).unwrap();
    let mp4_zip = base_dir.join("streamed_mp4_wasm.zip");
    let sealed_mp4 = seal_files_streaming(
        &[in_mp4],
        &mp4_zip,
        StreamSealOptions {
            current_round,
            lock_duration: LockDuration::FixedTenYears,
            secret: SealSecret::TimelockOnly {
                acknowledge_non_pq_and_public_unlock: true,
            },
            beacon_pk_g2_override: Some(beacon.pk_g2),
            sanitize_media: true,
            enforce_size_budget: true,
            optional_wasm: Some(&fake_616k_wasm),
            optional_wasm_sig: None,
            auto_embed_wasm_within_budget: true,
        },
        None,
    )
    .unwrap();
    assert!(sealed_mp4.manifest.core.embedded_wasm.is_some());
    assert!(
        (sealed_mp4.output_zip_bytes as f64 / mp4_item.data.len() as f64)
            <= MAX_MEDIA_SIZE_MULTIPLIER
    );

    let summary = inspect_file_summary_streaming(&zip_path).unwrap();
    assert_eq!(summary.unlock_round, unlock_round);
    assert!(!summary.used_carving);
    assert!(summary.recoverable);

    // Damage ZIP EOCD + Superblock Copy #0, then non-decrypting scrub repairs cleanly
    let damaged_path = base_dir.join("damaged.zip");
    let mut raw = std::fs::read(&zip_path).unwrap();
    let len = raw.len();
    for b in &mut raw[len - 2048..len] {
        *b = 0xAA;
    }
    for b in &mut raw[0..4096] {
        *b = 0xBB;
    }
    std::fs::write(&damaged_path, &raw).unwrap();

    let dmg_summary = inspect_file_summary_streaming(&damaged_path).unwrap();
    assert!(dmg_summary.used_carving);
    assert!(dmg_summary.recoverable);
    assert!(dmg_summary.needs_repair);
    assert_eq!(dmg_summary.healthy_superblock_copies, 2);

    let scrubbed_path = base_dir.join("scrubbed.zip");
    let scrubbed = scrub_files_streaming(&[damaged_path.as_path()], &scrubbed_path, None).unwrap();
    assert_eq!(scrubbed.health.healthy_superblock_copies, 3);
    assert!(!scrubbed.health.needs_repair);

    // Streaming unlock directly from damaged file (carving) using recovery sheet
    let out_dir = base_dir.join("extracted");
    let sheet = sealed.recovery_sheet.as_ref().unwrap();
    let unlocked = unlock_files_streaming(
        &[damaged_path.as_path()],
        &unlock_sig,
        UnlockSecret::RecoverySheet(sheet),
        LockDuration::FixedTenYears,
        Some(beacon.pk_g2),
        &out_dir,
        None,
    )
    .unwrap();
    assert!(unlocked.used_carving);
    assert_eq!(
        unlocked.extracted_files,
        vec!["note_2036.txt", "pic_2026.jpg"]
    );
    assert_eq!(
        std::fs::read(out_dir.join("note_2036.txt")).unwrap(),
        text_item.data
    );
    let rec_jpg = std::fs::read(out_dir.join("pic_2026.jpg")).unwrap();
    assert!(!rec_jpg
        .windows(b"GPS_SECRET".len())
        .any(|w| w == b"GPS_SECRET"));

    let _ = std::fs::remove_dir_all(&base_dir);
}

#[cfg(feature = "test-short-lock")]
#[test]
fn test_short_lock_domain_is_strictly_separated_from_production() {
    let beacon = SyntheticBeacon::new(0x5555);
    let current_round = 1000u64;
    let short_lock = LockDuration::TestOnlyRounds(5);
    let unlock_sig = beacon.sign_round(current_round + 5);

    let sealed = seal_capsule_zip(
        &[ArchiveInputItem {
            entry_type: EntryType::TextUtf8,
            name: "t.txt".into(),
            mime: "text/plain".into(),
            data: b"test-only-domain".to_vec(),
        }],
        SealOptions {
            current_round,
            lock_duration: short_lock,
            secret: SealSecret::TimelockOnly {
                acknowledge_non_pq_and_public_unlock: true,
            },
            beacon_pk_g2_override: Some(beacon.pk_g2),
            sanitize_media: true,
            optional_wasm: None,
            pqc_signer: None,
            enforce_size_budget: false,
        },
    )
    .unwrap();

    // Production domain MUST reject a test-short-lock capsule!
    assert!(unlock_capsule_zip(
        &sealed.zip_bytes,
        &unlock_sig,
        UnlockSecret::TimelockOnly,
        LockDuration::FixedTenYears,
        Some(beacon.pk_g2),
    )
    .is_err());

    // Test domain unlocks cleanly
    let ok = unlock_capsule_zip(
        &sealed.zip_bytes,
        &unlock_sig,
        UnlockSecret::TimelockOnly,
        short_lock,
        Some(beacon.pk_g2),
    )
    .unwrap();
    assert_eq!(ok.items[0].data, b"test-only-domain");
}

#[test]
fn cycle3_security_regressions_archive_kdf_and_zip64() {
    use rocintime_core::archive::{encode_archive_unpadded, validate_archive_item_name};
    use rocintime_core::kdf::{format_recovery_sheet, verify_recovery_quiz};

    // Windows reserved names, trailing dots/spaces, and bidi overrides must be rejected
    assert!(validate_archive_item_name("CON.txt").is_err());
    assert!(validate_archive_item_name("report.txt.").is_err());
    assert!(validate_archive_item_name("report.txt ").is_err());
    assert!(validate_archive_item_name("safe\u{202E}txt.exe").is_err());

    // Duplicate item names in archive encoding must fail closed
    let dup_a = ArchiveInputItem {
        entry_type: EntryType::TextUtf8,
        name: "note.txt".into(),
        mime: "text/plain".into(),
        data: b"first".to_vec(),
    };
    let dup_b = ArchiveInputItem {
        entry_type: EntryType::TextUtf8,
        name: "note.txt".into(),
        mime: "text/plain".into(),
        data: b"second".to_vec(),
    };
    assert!(encode_archive_unpadded(&[dup_a, dup_b]).is_err());

    // Recovery quiz must reject duplicate block indices even with valid block text
    let secret = [0x42u8; 32];
    let lines = format_recovery_sheet(&secret);
    let mut parts = lines[0].split('-');
    let block0 = parts.next().unwrap();
    let block1 = parts.next().unwrap();
    assert!(!verify_recovery_quiz(
        &lines,
        [0, 0, 1],
        [block0, block0, block1]
    ));
}

#[test]
fn fix1200_agent_a_cycle02_rocintime_regressions() {
    use rocintime_core::archive::{encode_archive_unpadded, validate_archive_item_name};
    use rocintime_core::container::{scrub_and_repair_containers, unlock_and_decrypt_containers};
    use rocintime_core::fec::{decode_or_merge_super_stripe, recover_tmr_hash_table};
    use rocintime_core::kdf::{
        derive_argon2id, format_recovery_sheet, parse_recovery_sheet, verify_recovery_quiz,
    };
    use rocintime_core::signing::{verify_wasm_for_embed, CTX_WASM_V1};
    use rocintime_core::streaming::{
        scrub_files_streaming, seal_files_streaming, unlock_files_streaming, StreamInputFile,
        StreamSealOptions,
    };
    use rocintime_core::tlock_ibe::TimelockCiphertext;
    use rocintime_core::zip64::Zip64Writer;
    use sha2::{Digest, Sha512};

    // [A-171][A-173] ZIP64 trailing CD bytes & unsupported/mismatched flags rejected
    {
        let mut raw = Vec::new();
        let mut w = Zip64Writer::new(Cursor::new(&mut raw));
        w.write_bytes_entry("a.txt", b"hello").unwrap();
        let _ = w.finish().unwrap();
        assert!(Zip64Reader::open(Cursor::new(&raw)).is_ok());

        // Set unsupported flag bit 6 (strong encryption) in LFH -> rejected
        let mut bad_flags = raw.clone();
        bad_flags[6] |= 0x40;
        assert!(Zip64Reader::open(Cursor::new(&bad_flags)).is_err());
    }

    // [A-177][A-178] FEC copy cap & total_shards cap
    assert!(decode_or_merge_super_stripe(&vec![&[][..]; 33], 1, 1, 64, None).is_err());
    assert!(recover_tmr_hash_table(&[], 300_000, None).is_err());

    // [A-180][A-181][A-182] Argon2id m_kib >= 8 * p_lanes, recovery line length cap & quiz block length
    let bad_a2 = Argon2Config {
        m_kib: 64,
        t_cost: 1,
        p_lanes: 16,
    };
    assert!(bad_a2.validate().is_err());
    assert!(derive_argon2id(
        &vec![b'x'; 1024 * 1024 + 1],
        &[1u8; 32],
        Argon2Config::fast_test()
    )
    .is_err());
    let huge_line = "-".repeat(1024) + "AAAA-BBBB-CCCC-DDDD";
    let sheet = format_recovery_sheet(&[0x33; 32]);
    let bad_sheet = [
        huge_line,
        sheet[1].clone(),
        sheet[2].clone(),
        sheet[3].clone(),
    ];
    assert!(parse_recovery_sheet(&bad_sheet).is_err());
    let malformed_blocks_sheet = [
        "AA-BBBBBB-CCCC-DDDD".to_string(),
        sheet[1].clone(),
        sheet[2].clone(),
        sheet[3].clone(),
    ];
    assert!(!verify_recovery_quiz(
        &malformed_blocks_sheet,
        [0, 1, 2],
        ["AA", "BBBBBB", "CCCC"]
    ));

    // [A-185] TimelockCiphertext::from_bytes rejects invalid/all-zero G2 point U
    assert!(TimelockCiphertext::from_bytes(&[0u8; 160]).is_err());

    // [A-187] Container copy count cap
    assert!(scrub_and_repair_containers(&vec![&[][..]; 33]).is_err());
    assert!(unlock_and_decrypt_containers(
        &vec![&[][..]; 33],
        &[1u8; 32],
        None,
        LockDuration::FixedTenYears
    )
    .is_err());

    // [A-190] Archive rejects C1 Unicode control chars in names and bidi control in MIME
    assert!(validate_archive_item_name("doc\u{0085}.txt").is_err());
    let bad_mime_item = ArchiveInputItem {
        entry_type: EntryType::TextUtf8,
        name: "ok.txt".into(),
        mime: "text/plain\u{202E}".into(),
        data: b"x".to_vec(),
    };
    assert!(encode_archive_unpadded(&[bad_mime_item]).is_err());

    // [A-192][A-193][A-194] DualPqKeypair redacted Debug, oversized JSON rejection, uppercase/non-hex SHA-512
    let kp = DualPqKeypair::from_seeds(&[0x12; 32], &[0x34; 16], &[0x56; 16], &[0x78; 16]);
    assert!(format!("{kp:?}").contains("REDACTED"));
    let pk = kp.public_key();
    let wasm = b"\x00asm\x01\x00\x00\x00cycle2-test";
    let sha: [u8; 64] = Sha512::digest(wasm).into();
    let sig = kp.sign_deterministic(wasm, CTX_WASM_V1).unwrap();
    let upper_sha_json = serde_json::json!({
        "wasm_sha512_hex": hex_encode(&sha).to_ascii_uppercase(),
        "mldsa65_sig_hex": hex_encode(&sig.mldsa65_sig),
        "slh_dsa_sha2_128s_sig_hex": hex_encode(&sig.slh_dsa_sig),
    })
    .to_string();
    assert!(verify_wasm_for_embed(wasm, Some(&upper_sha_json), Some(&pk)).is_ok());
    let non_hex_sha_json = serde_json::json!({
        "wasm_sha512_hex": "z".repeat(128),
        "mldsa65_sig_hex": hex_encode(&sig.mldsa65_sig),
        "slh_dsa_sha2_128s_sig_hex": hex_encode(&sig.slh_dsa_sig),
    })
    .to_string();
    assert!(verify_wasm_for_embed(wasm, Some(&non_hex_sha_json), Some(&pk)).is_err());

    // [A-196] Streaming output-collides-with-input rejection & copy count cap
    let tmp_dir = std::env::temp_dir().join("rocintime_cycle2_reg");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let in_file = tmp_dir.join("in.txt");
    std::fs::write(&in_file, b"hello cycle 2").unwrap();
    let res = seal_files_streaming(
        &[StreamInputFile {
            entry_type: EntryType::TextUtf8,
            name: "in.txt".into(),
            mime: "text/plain".into(),
            path: in_file.clone(),
        }],
        &in_file,
        StreamSealOptions {
            current_round: 1000,
            lock_duration: LockDuration::FixedTenYears,
            secret: SealSecret::TimelockOnly {
                acknowledge_non_pq_and_public_unlock: true,
            },
            beacon_pk_g2_override: None,
            sanitize_media: false,
            enforce_size_budget: false,
            optional_wasm: None,
            optional_wasm_sig: None,
            auto_embed_wasm_within_budget: false,
        },
        None,
    );
    assert!(res.is_err());
    let many_paths: Vec<&std::path::Path> = vec![in_file.as_path(); 33];
    assert!(scrub_files_streaming(&many_paths, &tmp_dir.join("out.zip"), None).is_err());
    assert!(unlock_files_streaming(
        &many_paths,
        &[0u8; 48],
        UnlockSecret::TimelockOnly,
        LockDuration::FixedTenYears,
        None,
        &tmp_dir,
        None,
    )
    .is_err());
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn fix1200_agent_a_cycle04_rocintime_regressions() {
    use rocintime_core::archive::validate_archive_item_name;
    use rocintime_core::kdf::{format_recovery_sheet, verify_recovery_quiz};
    use rocintime_core::params::checked_quicknet_round_to_unix;
    use rocintime_core::signing::verify_wasm_for_embed;
    use rocintime_core::streaming::{seal_files_streaming, StreamInputFile, StreamSealOptions};

    // [A-384] Windows reserved stems (with trailing space / CONIN$ / COM0 / superscripts) rejected
    assert!(validate_archive_item_name("CONIN$.txt").is_err());
    assert!(validate_archive_item_name("COM0.log").is_err());
    assert!(validate_archive_item_name("con .txt").is_err());
    assert!(validate_archive_item_name("safe_2036.txt").is_ok());

    // [A-386] Overflowing drand round rejected by checked_quicknet_round_to_unix
    assert!(checked_quicknet_round_to_unix(0).is_none());
    assert!(checked_quicknet_round_to_unix(u64::MAX).is_none());
    assert!(checked_quicknet_round_to_unix(1000).is_some());

    // [A-392] Recovery quiz rejects syntactically invalid sheet even if chunks match answers
    let fake_sheet = [
        "AAAA-BBBB-CCCC-DDDD".to_string(),
        "AAAA-BBBB-CCCC-DDDD".to_string(),
        "AAAA-BBBB-CCCC-DDDD".to_string(),
        "AAAA-BBBB-CCCC-DDDD".to_string(),
    ];
    assert!(!verify_recovery_quiz(
        &fake_sheet,
        [0, 1, 2],
        ["AAAA", "BBBB", "CCCC"]
    ));
    let real_sheet = format_recovery_sheet(&[0x5Au8; 32]);
    let chunks: Vec<&str> = real_sheet.iter().flat_map(|l| l.split('-')).collect();
    assert!(verify_recovery_quiz(
        &real_sheet,
        [0, 5, 10],
        [chunks[0], chunks[5], chunks[10]]
    ));

    // [A-393] verify_wasm_for_embed requires valid WebAssembly v1 version header [1,0,0,0]
    assert!(verify_wasm_for_embed(b"\x00asm\x02\x00\x00\x00", None, None).is_err());
    assert!(verify_wasm_for_embed(b"\x00asm\x01\x00\x00\x00", None, None).is_ok());

    // [A-396] Case-insensitive duplicate archive item names rejected in streaming seal
    let tmp_dir = std::env::temp_dir().join("rocintime_cycle4_reg");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let f1 = tmp_dir.join("a.txt");
    let f2 = tmp_dir.join("b.txt");
    std::fs::write(&f1, b"alpha").unwrap();
    std::fs::write(&f2, b"beta").unwrap();
    let dup_res = seal_files_streaming(
        &[
            StreamInputFile {
                entry_type: EntryType::TextUtf8,
                name: "Note.txt".into(),
                mime: "text/plain".into(),
                path: f1,
            },
            StreamInputFile {
                entry_type: EntryType::TextUtf8,
                name: "note.txt".into(),
                mime: "text/plain".into(),
                path: f2,
            },
        ],
        &tmp_dir.join("out.zip"),
        StreamSealOptions {
            current_round: 1000,
            lock_duration: LockDuration::FixedTenYears,
            secret: SealSecret::TimelockOnly {
                acknowledge_non_pq_and_public_unlock: true,
            },
            beacon_pk_g2_override: None,
            sanitize_media: false,
            enforce_size_budget: false,
            optional_wasm: None,
            optional_wasm_sig: None,
            auto_embed_wasm_within_budget: false,
        },
        None,
    );
    assert!(dup_res.is_err());
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
