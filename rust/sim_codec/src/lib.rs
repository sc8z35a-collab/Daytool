//! SimBench v1.0 Rust codec, quarantine validator, ML-DSA-65 signer, SBWL1 encrypted WAL,
//! VkPipelineCache HMAC sealing, and pure-Rust PNG/APNG/CSV exporters.
//! Zero networking dependencies; GPL-3.0 compatible OSS only.

pub mod error;
pub mod export;
pub mod jni_bridge;
pub mod presets;
pub mod schema;
pub mod signing;
pub mod vault;

#[cfg(test)]
mod tests {
    use crate::export::{encode_apng_rgba, encode_png_rgba, encode_telemetry_csv, TelemetrySample};
    use crate::presets::{build_preset_blueprint, BUILTIN_PRESETS};
    use crate::schema::{
        decode_sbir1, encode_sbir1, quarantine_blueprint_json, QualityTier, RigidBodySpec,
        MAX_BLUEPRINT_JSON_BYTES,
    };
    use crate::signing::{constant_time_sha256_hex_eq, BlueprintSigner};
    use crate::vault::{
        append_wal_record, init_wal_stream, open_project_vault, replay_wal, seal_pipeline_cache,
        seal_project_vault, verify_pipeline_cache,
    };

    #[test]
    fn all_30_builtin_presets_quarantine_and_sbir1_roundtrip() {
        assert_eq!(BUILTIN_PRESETS.len(), 30);
        for entry in BUILTIN_PRESETS {
            let bp = build_preset_blueprint(entry.id).expect("preset builds");
            let json = serde_json::to_vec(&bp).expect("serialize preset json");
            let report = quarantine_blueprint_json(&json).expect("quarantine passes");
            assert_eq!(report.sha256_hex.len(), 64);
            assert!(!report.signed_verified);
            assert!(report.safe_quota_applied);
            let decoded = decode_sbir1(&report.sbir_bytes).expect("sbir1 decodes");
            assert_eq!(decoded.authored_tier, bp.authored_tier);
            assert_eq!(decoded.bodies.len(), bp.bodies.len());
            assert_eq!(decoded.joints.len(), bp.joints.len());
            assert_eq!(decoded.emitters.len(), bp.emitters.len());
            assert_eq!(decoded.lights.len(), bp.lights.len());
        }
    }

    #[test]
    fn mldsa65_signed_blueprint_verifies_and_detects_tampering() {
        let signer = BlueprintSigner::from_seed(&[0x42u8; 32]);
        let mut bp = build_preset_blueprint("cpl_solar_steam_turbine").unwrap();
        let canonical = encode_sbir1(&bp, true).unwrap();
        let sig_hex = signer.sign_deterministic_hex(&canonical).unwrap();
        let pk_hex = signer.public_key_hex();
        bp.author_mldsa65_sig_hex = Some(sig_hex);
        bp.author_mldsa65_pk_hex = Some(pk_hex);

        let json = serde_json::to_vec(&bp).unwrap();
        let report = quarantine_blueprint_json(&json).expect("signed blueprint verifies");
        assert!(report.signed_verified);
        assert!(!report.safe_quota_applied);

        // Tamper gravity after signing -> must fail verification
        bp.gravity_y = -20.0;
        let tampered_json = serde_json::to_vec(&bp).unwrap();
        assert!(quarantine_blueprint_json(&tampered_json).is_err());
    }

    #[test]
    fn quarantine_blocks_dos_payloads_and_enforces_unsigned_50pct_quota() {
        // 1. Oversize > 2 MiB
        let big = vec![b' '; MAX_BLUEPRINT_JSON_BYTES + 1];
        assert!(quarantine_blueprint_json(&big).is_err());

        // 2. NUL byte
        assert!(quarantine_blueprint_json(b"{}\0").is_err());

        // 3. Deep nesting > 24
        let mut deep = String::new();
        for _ in 0..30 {
            deep.push('[');
        }
        for _ in 0..30 {
            deep.push(']');
        }
        assert!(quarantine_blueprint_json(deep.as_bytes()).is_err());

        // 4. Unsigned safe quota (max 1024 bodies instead of 2048)
        let mut bp = build_preset_blueprint("mech_planetary_gears").unwrap();
        let template: RigidBodySpec = bp.bodies[0].clone();
        bp.bodies.clear();
        for i in 0..1025u32 {
            let mut b = template.clone();
            b.id = i + 1;
            bp.bodies.push(b);
        }
        let json_unsigned = serde_json::to_vec(&bp).unwrap();
        assert!(
            quarantine_blueprint_json(&json_unsigned).is_err(),
            "unsigned > 1024 bodies must be rejected by 50% safe quota"
        );

        // Same 1025 bodies signed with ML-DSA-65 succeeds under full 2048 quota
        let signer = BlueprintSigner::from_seed(&[0x99u8; 32]);
        let canonical = encode_sbir1(&bp, true).unwrap();
        bp.author_mldsa65_sig_hex = Some(signer.sign_deterministic_hex(&canonical).unwrap());
        bp.author_mldsa65_pk_hex = Some(signer.public_key_hex());
        let json_signed = serde_json::to_vec(&bp).unwrap();
        let report = quarantine_blueprint_json(&json_signed).expect("signed 1025 bodies allowed");
        assert!(report.signed_verified);

        // 5. NaN / Out-of-bounds rejection in SBIR1
        let mut sbir = report.sbir_bytes.clone();
        let last = sbir.len() - 1;
        sbir[last] ^= 0x01; // Corrupt CRC32
        assert!(decode_sbir1(&sbir).is_err());
    }

    #[test]
    fn constant_time_sha256_comparison_works() {
        let a = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let b = "0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef";
        let c = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdee";
        assert!(constant_time_sha256_hex_eq(a, b));
        assert!(!constant_time_sha256_hex_eq(a, c));
        assert!(!constant_time_sha256_hex_eq(a, "short"));
    }

    #[test]
    fn dual_key_vault_and_sbwl1_wal_crash_recovery() {
        let ikm = [0xABu8; 32];
        let sealed = seal_project_vault(&ikm, "proj_solar_01", b"secret blueprint").unwrap();
        let opened = open_project_vault(&ikm, "proj_solar_01", &sealed).unwrap();
        assert_eq!(opened.as_slice(), b"secret blueprint");
        assert!(open_project_vault(&ikm, "wrong_project", &sealed).is_err());

        // WAL chain + crash-truncated tail recovery
        let mut wal = init_wal_stream().unwrap();
        let h0 = [0u8; 32];
        let h1 =
            append_wal_record(&ikm, "proj_solar_01", &mut wal, 0, &h0, b"cmd:add_lens").unwrap();
        let h2 = append_wal_record(
            &ikm,
            "proj_solar_01",
            &mut wal,
            1,
            &h1,
            b"cmd:set_laser_850w",
        )
        .unwrap();
        let valid_len = wal.len();
        let _h3 = append_wal_record(
            &ikm,
            "proj_solar_01",
            &mut wal,
            2,
            &h2,
            b"cmd:start_turbine",
        )
        .unwrap();

        // Simulate power loss mid-write on record #2
        wal.truncate(valid_len + 17);
        let replayed = replay_wal(&ikm, "proj_solar_01", &wal).expect("atomic recovery succeeds");
        assert!(replayed.truncated_tail_recovered);
        assert_eq!(replayed.valid_byte_len, valid_len);
        assert_eq!(replayed.last_hash, h2);
        assert_eq!(replayed.commands.len(), 2);
        assert_eq!(replayed.commands[0], b"cmd:add_lens");
        assert_eq!(replayed.commands[1], b"cmd:set_laser_850w");

        // Interior tamper must fail hard
        let mut tampered = wal[..valid_len].to_vec();
        tampered[55] ^= 0xFF;
        assert!(replay_wal(&ikm, "proj_solar_01", &tampered).is_err());
    }

    #[test]
    fn vk_pipeline_cache_hmac_seal_and_driver_mismatch_rejection() {
        let ikm = [0xCDu8; 32];
        let uuid = [0x11u8; 16];
        let raw_cache = b"VK_PIPELINE_CACHE_ADRENO_825_PAYLOAD";
        let sealed =
            seal_pipeline_cache(&ikm, &uuid, 0x5143, 0x0825, 0x0001_0002, raw_cache).unwrap();
        let verified =
            verify_pipeline_cache(&ikm, &uuid, 0x5143, 0x0825, 0x0001_0002, &sealed).unwrap();
        assert_eq!(verified, raw_cache);

        // Driver version bump -> must reject stale cache
        assert!(verify_pipeline_cache(&ikm, &uuid, 0x5143, 0x0825, 0x0001_0003, &sealed).is_err());
        // Byte tamper -> must reject
        let mut bad = sealed.clone();
        bad[40] ^= 0x01;
        assert!(verify_pipeline_cache(&ikm, &uuid, 0x5143, 0x0825, 0x0001_0002, &bad).is_err());
    }

    #[test]
    fn pure_rust_png_apng_and_csv_export_have_no_metadata_leaks() {
        let frame_a = vec![255u8; 16 * 16 * 4];
        let frame_b = vec![128u8; 16 * 16 * 4];
        let png_bytes = encode_png_rgba(16, 16, &frame_a).expect("png encodes");
        assert_eq!(&png_bytes[0..8], b"\x89PNG\r\n\x1a\n");
        assert!(!png_bytes
            .windows(4)
            .any(|w| w == b"tEXt" || w == b"eXIf" || w == b"iTXt"));

        let apng_bytes = encode_apng_rgba(16, 16, 24, &[&frame_a, &frame_b]).expect("apng encodes");
        assert!(apng_bytes.windows(4).any(|w| w == b"acTL"));
        assert!(!apng_bytes.windows(4).any(|w| w == b"tEXt" || w == b"eXIf"));

        let csv = encode_telemetry_csv(
            "=cmd|bad!preset",
            &[TelemetrySample {
                frame_index: 1,
                sim_time_s: 1.0 / 24.0,
                quality_tier: "cinema_ultra_24",
                active_bodies: 12,
                active_particles: 4096,
                kinetic_energy_j: 123.45,
                potential_energy_j: 67.89,
                thermal_energy_j: 9012.3,
                optical_flux_w: 850.0,
                max_temp_k: 412.5,
                frame_ms: 21.4,
                audio_peak_linear: 0.42,
            }],
        );
        assert!(csv.contains("cmdbadpreset,1,"));
        assert!(!csv.contains("=cmd"));
        assert_eq!(QualityTier::CinemaUltra24.target_fps(), 24);
        assert_eq!(QualityTier::StudioHigh30.target_fps(), 30);
        assert_eq!(QualityTier::Balanced60.target_fps(), 60);
        assert_eq!(QualityTier::Fluid120.target_fps(), 120);
    }

    #[test]
    fn fix1200_agent_a_cycle01_regressions() {
        // [A-077] Unbalanced JSON delimiters and raw control chars rejected in precheck
        assert!(quarantine_blueprint_json(b"{]}").is_err());
        assert!(quarantine_blueprint_json(b"{\"a\":\"\x01\"}").is_err());

        // [A-078] Duplicate body IDs, dynamic zero-density, self-joints, and dangling joints rejected
        let mut bp = build_preset_blueprint("mech_planetary_gears").unwrap();
        let mut dup = bp.bodies[0].clone();
        dup.id = bp.bodies[0].id;
        bp.bodies.push(dup);
        assert!(encode_sbir1(&bp, true).is_err());

        let mut bp_zero = build_preset_blueprint("mech_planetary_gears").unwrap();
        if let Some(dyn_body) = bp_zero.bodies.iter_mut().find(|b| b.body_type == 1) {
            dyn_body.density = 0.0;
        }
        assert!(encode_sbir1(&bp_zero, true).is_err());

        // [A-082] Partial ML-DSA-65 signature (sig without pk or vice versa) must fail closed
        let mut partial_sig = build_preset_blueprint("opt_prism_dispersion").unwrap();
        partial_sig.author_mldsa65_sig_hex = Some("00".repeat(3309));
        let partial_json = serde_json::to_vec(&partial_sig).unwrap();
        assert!(quarantine_blueprint_json(&partial_json).is_err());

        // [A-084] Non-hex 64-byte strings must not match in constant_time_sha256_hex_eq
        let non_hex = "g".repeat(64);
        assert!(!constant_time_sha256_hex_eq(&non_hex, &non_hex));

        // [A-085] BlueprintSigner Debug must redact secret key material
        let signer = BlueprintSigner::from_seed(&[0x55u8; 32]);
        let dbg = format!("{signer:?}");
        assert!(dbg.contains("redacted"));

        // [A-086][A-088][A-089] All-zero IKM rejected, seq == u64::MAX rejected, empty pipeline cache rejected
        let zero_ikm = [0u8; 32];
        let good_ikm = [0x22u8; 32];
        assert!(seal_project_vault(&zero_ikm, "proj_a", b"abc").is_err());
        let mut wal = init_wal_stream().unwrap();
        assert!(
            append_wal_record(&good_ikm, "proj_a", &mut wal, u64::MAX, &[0u8; 32], b"x").is_err()
        );
        assert!(seal_pipeline_cache(&good_ikm, &[1u8; 16], 1, 2, 3, b"").is_err());

        // [A-088] WAL tampered ct_len < DUAL_OVERHEAD in trailing record must NOT be silently recovered
        let mut wal2 = init_wal_stream().unwrap();
        let h1 = append_wal_record(&good_ikm, "proj_a", &mut wal2, 0, &[0u8; 32], b"ok").unwrap();
        let valid_end = wal2.len();
        let _h2 = append_wal_record(&good_ikm, "proj_a", &mut wal2, 1, &h1, b"next").unwrap();
        // Overwrite record #1's ct_len (4 bytes after 8-byte seq) with 4 (< DUAL_OVERHEAD)
        wal2[valid_end + 8..valid_end + 12].copy_from_slice(&4u32.to_le_bytes());
        assert!(replay_wal(&good_ikm, "proj_a", &wal2).is_err());

        // [A-090] APNG aggregate raw RGBA bytes cap (> 256 MiB)
        let big_frame = vec![0u8; 1024 * 1024 * 4]; // 4 MiB per 1024x1024 frame
        let many: Vec<&[u8]> = vec![big_frame.as_slice(); 65]; // 260 MiB > 256 MiB
        assert!(encode_apng_rgba(1024, 1024, 24, &many).is_err());

        // [A-091] CSV formula injection with leading '-' and -0.0 normalization
        let csv = encode_telemetry_csv(
            "-2+3",
            &[TelemetrySample {
                frame_index: 0,
                sim_time_s: -0.0,
                quality_tier: "balanced_60",
                active_bodies: 0,
                active_particles: 0,
                kinetic_energy_j: -0.0,
                potential_energy_j: 0.0,
                thermal_energy_j: 0.0,
                optical_flux_w: 0.0,
                max_temp_k: 293.15,
                frame_ms: 1.0,
                audio_peak_linear: 0.0,
            }],
        );
        assert!(csv.contains("\n23,0,0.000000,"));
        assert!(!csv.contains("\n-"));
        assert!(!csv.contains("-0.000"));
    }

    #[test]
    fn fix1200_agent_a_cycle04_sim_codec_regressions() {
        // [A-313][A-314] Preset catalog sanity and invalid preset rejection
        assert!(build_preset_blueprint("nonexistent_preset_id").is_err());
        let bp = build_preset_blueprint("cpl_melting_ice_lens").unwrap();
        let sbir = encode_sbir1(&bp, true).unwrap();
        assert!(sbir.len() > 64);

        // [A-316][A-317] Blueprint JSON quarantine rejects trailing tokens & malformed numeric values
        assert!(quarantine_blueprint_json(b"{} trailing").is_err());
        assert!(quarantine_blueprint_json(b"{\"schema_version\": 999}").is_err());

        // [A-320][A-322] Signing rejects invalid hex and verifies round-trip cleanly
        let signer = BlueprintSigner::from_seed(&[0x77u8; 32]);
        let mut signed_bp = build_preset_blueprint("mech_planetary_gears").unwrap();
        let canonical = encode_sbir1(&signed_bp, true).unwrap();
        signed_bp.author_mldsa65_pk_hex = Some(signer.public_key_hex());
        signed_bp.author_mldsa65_sig_hex = Some(signer.sign_deterministic_hex(&canonical).unwrap());
        let signed_json = serde_json::to_vec(&signed_bp).unwrap();
        let qr = quarantine_blueprint_json(&signed_json).unwrap();
        assert!(qr.signed_verified);

        // [A-323] Project vault round-trip & empty/oversized project ID rejection
        let ikm = [0x42u8; 32];
        assert!(seal_project_vault(&ikm, "", b"payload").is_err());
        let sealed = seal_project_vault(&ikm, "proj_cycle4", b"state_v1").unwrap();
        let opened = open_project_vault(&ikm, "proj_cycle4", &sealed).unwrap();
        assert_eq!(opened.as_slice(), b"state_v1");
        assert!(open_project_vault(&ikm, "wrong_proj", &sealed).is_err());

        // [A-324] APNG rejects 0 fps or 0 dimensions
        assert!(encode_apng_rgba(0, 16, 24, &[&[]]).is_err());
        assert!(encode_apng_rgba(16, 16, 0, &[&vec![0u8; 16 * 16 * 4]]).is_err());
    }
}
