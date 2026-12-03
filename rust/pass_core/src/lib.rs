//! # pass_core — Bucket PASS 2026 native core
//!
//! Pure-Rust, fully offline security core of the PASS vault in DAYTOOL:
//! key derivation, hybrid post-quantum key wrapping, double AEAD storage, the 4-level
//! password judge, the signed tamper-evident log, lossless metadata stripping, encrypted
//! backups and native anti-tamper checks. Plaintext keys never leave this library: the
//! Kotlin side only holds handles and receives the data it has to display.

pub mod anti_tamper;
pub mod api;
pub mod audit_log;
pub mod backup;
pub mod cash_drive_snapshot;
pub mod crypto;
pub mod error;
pub mod integrity_kdf;
pub mod jni_bridge;
pub mod kdf;
pub mod log_chain;
pub mod media_job;
pub mod media_sanitize;
pub mod password_judge;
pub mod pqc;
pub mod secure;
pub mod util;
pub mod vault;

pub use error::{PassError, Result};

/// Library version reported to the app.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod cycle2_regressions {
    use super::*;
    use std::fs;
    use std::io::Cursor;

    #[test]
    fn fix1200_agent_a_cycle02_pass_core_regressions() {
        // [A-137][A-138][A-141][A-142] audit_log redaction, zero-key rejection, control chars, corrupted tail
        let red = audit_log::redact_audit_detail(
            "Basic dXNlcjpwYXNz token:abc123 password:secret -----BEGIN PRIVATE KEY-----",
        );
        assert_eq!(red, "[REDACTED_PEM]");
        let red2 = audit_log::redact_audit_detail("Basic dXNlcjpwYXNz secret:topsecret");
        assert!(!red2.contains("dXNlcjpwYXNz"));
        assert!(!red2.contains("topsecret"));

        let tmp_audit =
            std::env::temp_dir().join(format!("pass_c2_audit_{}.db", util::new_id().unwrap()));
        let _ = fs::remove_file(&tmp_audit);
        // Zero HMAC key rejected
        assert!(audit_log::append_entry(
            &tmp_audit, &[0u8; 32], 1, 1, "EVT", "safe", "L1", "ok", "",
        )
        .is_err());
        let key = [0x5Au8; 32];
        // Control char in event_code rejected
        assert!(audit_log::append_entry(
            &tmp_audit, &key, 1, 1, "EVT\nBAD", "safe", "L1", "ok", "",
        )
        .is_err());
        audit_log::append_entry(&tmp_audit, &key, 1, 1, "EVT", "safe", "L1", "ok", "").unwrap();
        // Appending with wrong key must fail closed on tail MAC check
        assert!(audit_log::append_entry(
            &tmp_audit,
            &[0x11u8; 32],
            2,
            2,
            "EVT2",
            "safe",
            "L1",
            "ok",
            "",
        )
        .is_err());
        let _ = fs::remove_file(&tmp_audit);

        // [A-143][A-144] cash_drive_snapshot caps passphrase length and validates expected_entry_id
        let fast = kdf::KdfParams {
            m_kib: 64,
            t_cost: 1,
            p_lanes: 1,
        };
        let huge_pw = vec![b'A'; cash_drive_snapshot::MAX_PASSPHRASE_BYTES + 1];
        assert!(
            cash_drive_snapshot::seal_snapshot_with_params("demo_1", &huge_pw, b"x", fast).is_err()
        );
        let sealed = cash_drive_snapshot::seal_snapshot_with_params(
            "demo_1",
            b"passphrase-1234",
            b"x",
            fast,
        )
        .unwrap();
        assert!(cash_drive_snapshot::open_snapshot("../bad", b"passphrase-1234", &sealed).is_err());

        // [A-146][A-147] integrity_kdf rejects zero IKM, whitespace domain, non-hex fields
        let pctx = integrity_kdf::PersistentIntegrityContext {
            signing_pin_hex: "aa".repeat(32),
            device_locked: true,
            boot_state: "VERIFIED".into(),
        };
        assert!(integrity_kdf::derive_persistent_key(&[0u8; 32], &pctx, "dom").is_err());
        assert!(integrity_kdf::derive_persistent_key(&[1u8; 32], &pctx, "bad dom").is_err());
        let bad_hex = integrity_kdf::PersistentIntegrityContext {
            signing_pin_hex: "zzzz".into(),
            device_locked: true,
            boot_state: "VERIFIED".into(),
        };
        assert!(integrity_kdf::derive_persistent_key(&[1u8; 32], &bad_hex, "dom").is_err());

        // [A-148][A-150] password_judge bounds huge input and rejects malformed block hashes
        let giant_pw = vec![b'A'; 10_000];
        let jr = password_judge::evaluate(&giant_pw, None);
        assert_eq!(jr.level, password_judge::Level::DangerRed);
        assert!(password_judge::BlockList::from_hex(&"aa".repeat(32), &["abcd".into()]).is_err());

        // [A-153] kdf rejects bad out_len / short salt / huge password
        assert!(kdf::argon2id(b"pw", &[], b"1234567", fast, 32).is_err());
        assert!(kdf::argon2id(b"pw", &[], &[1u8; 16], fast, 0).is_err());

        // [A-156] container rejects zero/short root_dek
        assert!(
            crypto::container::ContainerWriter::create(Vec::new(), &[0u8; 32], [1; 16]).is_err()
        );
        assert!(
            crypto::container::ContainerReader::open(Cursor::new(vec![0u8; 256]), &[0u8; 32])
                .is_err()
        );

        // [A-160] pqc rejects ML-DSA ctx > 255 and redacts Debug
        let sk = pqc::HybridSecret::generate().unwrap();
        assert!(format!("{sk:?}").contains("redacted"));
        let dsa = pqc::MlDsaKeypair::from_seed(&[7u8; 32]).unwrap();
        assert!(format!("{dsa:?}").contains("redacted"));
        assert!(dsa.sign(b"msg", &[0u8; 256]).is_err());
        assert!(!pqc::mldsa_verify(
            &dsa.public_key(),
            b"msg",
            &[0u8; 256],
            &[0u8; pqc::MLDSA65_SIG_LEN],
        ));

        // [A-162] atomic_write rejects path without file_name
        assert!(util::atomic_write(std::path::Path::new("/"), b"x").is_err());

        // [A-164] normalize_recovery_code bounds length and create_header rejects empty password
        assert!(vault::header::normalize_recovery_code(&"A".repeat(300)).is_err());
        assert!(vault::header::create_header(&vault::header::NewVault {
            password: b"",
            pepper: &[1u8; 32],
            hw_salt: [1u8; 32],
            kdf: fast,
            recovery_kdf: fast,
            attestation_genesis_hash: [0u8; 32],
            strongbox: false,
            header_signer: &dsa,
            now_ms: 1000,
        })
        .is_err());

        // [A-169] mountinfo octal unescaping detects hidden /data/adb / magisk
        let mi = "10 1 0:1 / /system/bin\\040test ro - overlay /data/adb/magisk\\040mod rw\n";
        let hits = anti_tamper::parse_mountinfo_anomalies(mi);
        assert!(!hits.is_empty());
    }

    #[test]
    fn fix1200_agent_a_cycle04_pass_core_regressions() {
        // [A-349] integrity_kdf rejects control characters & whitespace in boot_state
        let bad_ctx = integrity_kdf::PersistentIntegrityContext {
            signing_pin_hex: "aa".repeat(32),
            device_locked: true,
            boot_state: "VERIFIED\nFAKE".into(),
        };
        assert!(integrity_kdf::derive_persistent_key(&[0x11u8; 32], &bad_ctx, "dom").is_err());

        // [A-358] password_judge rejects excessive blocklist entries cleanly
        let too_many: Vec<String> = (0..4_100).map(|_| "aa".repeat(32)).collect();
        assert!(password_judge::BlockList::from_hex(&"22".repeat(32), &too_many).is_err());

        // [A-364] audit_log rejects non-regular file (directory) fail-closed
        let dir_path = std::env::temp_dir();
        assert!(audit_log::load_entries(&dir_path).is_err());
        assert!(audit_log::append_entry(
            &dir_path,
            &[0x33u8; 32],
            1,
            1,
            "EVT",
            "ok",
            "L1",
            "ok",
            "",
        )
        .is_err());

        // [A-347] container rejects truncated / non-magic stream cleanly
        assert!(crypto::container::ContainerReader::open(
            Cursor::new(b"BADMAGIC".to_vec()),
            &[0x44u8; 32]
        )
        .is_err());
    }
}
