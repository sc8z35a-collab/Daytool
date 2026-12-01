//! **Rocin'Time v1.0** native core library.
//!
//! 10-year fixed digital time capsule engine for DAYTOOL:
//! - Chrono-PQ 3-layer envelope (`drand quicknet` BLS12-381 IBE + zero-oracle 2-factor
//!   Argon2id 512 MiB + heterogeneous Dual-AEAD AES-256-GCM & ChaCha20-Poly1305)
//! - 100% RS-FEC (`reed-solomon-simd`) with 3-tier adaptive geometry (`MICRO` / `STANDARD` /
//!   `LARGE_VIDEO`) and 4-stripe interleaving (`<= 3.0x` JPEG/Video, `<= 30.0x` Text)
//! - Minimal pure-Rust Store-only (Method 0) ZIP64 codec + ZIP-bypass carving
//! - Non-decrypting scrub & repair (Idea 1), multi-copy merge rescue (Idea 8),
//!   ML-DSA-65 + SLH-DSA dual PQC signatures (Idea 9), and parallel bit-rot health gauge (Idea 10)

#![cfg_attr(not(feature = "android-jni"), forbid(unsafe_code))]
#![cfg_attr(feature = "android-jni", deny(unsafe_code))]

pub mod archive;
pub mod capsule;
pub mod container;
pub mod error;
pub mod fec;
#[cfg(feature = "android-jni")]
pub mod jni_bridge;
pub mod kdf;
pub mod params;
pub mod signing;
pub mod streaming;
pub mod tlock_ibe;
pub mod zip64;

pub use archive::{
    diagnose_2036_compatibility, sanitize_item, ArchiveInputItem, ArchiveRecoveredItem,
    CodecCompatReport, EntryType,
};
pub use capsule::{
    inspect_capsule_zip_health, merge_rescue_capsule_zips, scrub_and_repair_capsule_zip,
    seal_capsule_zip, unlock_capsule_zip, verify_capsule_zip_readback, verify_manifest_dual_pqc,
    AiPreferences, CapsuleManifest, SealOptions, SealSecret, SealedCapsuleOutput, UnlockSecret,
    UnlockedCapsuleOutput,
};
pub use container::{ContainerHealthReport, LocatedContainer, Superblock, TimelockSlot};
pub use error::{Result, RocinError};
pub use fec::SuperStripeHealth;
pub use kdf::{
    format_recovery_sheet, parse_recovery_sheet, verify_recovery_quiz, Argon2Config,
    ZeroOracleUserSlots,
};
pub use params::{
    quicknet_round_to_unix, CapsuleGeometry, GeometryTier, LockDuration, ProtectionMode,
    DRAND_CHAIN_HASH, DRAND_CHAIN_HASH_HEX, DRAND_DEFAULT_RELAYS, DRAND_GENESIS_TIME,
    DRAND_NETWORK_ID, DRAND_PERIOD_SEC, DRAND_PUBLIC_KEY_G2, DRAND_PUBLIC_KEY_G2_HEX,
    DRAND_SCHEME_ID, FORMAT_VERSION, LOCK_ROUNDS_10Y, LOCK_SECONDS_10Y,
};
pub use signing::{DualPqKeypair, DualPqPublicKey, DualPqSignature};
pub use tlock_ibe::{
    verify_quorum_current_round, BlsfulBackend, PairingBackend, TimelockCiphertext,
};
