//! `vault_header.bin`: KDF parameters, salts and the two key slots that wrap the Root DEK.
//!
//! ```text
//! body   = magic "BPASS26\x01" | version u16 | flags u16 | argon2 m,t,p (u32 x3)
//!          | hw_salt [32] | kdf_salt [32] | attestation_genesis_hash [32] | vault_id [16]
//!          | created_at_ms i64 | primary slot | recovery slot | ml-dsa-65 public key
//! signed = body | u32 len | ML-DSA-65 signature over body (header_sig_pqc, 3,309 B)
//! file   = signed | HMAC-SHA256 by the Keystore key pass_state_seal_v1 (header_mac_hw, 32 B,
//!          appended and checked by the Kotlin side)
//! ```
//!
//! Primary slot (hybrid PQC key wrap):
//! 1. KEK = Argon2id(master password, secret = hardware pepper, kdf_salt)        (512 bit)
//! 2. the hybrid ML-KEM-1024 + X25519 secret key is sealed under HKDF(KEK, slot_salt)
//! 3. the Root DEK (512 bit) is sealed under HKDF(KEK || hybrid shared secret, slot_salt),
//!    where the shared secret was encapsulated to that hybrid key.
//!
//! Recovery slot: Root DEK sealed under Argon2id(recovery code, secret = pepper, rec_salt).
//! Every slot write uses fresh salts, so no derived key ever encrypts twice.

use serde::Serialize;

use crate::crypto::dual::{open_small, seal_small, DualKey};
use crate::error::{PassError, Result};
use crate::kdf::{argon2id, derive_kek, KdfParams};
use crate::pqc::{
    self, HybridCiphertext, HybridSecret, MlDsaKeypair, MLDSA65_PK_LEN, MLDSA65_SIG_LEN,
    MLKEM1024_CT_LEN,
};
use crate::secure::{random_array, SecureBuf};
use crate::util::{ByteReader, ByteWriter};

pub const VAULT_MAGIC: &[u8; 8] = b"BPASS26\x01";
pub const HEADER_VERSION: u16 = 1;
pub const FLAG_STRONGBOX: u16 = 1 << 0;
pub const FLAG_DUAL_AEAD: u16 = 1 << 1;
pub const FLAG_PQC_HYBRID: u16 = 1 << 2;
const HEADER_SIG_CTX: &[u8] = b"BPASS26-HEADER-v1";
pub const ROOT_DEK_LEN: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrimarySlot {
    pub slot_salt: [u8; 32],
    pub kem_ct: HybridCiphertext,
    pub wrapped_kem_secret: Vec<u8>,
    pub wrapped_root_dek: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoverySlot {
    pub rec_salt: [u8; 32],
    pub kdf: KdfParams,
    pub wrapped_root_dek: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultHeader {
    pub flags: u16,
    pub kdf: KdfParams,
    pub hw_salt: [u8; 32],
    pub kdf_salt: [u8; 32],
    pub attestation_genesis_hash: [u8; 32],
    pub vault_id: [u8; 16],
    pub created_at_ms: i64,
    pub primary: PrimarySlot,
    pub recovery: RecoverySlot,
    pub mldsa_pk: Vec<u8>,
}

/// Public summary for the UI (no secrets).
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HeaderInfo {
    pub vault_id: String,
    pub created_at_ms: i64,
    pub strongbox: bool,
    pub dual_aead: bool,
    pub pqc_hybrid: bool,
    pub kdf: KdfParams,
    pub recovery_kdf: KdfParams,
    pub hw_salt_hex: String,
}

fn slot_aad(vault_id: &[u8; 16], label: &[u8]) -> Vec<u8> {
    let mut a = Vec::with_capacity(8 + 2 + 16 + label.len());
    a.extend_from_slice(VAULT_MAGIC);
    a.extend_from_slice(&HEADER_VERSION.to_be_bytes());
    a.extend_from_slice(vault_id);
    a.extend_from_slice(label);
    a
}

fn info(label: &str, vault_id: &[u8; 16]) -> Vec<u8> {
    let mut i = label.as_bytes().to_vec();
    i.extend_from_slice(vault_id);
    i
}

fn kem_context(vault_id: &[u8; 16]) -> Vec<u8> {
    info("BPASS26/vault-primary/v1", vault_id)
}

impl VaultHeader {
    pub fn info(&self) -> HeaderInfo {
        HeaderInfo {
            vault_id: crate::util::hex(&self.vault_id),
            created_at_ms: self.created_at_ms,
            strongbox: self.flags & FLAG_STRONGBOX != 0,
            dual_aead: self.flags & FLAG_DUAL_AEAD != 0,
            pqc_hybrid: self.flags & FLAG_PQC_HYBRID != 0,
            kdf: self.kdf,
            recovery_kdf: self.recovery.kdf,
            hw_salt_hex: crate::util::hex(&self.hw_salt),
        }
    }

    fn body(&self) -> Vec<u8> {
        let mut w = ByteWriter::with_capacity(6000);
        w.raw(VAULT_MAGIC)
            .u16(HEADER_VERSION)
            .u16(self.flags)
            .u32(self.kdf.m_kib)
            .u32(self.kdf.t_cost)
            .u32(self.kdf.p_lanes)
            .raw(&self.hw_salt)
            .raw(&self.kdf_salt)
            .raw(&self.attestation_genesis_hash)
            .raw(&self.vault_id)
            .i64(self.created_at_ms)
            // primary slot
            .raw(&self.primary.slot_salt)
            .bytes32(&self.primary.kem_ct.mlkem_ct)
            .raw(&self.primary.kem_ct.x25519_eph_pk)
            .bytes32(&self.primary.wrapped_kem_secret)
            .bytes32(&self.primary.wrapped_root_dek)
            // recovery slot
            .raw(&self.recovery.rec_salt)
            .u32(self.recovery.kdf.m_kib)
            .u32(self.recovery.kdf.t_cost)
            .u32(self.recovery.kdf.p_lanes)
            .bytes32(&self.recovery.wrapped_root_dek)
            .bytes32(&self.mldsa_pk);
        w.into_vec()
    }

    /// Body + ML-DSA-65 signature made with the hardware-derived signing key.
    pub fn sign(&self, header_signer: &MlDsaKeypair) -> Result<Vec<u8>> {
        if !crate::secure::ct_eq(&header_signer.public_key(), &self.mldsa_pk) {
            return Err(PassError::InvalidInput(
                "header signer does not match".into(),
            ));
        }
        let body = self.body();
        let sig = header_signer.sign(&body, HEADER_SIG_CTX)?;
        let mut w = ByteWriter::with_capacity(body.len() + 4 + sig.len());
        w.raw(&body).bytes32(&sig);
        Ok(w.into_vec())
    }

    /// Parses a signed header and checks its ML-DSA-65 signature. When `expected_pk` is
    /// given (derived from this device's hardware seed), the header must have been signed
    /// by that key: a header copied from another vault or device is refused.
    pub fn parse_signed(signed: &[u8], expected_pk: Option<&[u8]>) -> Result<VaultHeader> {
        let mut r = ByteReader::new(signed);
        if r.raw(8)? != VAULT_MAGIC {
            return Err(PassError::Format("not a PASS vault header".into()));
        }
        let version = r.u16()?;
        if version != HEADER_VERSION {
            return Err(PassError::Unsupported(format!(
                "vault header version {version}"
            )));
        }
        let flags = r.u16()?;
        const KNOWN_FLAGS: u16 = FLAG_STRONGBOX | FLAG_DUAL_AEAD | FLAG_PQC_HYBRID;
        if flags & !KNOWN_FLAGS != 0 {
            return Err(PassError::Unsupported(format!(
                "unknown vault header flags 0x{flags:04x}"
            )));
        }
        let kdf = KdfParams {
            m_kib: r.u32()?,
            t_cost: r.u32()?,
            p_lanes: r.u32()?,
        };
        kdf.validate()?;
        let hw_salt = r.array()?;
        let kdf_salt = r.array()?;
        let attestation_genesis_hash = r.array()?;
        let vault_id = r.array()?;
        let created_at_ms = r.i64()?;
        if created_at_ms < 0 {
            return Err(PassError::Format("negative vault timestamp".into()));
        }
        let slot_salt = r.array()?;
        let mlkem_ct = r.bytes32(MLKEM1024_CT_LEN)?.to_vec();
        if mlkem_ct.len() != MLKEM1024_CT_LEN {
            return Err(PassError::Format("ml-kem ciphertext length".into()));
        }
        let x25519_eph_pk = r.array()?;
        let expected_kem_wrap =
            pqc::MLKEM_SEED_LEN + pqc::X25519_LEN + crate::crypto::dual::DUAL_OVERHEAD;
        let expected_dek_wrap = ROOT_DEK_LEN + crate::crypto::dual::DUAL_OVERHEAD;
        let wrapped_kem_secret = r.bytes32(512)?.to_vec();
        if wrapped_kem_secret.len() != expected_kem_wrap {
            return Err(PassError::Format("wrapped kem secret length".into()));
        }
        let wrapped_root_dek = r.bytes32(512)?.to_vec();
        if wrapped_root_dek.len() != expected_dek_wrap {
            return Err(PassError::Format("wrapped root DEK length".into()));
        }
        let rec_salt = r.array()?;
        let rec_kdf = KdfParams {
            m_kib: r.u32()?,
            t_cost: r.u32()?,
            p_lanes: r.u32()?,
        };
        rec_kdf.validate()?;
        let rec_wrapped = r.bytes32(512)?.to_vec();
        if rec_wrapped.len() != expected_dek_wrap {
            return Err(PassError::Format("recovery wrapped DEK length".into()));
        }
        let mldsa_pk = r.bytes32(MLDSA65_PK_LEN)?.to_vec();
        if mldsa_pk.len() != MLDSA65_PK_LEN {
            return Err(PassError::Format("ml-dsa public key length".into()));
        }
        let body_len = r.position();
        let sig = r.bytes32(MLDSA65_SIG_LEN)?;
        if sig.len() != MLDSA65_SIG_LEN {
            return Err(PassError::Format("ml-dsa signature length".into()));
        }
        if !r.is_empty() {
            return Err(PassError::Tampered(
                "bytes after the header signature".into(),
            ));
        }
        if let Some(pk) = expected_pk {
            if !crate::secure::ct_eq(pk, mldsa_pk.as_slice()) {
                return Err(PassError::Tampered("header signed by another key".into()));
            }
        }
        if !pqc::mldsa_verify(&mldsa_pk, &signed[..body_len], HEADER_SIG_CTX, sig) {
            return Err(PassError::Tampered(
                "header ML-DSA-65 signature invalid".into(),
            ));
        }
        Ok(VaultHeader {
            flags,
            kdf,
            hw_salt,
            kdf_salt,
            attestation_genesis_hash,
            vault_id,
            created_at_ms,
            primary: PrimarySlot {
                slot_salt,
                kem_ct: HybridCiphertext {
                    mlkem_ct,
                    x25519_eph_pk,
                },
                wrapped_kem_secret,
                wrapped_root_dek,
            },
            recovery: RecoverySlot {
                rec_salt,
                kdf: rec_kdf,
                wrapped_root_dek: rec_wrapped,
            },
            mldsa_pk,
        })
    }
}

/// Builds the primary slot for `root_dek` under `kek` (fresh salt and fresh hybrid keys).
pub fn build_primary_slot(
    kek: &SecureBuf,
    root_dek: &SecureBuf,
    vault_id: &[u8; 16],
) -> Result<PrimarySlot> {
    if root_dek.len() != ROOT_DEK_LEN {
        return Err(PassError::InvalidInput("root DEK must be 64 bytes".into()));
    }
    let slot_salt: [u8; 32] = random_array()?;
    let hybrid = HybridSecret::generate()?;
    let k1 = DualKey::derive(
        kek.as_slice(),
        &slot_salt,
        &info("BPASS26/kem-wrap/v1", vault_id),
    );
    let secret_bytes = hybrid.to_secure_bytes();
    let wrapped_kem_secret = seal_small(
        &k1,
        &slot_aad(vault_id, b"primary-kem"),
        secret_bytes.as_slice(),
    )?;
    let (kem_ct, ss) = pqc::encapsulate(&hybrid.public(), &kem_context(vault_id))?;
    let k2 = dek_wrap_key(kek, &ss, &slot_salt, vault_id);
    let wrapped_root_dek = seal_small(
        &k2,
        &slot_aad(vault_id, b"primary-dek"),
        root_dek.as_slice(),
    )?;
    Ok(PrimarySlot {
        slot_salt,
        kem_ct,
        wrapped_kem_secret,
        wrapped_root_dek,
    })
}

fn dek_wrap_key(
    kek: &SecureBuf,
    ss: &SecureBuf,
    slot_salt: &[u8; 32],
    vault_id: &[u8; 16],
) -> DualKey {
    let mut ikm = SecureBuf::zeroed(kek.len() + ss.len());
    ikm.as_mut_slice()[..kek.len()].copy_from_slice(kek.as_slice());
    ikm.as_mut_slice()[kek.len()..].copy_from_slice(ss.as_slice());
    DualKey::derive(
        ikm.as_slice(),
        slot_salt,
        &info("BPASS26/dek-wrap/v1", vault_id),
    )
}

/// Opens the primary slot with a KEK. A wrong password fails on the first AEAD
/// (`WrongPassword`); a manipulated slot fails as `Tampered`.
pub fn open_primary_slot(
    kek: &SecureBuf,
    slot: &PrimarySlot,
    vault_id: &[u8; 16],
) -> Result<SecureBuf> {
    let k1 = DualKey::derive(
        kek.as_slice(),
        &slot.slot_salt,
        &info("BPASS26/kem-wrap/v1", vault_id),
    );
    let secret_bytes = match open_small(
        &k1,
        &slot_aad(vault_id, b"primary-kem"),
        &slot.wrapped_kem_secret,
    ) {
        Ok(s) => s,
        Err(PassError::Tampered(_)) => return Err(PassError::WrongPassword),
        Err(e) => return Err(e),
    };
    let hybrid = HybridSecret::from_bytes(secret_bytes.as_slice())?;
    let ss = pqc::decapsulate(&hybrid, &slot.kem_ct, &kem_context(vault_id))?;
    let k2 = dek_wrap_key(kek, &ss, &slot.slot_salt, vault_id);
    let dek = open_small(
        &k2,
        &slot_aad(vault_id, b"primary-dek"),
        &slot.wrapped_root_dek,
    )
    .map_err(|_| {
        PassError::Tampered("primary key slot (DEK layer) failed authentication".into())
    })?;
    if dek.len() != ROOT_DEK_LEN {
        return Err(PassError::Tampered("root DEK length".into()));
    }
    Ok(dek)
}

// ---------------------------------------------------------------------------------------
// Recovery code
// ---------------------------------------------------------------------------------------

const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
pub const RECOVERY_CHARS: usize = 25; // 125 bits

/// New single-use recovery code `XXXXX-XXXXX-XXXXX-XXXXX-XXXXX` (Crockford base32).
pub fn new_recovery_code() -> Result<zeroize::Zeroizing<String>> {
    let raw = zeroize::Zeroizing::new(random_array::<RECOVERY_CHARS>()?);
    let mut s = zeroize::Zeroizing::new(String::with_capacity(RECOVERY_CHARS + 4));
    for (i, b) in raw.iter().enumerate() {
        if i > 0 && i % 5 == 0 {
            s.push('-');
        }
        s.push(CROCKFORD[(b & 31) as usize] as char);
    }
    Ok(s)
}

/// Canonical form used for key derivation: 25 symbols, upper case, O→0, I/L→1.
pub fn normalize_recovery_code(input: &str) -> Result<zeroize::Zeroizing<String>> {
    if input.len() > 256 {
        return Err(PassError::InvalidInput(
            "リカバリーコードが長すぎます".into(),
        ));
    }
    let mut out = zeroize::Zeroizing::new(String::with_capacity(RECOVERY_CHARS));
    for c in input.chars() {
        let c = c.to_ascii_uppercase();
        let mapped = match c {
            '-' | ' ' | '\u{3000}' => continue,
            'O' => '0',
            'I' | 'L' => '1',
            c if c.is_ascii() && CROCKFORD.contains(&(c as u8)) => c,
            _ => {
                return Err(PassError::InvalidInput(
                    "リカバリーコードに使えない文字があります".into(),
                ))
            }
        };
        if out.len() >= RECOVERY_CHARS {
            return Err(PassError::InvalidInput(
                "リカバリーコードは25文字です".into(),
            ));
        }
        out.push(mapped);
    }
    if out.len() != RECOVERY_CHARS {
        return Err(PassError::InvalidInput(
            "リカバリーコードは25文字です".into(),
        ));
    }
    Ok(out)
}

pub fn build_recovery_slot(
    code: &str,
    pepper: &[u8],
    kdf: KdfParams,
    root_dek: &SecureBuf,
    vault_id: &[u8; 16],
) -> Result<RecoverySlot> {
    if root_dek.len() != ROOT_DEK_LEN {
        return Err(PassError::InvalidInput("root DEK must be 64 bytes".into()));
    }
    let norm = normalize_recovery_code(code)?;
    let rec_salt: [u8; 32] = random_array()?;
    let rk = argon2id(norm.as_bytes(), pepper, &rec_salt, kdf, 64)?;
    let k = DualKey::derive(
        rk.as_slice(),
        &rec_salt,
        &info("BPASS26/recovery-wrap/v1", vault_id),
    );
    let wrapped_root_dek = seal_small(
        &k,
        &slot_aad(vault_id, b"recovery-dek"),
        root_dek.as_slice(),
    )?;
    Ok(RecoverySlot {
        rec_salt,
        kdf,
        wrapped_root_dek,
    })
}

pub fn open_recovery_slot(
    code: &str,
    pepper: &[u8],
    slot: &RecoverySlot,
    vault_id: &[u8; 16],
) -> Result<SecureBuf> {
    let norm = normalize_recovery_code(code).map_err(|_| PassError::WrongRecoveryCode)?;
    let rk = argon2id(norm.as_bytes(), pepper, &slot.rec_salt, slot.kdf, 64)?;
    let k = DualKey::derive(
        rk.as_slice(),
        &slot.rec_salt,
        &info("BPASS26/recovery-wrap/v1", vault_id),
    );
    let dek = open_small(
        &k,
        &slot_aad(vault_id, b"recovery-dek"),
        &slot.wrapped_root_dek,
    )
    .map_err(|_| PassError::WrongRecoveryCode)?;
    if dek.len() != ROOT_DEK_LEN {
        return Err(PassError::Tampered("root DEK length".into()));
    }
    Ok(dek)
}

/// Everything needed to create a vault.
pub struct NewVault<'a> {
    pub password: &'a [u8],
    pub pepper: &'a [u8],
    pub hw_salt: [u8; 32],
    pub kdf: KdfParams,
    pub recovery_kdf: KdfParams,
    pub attestation_genesis_hash: [u8; 32],
    pub strongbox: bool,
    pub header_signer: &'a MlDsaKeypair,
    pub now_ms: i64,
}

/// Creates the header, a fresh Root DEK and the first recovery code.
pub fn create_header(p: &NewVault) -> Result<(VaultHeader, SecureBuf, zeroize::Zeroizing<String>)> {
    if p.password.is_empty() {
        return Err(PassError::InvalidInput("empty password".into()));
    }
    if p.now_ms < 0 {
        return Err(PassError::InvalidInput("negative vault timestamp".into()));
    }
    let vault_id: [u8; 16] = random_array()?;
    let kdf_salt: [u8; 32] = random_array()?;
    let root_dek = SecureBuf::random(ROOT_DEK_LEN)?;
    let kek = derive_kek(p.password, p.pepper, &kdf_salt, p.kdf)?;
    let primary = build_primary_slot(&kek, &root_dek, &vault_id)?;
    drop(kek);
    let code = new_recovery_code()?;
    let recovery = build_recovery_slot(&code, p.pepper, p.recovery_kdf, &root_dek, &vault_id)?;
    let mut flags = FLAG_DUAL_AEAD | FLAG_PQC_HYBRID;
    if p.strongbox {
        flags |= FLAG_STRONGBOX;
    }
    let header = VaultHeader {
        flags,
        kdf: p.kdf,
        hw_salt: p.hw_salt,
        kdf_salt,
        attestation_genesis_hash: p.attestation_genesis_hash,
        vault_id,
        created_at_ms: p.now_ms,
        primary,
        recovery,
        mldsa_pk: p.header_signer.public_key(),
    };
    Ok((header, root_dek, code))
}

/// Derives the KEK for `password` and opens the primary slot.
pub fn unlock_with_password(
    header: &VaultHeader,
    password: &[u8],
    pepper: &[u8],
) -> Result<SecureBuf> {
    let kek = derive_kek(password, pepper, &header.kdf_salt, header.kdf)?;
    open_primary_slot(&kek, &header.primary, &header.vault_id)
}

/// New master password: fresh kdf_salt, fresh hybrid keys, same Root DEK.
pub fn rewrap_password(
    header: &mut VaultHeader,
    root_dek: &SecureBuf,
    new_password: &[u8],
    pepper: &[u8],
    kdf: KdfParams,
) -> Result<()> {
    if new_password.is_empty() {
        return Err(PassError::InvalidInput("empty password".into()));
    }
    let kdf_salt: [u8; 32] = random_array()?;
    let kek = derive_kek(new_password, pepper, &kdf_salt, kdf)?;
    header.primary = build_primary_slot(&kek, root_dek, &header.vault_id)?;
    header.kdf_salt = kdf_salt;
    header.kdf = kdf;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) const FAST: KdfParams = KdfParams {
        m_kib: 64,
        t_cost: 1,
        p_lanes: 1,
    };

    fn new_vault(signer: &MlDsaKeypair) -> (VaultHeader, SecureBuf, zeroize::Zeroizing<String>) {
        create_header(&NewVault {
            password: b"Kx9#vQ2!mTz7@Lp4Rw%",
            pepper: b"hardware-pepper-32-bytes-0000000",
            hw_salt: [1; 32],
            kdf: FAST,
            recovery_kdf: FAST,
            attestation_genesis_hash: [2; 32],
            strongbox: true,
            header_signer: signer,
            now_ms: 1_700_000_000_000,
        })
        .unwrap()
    }

    #[test]
    fn create_sign_parse_unlock() {
        let signer = MlDsaKeypair::from_seed(&[5; 32]).unwrap();
        let (header, dek, code) = new_vault(&signer);
        let signed = header.sign(&signer).unwrap();
        let parsed = VaultHeader::parse_signed(&signed, Some(&signer.public_key())).unwrap();
        assert_eq!(parsed, header);
        assert!(parsed.info().strongbox && parsed.info().pqc_hybrid && parsed.info().dual_aead);
        let pepper = b"hardware-pepper-32-bytes-0000000";
        let opened = unlock_with_password(&parsed, b"Kx9#vQ2!mTz7@Lp4Rw%", pepper).unwrap();
        assert_eq!(opened.as_slice(), dek.as_slice());
        assert!(matches!(
            unlock_with_password(&parsed, b"Kx9#vQ2!mTz7@Lp4Rw&", pepper),
            Err(PassError::WrongPassword)
        ));
        // Same password on another device (other pepper) does not open the vault.
        assert!(matches!(
            unlock_with_password(&parsed, b"Kx9#vQ2!mTz7@Lp4Rw%", b"other-pepper"),
            Err(PassError::WrongPassword)
        ));
        // Recovery code opens it too, in any letter case / with O and I typos.
        let typed = code.to_lowercase().replace('0', "o").replace('1', "l");
        let via_code =
            open_recovery_slot(&typed, pepper, &parsed.recovery, &parsed.vault_id).unwrap();
        assert_eq!(via_code.as_slice(), dek.as_slice());
        assert!(matches!(
            open_recovery_slot(
                "AAAAA-AAAAA-AAAAA-AAAAA-AAAAA",
                pepper,
                &parsed.recovery,
                &parsed.vault_id
            ),
            Err(PassError::WrongRecoveryCode)
        ));
    }

    #[test]
    fn header_signature_and_binding() {
        let signer = MlDsaKeypair::from_seed(&[5; 32]).unwrap();
        let (header, _, _) = new_vault(&signer);
        let signed = header.sign(&signer).unwrap();
        // Any flipped byte breaks the signature (or the structure).
        for pos in [10usize, 60, 200, 1000, signed.len() - 10] {
            let mut bad = signed.clone();
            bad[pos] ^= 0x01;
            assert!(VaultHeader::parse_signed(&bad, None).is_err(), "pos {pos}");
        }
        // Signed with another device's key: refused when the expected key is given.
        let other = MlDsaKeypair::from_seed(&[6; 32]).unwrap();
        assert!(matches!(
            VaultHeader::parse_signed(&signed, Some(&other.public_key())),
            Err(PassError::Tampered(_))
        ));
        assert!(header.sign(&other).is_err());
    }

    #[test]
    fn slot_tamper_is_not_reported_as_wrong_password() {
        let signer = MlDsaKeypair::from_seed(&[5; 32]).unwrap();
        let (mut header, _, _) = new_vault(&signer);
        let pepper = b"hardware-pepper-32-bytes-0000000";
        header.primary.wrapped_root_dek[3] ^= 1;
        assert!(matches!(
            unlock_with_password(&header, b"Kx9#vQ2!mTz7@Lp4Rw%", pepper),
            Err(PassError::Tampered(_))
        ));
    }

    #[test]
    fn rewrap_changes_password_keeps_dek() {
        let signer = MlDsaKeypair::from_seed(&[5; 32]).unwrap();
        let (mut header, dek, _) = new_vault(&signer);
        let pepper = b"hardware-pepper-32-bytes-0000000";
        let old_salt = header.kdf_salt;
        rewrap_password(&mut header, &dek, b"New#Pass9vQ2!mTz7@L", pepper, FAST).unwrap();
        assert_ne!(header.kdf_salt, old_salt);
        assert!(unlock_with_password(&header, b"Kx9#vQ2!mTz7@Lp4Rw%", pepper).is_err());
        assert_eq!(
            unlock_with_password(&header, b"New#Pass9vQ2!mTz7@L", pepper)
                .unwrap()
                .as_slice(),
            dek.as_slice()
        );
    }

    #[test]
    fn recovery_code_format() {
        let c = new_recovery_code().unwrap();
        assert_eq!(c.len(), 29);
        assert_eq!(c.matches('-').count(), 4);
        assert_eq!(normalize_recovery_code(&c).unwrap().len(), 25);
        assert!(normalize_recovery_code("ABCDE-FGHJK").is_err());
        assert!(normalize_recovery_code("ABCDE-FGHJK-MNPQR-STVWX-YZ01U").is_err());
        // U not allowed
    }
}
