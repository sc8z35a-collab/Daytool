//! Pure-Rust RFC 9180 HPKE Base (`DHKEM(X25519, HKDF-SHA256)` + `HKDF-SHA256` + `AES-128-GCM`),
//! RFC 9292 Binary HTTP (BHTTP), RFC 9458 Oblivious HTTP (OHTTP), and RFC 9230 Oblivious DoH (ODoH).
//!
//! Built directly on DAYTOOL's audited RustCrypto primitives (`x25519-dalek`, `hkdf`, `sha2`,
//! `aes-gcm`, `zeroize`) with zero C/OpenSSL dependencies for reliable 16 KB Android NDK builds.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{ManganError, Result};

pub const HPKE_KEM_X25519_SHA256: u16 = 0x0020;
pub const HPKE_KDF_HKDF_SHA256: u16 = 0x0001;
pub const HPKE_AEAD_AES_128_GCM: u16 = 0x0001;

const HPKE_NK: usize = 16; // AES-128-GCM key bytes
const HPKE_NN: usize = 12; // AES-128-GCM nonce bytes
const HPKE_NH: usize = 32; // SHA-256 digest bytes
const HPKE_NSECRET: usize = 32; // X25519 DHKEM shared secret bytes
const HPKE_MAX_NK_NN: usize = 16;
const AES_GCM_TAG_LEN: usize = 16;
const MAX_HPKE_EXPORT_LEN: usize = 255 * HPKE_NH;
const MAX_BHTTP_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_BHTTP_FIELD_SECTION_BYTES: usize = 64 * 1024;
const MAX_BHTTP_PADDING_BYTES: usize = 65_536;
const MAX_BHTTP_INFORMATIONAL_RESPONSES: usize = 8;
const MAX_OHTTP_PAYLOAD_BYTES: usize = MAX_BHTTP_BODY_BYTES + 128 * 1024;
/// NIST SP 800-38D AES-GCM single-message plaintext cap (2^36 - 32 bytes; capped to usize on 32-bit).
const MAX_HPKE_PLAINTEXT_BYTES: u64 = (1u64 << 36) - 32;
const MIN_DNS_WIRE_BYTES: usize = 12;
const ODOH_PADDING_BLOCK_BYTES: usize = 128;

fn ct_is_all_zero(bytes: &[u8]) -> bool {
    let acc = bytes.iter().fold(0u8, |a, &b| a | b);
    bool::from(acc.ct_eq(&0u8))
}

fn try_alloc_vec(cap: usize, err_msg: &'static str) -> Result<Vec<u8>> {
    let mut v = Vec::new();
    v.try_reserve_exact(cap)
        .map_err(|_| ManganError::PayloadTooLarge(err_msg))?;
    Ok(v)
}

fn extract_hkdf(salt: Option<&[u8]>, ikm: &[u8]) -> Hkdf<Sha256> {
    let (mut raw_prk, hk) = Hkdf::<Sha256>::extract(salt, ikm);
    raw_prk.zeroize();
    hk
}

fn kem_suite_id() -> [u8; 5] {
    [
        b'K',
        b'E',
        b'M',
        (HPKE_KEM_X25519_SHA256 >> 8) as u8,
        (HPKE_KEM_X25519_SHA256 & 0xff) as u8,
    ]
}

fn hpke_suite_id() -> [u8; 10] {
    [
        b'H',
        b'P',
        b'K',
        b'E',
        (HPKE_KEM_X25519_SHA256 >> 8) as u8,
        (HPKE_KEM_X25519_SHA256 & 0xff) as u8,
        (HPKE_KDF_HKDF_SHA256 >> 8) as u8,
        (HPKE_KDF_HKDF_SHA256 & 0xff) as u8,
        (HPKE_AEAD_AES_128_GCM >> 8) as u8,
        (HPKE_AEAD_AES_128_GCM & 0xff) as u8,
    ]
}

fn labeled_extract(suite_id: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> Hkdf<Sha256> {
    let mut labeled_ikm = Zeroizing::new(Vec::with_capacity(
        7 + suite_id.len() + label.len() + ikm.len(),
    ));
    labeled_ikm.extend_from_slice(b"HPKE-v1");
    labeled_ikm.extend_from_slice(suite_id);
    labeled_ikm.extend_from_slice(label);
    labeled_ikm.extend_from_slice(ikm);
    extract_hkdf(Some(salt), &labeled_ikm)
}

fn labeled_expand(
    suite_id: &[u8],
    prk: &Hkdf<Sha256>,
    label: &[u8],
    info: &[u8],
    len: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    if len > u16::MAX as usize {
        return Err(ManganError::CryptoFailed("hpke_expand_len_overflow"));
    }
    let mut labeled_info = Vec::with_capacity(2 + 7 + suite_id.len() + label.len() + info.len());
    labeled_info.extend_from_slice(&(len as u16).to_be_bytes());
    labeled_info.extend_from_slice(b"HPKE-v1");
    labeled_info.extend_from_slice(suite_id);
    labeled_info.extend_from_slice(label);
    labeled_info.extend_from_slice(info);

    let mut raw_out = try_alloc_vec(len, "hpke_expand_oom")?;
    raw_out.resize(len, 0u8);
    let mut out = Zeroizing::new(raw_out);
    prk.expand(&labeled_info, &mut out)
        .map_err(|_| ManganError::CryptoFailed("hpke_hkdf_expand_failed"))?;
    Ok(out)
}

fn dhkem_extract_and_expand(dh: &[u8; 32], kem_context: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let suite = kem_suite_id();
    let eae_prk = labeled_extract(&suite, b"", b"eae_prk", dh);
    let ss_vec = labeled_expand(
        &suite,
        &eae_prk,
        b"shared_secret",
        kem_context,
        HPKE_NSECRET,
    )?;
    let mut ss = Zeroizing::new([0u8; 32]);
    ss.copy_from_slice(&ss_vec);
    Ok(ss)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HpkeRole {
    Sender,
    Recipient,
}

pub struct HpkeContext {
    role: HpkeRole,
    key: Zeroizing<[u8; HPKE_NK]>,
    base_nonce: Zeroizing<[u8; HPKE_NN]>,
    exporter_secret: Zeroizing<[u8; HPKE_NH]>,
    seq: u64,
}

impl std::fmt::Debug for HpkeContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HpkeContext")
            .field("role", &self.role)
            .field("seq", &self.seq)
            .field("key", &"<redacted>")
            .finish()
    }
}

impl HpkeContext {
    fn from_key_schedule(shared_secret: &[u8; 32], info: &[u8], role: HpkeRole) -> Result<Self> {
        if ct_is_all_zero(shared_secret) {
            return Err(ManganError::CryptoFailed("hpke_zero_shared_secret"));
        }
        let suite = hpke_suite_id();
        let psk_id_hash = Zeroizing::new({
            let mut l = Zeroizing::new(Vec::with_capacity(7 + suite.len() + 11));
            l.extend_from_slice(b"HPKE-v1");
            l.extend_from_slice(&suite);
            l.extend_from_slice(b"psk_id_hash");
            let (mut prk, _) = Hkdf::<Sha256>::extract(Some(b""), &l);
            let mut out = [0u8; 32];
            out.copy_from_slice(&prk);
            prk.zeroize();
            out
        });
        let info_hash = Zeroizing::new({
            let mut l = Zeroizing::new(Vec::with_capacity(7 + suite.len() + 9 + info.len()));
            l.extend_from_slice(b"HPKE-v1");
            l.extend_from_slice(&suite);
            l.extend_from_slice(b"info_hash");
            l.extend_from_slice(info);
            let (mut prk, _) = Hkdf::<Sha256>::extract(Some(b""), &l);
            let mut out = [0u8; 32];
            out.copy_from_slice(&prk);
            prk.zeroize();
            out
        });

        let mut ks_ctx = Zeroizing::new(Vec::with_capacity(1 + 32 + 32));
        ks_ctx.push(0x00); // mode_base
        ks_ctx.extend_from_slice(&*psk_id_hash);
        ks_ctx.extend_from_slice(&*info_hash);

        let secret = labeled_extract(&suite, shared_secret, b"secret", b"");
        let key_v = labeled_expand(&suite, &secret, b"key", &ks_ctx, HPKE_NK)?;
        let nonce_v = labeled_expand(&suite, &secret, b"base_nonce", &ks_ctx, HPKE_NN)?;
        let exp_v = labeled_expand(&suite, &secret, b"exp", &ks_ctx, HPKE_NH)?;

        let mut key = Zeroizing::new([0u8; HPKE_NK]);
        key.copy_from_slice(&key_v);
        let mut base_nonce = Zeroizing::new([0u8; HPKE_NN]);
        base_nonce.copy_from_slice(&nonce_v);
        let mut exporter_secret = Zeroizing::new([0u8; HPKE_NH]);
        exporter_secret.copy_from_slice(&exp_v);

        Ok(Self {
            role,
            key,
            base_nonce,
            exporter_secret,
            seq: 0,
        })
    }

    fn peek_nonce(&self) -> Result<Zeroizing<[u8; HPKE_NN]>> {
        if self.seq == u64::MAX {
            return Err(ManganError::CryptoFailed("hpke_seq_overflow"));
        }
        let mut n = Zeroizing::new(*self.base_nonce);
        let seq_be = self.seq.to_be_bytes();
        for i in 0..8 {
            n[HPKE_NN - 8 + i] ^= seq_be[i];
        }
        Ok(n)
    }

    pub fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        if self.role != HpkeRole::Sender {
            return Err(ManganError::CryptoFailed("hpke_role_mismatch"));
        }
        if (plaintext.len() as u64) > MAX_HPKE_PLAINTEXT_BYTES {
            return Err(ManganError::PayloadTooLarge("hpke_plaintext_too_large"));
        }
        let next_seq = self
            .seq
            .checked_add(1)
            .ok_or(ManganError::CryptoFailed("hpke_seq_overflow"))?;
        let nonce_bytes = self.peek_nonce()?;
        let cipher = Aes128Gcm::new_from_slice(self.key.as_slice())
            .map_err(|_| ManganError::CryptoFailed("aes_key_init_failed"))?;
        let ct = cipher
            .encrypt(
                &Nonce::from(*nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| ManganError::CryptoFailed("hpke_seal_failed"))?;
        self.seq = next_seq;
        Ok(ct)
    }

    pub fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
        if self.role != HpkeRole::Recipient {
            return Err(ManganError::CryptoFailed("hpke_role_mismatch"));
        }
        if ciphertext.len() < AES_GCM_TAG_LEN {
            return Err(ManganError::CryptoFailed("hpke_ciphertext_too_short"));
        }
        if ((ciphertext.len() - AES_GCM_TAG_LEN) as u64) > MAX_HPKE_PLAINTEXT_BYTES {
            return Err(ManganError::PayloadTooLarge("hpke_ciphertext_too_large"));
        }
        let next_seq = self
            .seq
            .checked_add(1)
            .ok_or(ManganError::CryptoFailed("hpke_seq_overflow"))?;
        let nonce_bytes = self.peek_nonce()?;
        let cipher = Aes128Gcm::new_from_slice(self.key.as_slice())
            .map_err(|_| ManganError::CryptoFailed("aes_key_init_failed"))?;
        let pt = cipher
            .decrypt(
                &Nonce::from(*nonce_bytes),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| ManganError::CryptoFailed("hpke_open_failed"))?;
        // RFC 9180 §5.2: IncrementSeq only after decryption succeeds.
        self.seq = next_seq;
        Ok(pt)
    }

    pub fn export(&self, exporter_context: &[u8], len: usize) -> Result<Zeroizing<Vec<u8>>> {
        if len > MAX_HPKE_EXPORT_LEN {
            return Err(ManganError::CryptoFailed("hpke_export_len_too_large"));
        }
        let suite = hpke_suite_id();
        let prk = Hkdf::<Sha256>::from_prk(self.exporter_secret.as_slice())
            .map_err(|_| ManganError::CryptoFailed("hpke_exporter_prk_invalid"))?;
        labeled_expand(&suite, &prk, b"sec", exporter_context, len)
    }
}

fn hpke_setup_base_sender_with_sk_ref(
    sk_e_bytes: &[u8; 32],
    pk_r: &[u8; 32],
    info: &[u8],
) -> Result<([u8; 32], HpkeContext)> {
    if ct_is_all_zero(pk_r) {
        return Err(ManganError::CryptoFailed("x25519_zero_public_key"));
    }
    let sk_e = StaticSecret::from(*sk_e_bytes);
    let pk_e = PublicKey::from(&sk_e);
    let pk_r_key = PublicKey::from(*pk_r);
    let dh = sk_e.diffie_hellman(&pk_r_key);
    if !dh.was_contributory() {
        return Err(ManganError::CryptoFailed("x25519_non_contributory_dh"));
    }

    let mut kem_ctx = [0u8; 64];
    kem_ctx[..32].copy_from_slice(pk_e.as_bytes());
    kem_ctx[32..].copy_from_slice(pk_r);

    let ss = dhkem_extract_and_expand(dh.as_bytes(), &kem_ctx)?;
    let ctx = HpkeContext::from_key_schedule(&ss, info, HpkeRole::Sender)?;
    Ok((*pk_e.as_bytes(), ctx))
}

/// Sets up an RFC 9180 HPKE Base sender context against recipient X25519 public key `pk_r`.
pub fn hpke_setup_base_sender(pk_r: &[u8; 32], info: &[u8]) -> Result<([u8; 32], HpkeContext)> {
    let mut eph_bytes = Zeroizing::new([0u8; 32]);
    getrandom::fill(eph_bytes.as_mut())
        .map_err(|_| ManganError::CryptoFailed("csprng_unavailable"))?;
    hpke_setup_base_sender_with_sk_ref(&eph_bytes, pk_r, info)
}

pub fn hpke_setup_base_sender_with_sk(
    sk_e_bytes: [u8; 32],
    pk_r: &[u8; 32],
    info: &[u8],
) -> Result<([u8; 32], HpkeContext)> {
    let sk_guard = Zeroizing::new(sk_e_bytes);
    hpke_setup_base_sender_with_sk_ref(&sk_guard, pk_r, info)
}

/// Sets up an RFC 9180 HPKE Base recipient context (used by gateway/tests).
pub fn hpke_setup_base_recipient(
    enc: &[u8; 32],
    sk_r_bytes: &[u8; 32],
    info: &[u8],
) -> Result<HpkeContext> {
    if ct_is_all_zero(enc) {
        return Err(ManganError::CryptoFailed("x25519_zero_public_key"));
    }
    let sk_r = StaticSecret::from(*sk_r_bytes);
    let pk_r = PublicKey::from(&sk_r);
    let pk_e = PublicKey::from(*enc);
    let dh = sk_r.diffie_hellman(&pk_e);
    if !dh.was_contributory() {
        return Err(ManganError::CryptoFailed("x25519_non_contributory_dh"));
    }

    let mut kem_ctx = [0u8; 64];
    kem_ctx[..32].copy_from_slice(enc);
    kem_ctx[32..].copy_from_slice(pk_r.as_bytes());

    let ss = dhkem_extract_and_expand(dh.as_bytes(), &kem_ctx)?;
    HpkeContext::from_key_schedule(&ss, info, HpkeRole::Recipient)
}

// ============================================================================
// RFC 9292 Binary HTTP (Known-Length Request / Response)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BhttpRequest {
    pub method: String,
    pub scheme: String,
    pub authority: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BhttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn is_bhttp_lowercase_tchar(b: u8) -> bool {
    b.is_ascii_lowercase()
        || b.is_ascii_digit()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn has_invalid_header_value_byte(val: &str) -> bool {
    val.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
}

fn is_valid_scheme(scheme: &str) -> bool {
    let mut bytes = scheme.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn write_quic_varint(buf: &mut Vec<u8>, val: u64) -> Result<()> {
    if val < 64 {
        buf.push(val as u8);
    } else if val < 16_384 {
        let v = (val as u16) | 0x4000;
        buf.extend_from_slice(&v.to_be_bytes());
    } else if val < 1_073_741_824 {
        let v = (val as u32) | 0x8000_0000;
        buf.extend_from_slice(&v.to_be_bytes());
    } else if val < (1u64 << 62) {
        let v = val | 0xc000_0000_0000_0000;
        buf.extend_from_slice(&v.to_be_bytes());
    } else {
        return Err(ManganError::InvalidInput("varint_overflow"));
    }
    Ok(())
}

fn read_quic_varint(buf: &[u8], pos: &mut usize) -> Result<u64> {
    if *pos >= buf.len() {
        return Err(ManganError::InvalidInput("bhttp_unexpected_eof"));
    }
    let first = buf[*pos];
    let len = 1usize << (first >> 6);
    if pos.checked_add(len).is_none_or(|e| e > buf.len()) {
        return Err(ManganError::InvalidInput("bhttp_truncated_varint"));
    }
    let mut v = (first & 0x3f) as u64;
    for b in &buf[*pos + 1..*pos + len] {
        v = (v << 8) | (*b as u64);
    }
    *pos += len;
    Ok(v)
}

fn write_field_section(buf: &mut Vec<u8>, headers: &[(String, String)]) -> Result<()> {
    if headers.len() > MAX_BHTTP_HEADERS {
        return Err(ManganError::PayloadTooLarge("bhttp_too_many_headers"));
    }
    let mut section = Vec::new();
    for (k, v) in headers {
        if k.is_empty() || !k.bytes().all(is_http_tchar) || has_invalid_header_value_byte(v) {
            return Err(ManganError::InvalidInput("bhttp_invalid_header"));
        }
        let kl = k.to_ascii_lowercase();
        write_quic_varint(&mut section, kl.len() as u64)?;
        section.extend_from_slice(kl.as_bytes());
        write_quic_varint(&mut section, v.len() as u64)?;
        section.extend_from_slice(v.as_bytes());
        if section.len() > MAX_BHTTP_FIELD_SECTION_BYTES {
            return Err(ManganError::PayloadTooLarge(
                "bhttp_header_section_too_large",
            ));
        }
    }
    write_quic_varint(buf, section.len() as u64)?;
    buf.extend_from_slice(&section);
    Ok(())
}

const MAX_BHTTP_HEADERS: usize = 256;

fn read_field_section(buf: &[u8], pos: &mut usize) -> Result<Vec<(String, String)>> {
    let section_len = usize::try_from(read_quic_varint(buf, pos)?)
        .map_err(|_| ManganError::InvalidInput("bhttp_header_section_overflow"))?;
    if section_len > MAX_BHTTP_FIELD_SECTION_BYTES {
        return Err(ManganError::PayloadTooLarge(
            "bhttp_header_section_too_large",
        ));
    }
    let end = pos
        .checked_add(section_len)
        .filter(|&e| e <= buf.len())
        .ok_or(ManganError::InvalidInput("bhttp_header_section_overflow"))?;
    let section = &buf[*pos..end];
    let mut spos = 0usize;
    let mut headers = Vec::new();
    while spos < section.len() {
        if headers.len() >= MAX_BHTTP_HEADERS {
            return Err(ManganError::PayloadTooLarge("bhttp_too_many_headers"));
        }
        let klen = usize::try_from(read_quic_varint(section, &mut spos)?)
            .map_err(|_| ManganError::InvalidInput("bhttp_header_name_overflow"))?;
        let kend = spos
            .checked_add(klen)
            .filter(|&e| e <= section.len())
            .ok_or(ManganError::InvalidInput("bhttp_header_name_overflow"))?;
        let k_bytes = &section[spos..kend];
        if k_bytes.is_empty() || !k_bytes.iter().copied().all(is_bhttp_lowercase_tchar) {
            return Err(ManganError::InvalidInput("bhttp_invalid_header"));
        }
        let k = String::from_utf8(k_bytes.to_vec())
            .map_err(|_| ManganError::InvalidInput("bhttp_header_utf8"))?;
        spos = kend;

        let vlen = usize::try_from(read_quic_varint(section, &mut spos)?)
            .map_err(|_| ManganError::InvalidInput("bhttp_header_val_overflow"))?;
        let vend = spos
            .checked_add(vlen)
            .filter(|&e| e <= section.len())
            .ok_or(ManganError::InvalidInput("bhttp_header_val_overflow"))?;
        let v = String::from_utf8(section[spos..vend].to_vec())
            .map_err(|_| ManganError::InvalidInput("bhttp_header_utf8"))?;
        if has_invalid_header_value_byte(&v) {
            return Err(ManganError::InvalidInput("bhttp_invalid_header"));
        }
        spos = vend;
        headers.push((k, v));
    }
    *pos = end;
    Ok(headers)
}

/// Encodes a Known-Length Request Message (RFC 9292 §3.2, framing indicator = 0).
pub fn encode_bhttp_request(req: &BhttpRequest) -> Result<Vec<u8>> {
    if req.method.is_empty()
        || req.scheme.is_empty()
        || req.authority.is_empty()
        || req.path.is_empty()
    {
        return Err(ManganError::InvalidInput("bhttp_missing_request_control"));
    }
    if req.body.len() > MAX_BHTTP_BODY_BYTES {
        return Err(ManganError::PayloadTooLarge("bhttp_body_too_large"));
    }
    if !req.method.bytes().all(is_http_tchar)
        || !is_valid_scheme(&req.scheme)
        || (!req.path.starts_with('/') && req.path != "*")
    {
        return Err(ManganError::InvalidInput("bhttp_invalid_request_control"));
    }
    for field in [&req.method, &req.scheme, &req.authority, &req.path] {
        if field.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err(ManganError::InvalidInput("bhttp_invalid_control_chars"));
        }
    }
    let est_cap = req
        .body
        .len()
        .checked_add(
            req.method.len() + req.scheme.len() + req.authority.len() + req.path.len() + 64,
        )
        .ok_or(ManganError::PayloadTooLarge("bhttp_request_size_overflow"))?;
    let mut out = try_alloc_vec(est_cap, "bhttp_request_oom")?;
    write_quic_varint(&mut out, 0)?; // known-length request
    for field in [&req.method, &req.scheme, &req.authority, &req.path] {
        write_quic_varint(&mut out, field.len() as u64)?;
        out.extend_from_slice(field.as_bytes());
    }
    write_field_section(&mut out, &req.headers)?;
    write_quic_varint(&mut out, req.body.len() as u64)?;
    out.extend_from_slice(&req.body);
    write_quic_varint(&mut out, 0)?; // empty trailers
    Ok(out)
}

/// Decodes a Known-Length Response Message (RFC 9292 §3.3 & §3.8, framing indicator = 1).
pub fn decode_bhttp_response(bytes: &[u8]) -> Result<BhttpResponse> {
    let mut pos = 0usize;
    let framing = read_quic_varint(bytes, &mut pos)?;
    if framing != 1 {
        return Err(ManganError::InvalidInput("bhttp_unsupported_framing"));
    }
    let mut info_count = 0usize;
    let status = loop {
        let code = read_quic_varint(bytes, &mut pos)?;
        if (100..=199).contains(&code) {
            info_count += 1;
            if info_count > MAX_BHTTP_INFORMATIONAL_RESPONSES {
                return Err(ManganError::PayloadTooLarge("bhttp_too_many_informational"));
            }
            let _info_headers = read_field_section(bytes, &mut pos)?;
            continue;
        }
        if !(200..=599).contains(&code) {
            return Err(ManganError::InvalidInput("bhttp_invalid_status"));
        }
        break code;
    };
    let headers = read_field_section(bytes, &mut pos)?;
    // RFC 9292 §3.8: zero-length content, empty trailers, and padding may be truncated.
    if pos == bytes.len() {
        return Ok(BhttpResponse {
            status: status as u16,
            headers,
            body: Vec::new(),
        });
    }
    let body_len = usize::try_from(read_quic_varint(bytes, &mut pos)?)
        .map_err(|_| ManganError::InvalidInput("bhttp_body_overflow"))?;
    if body_len > MAX_BHTTP_BODY_BYTES {
        return Err(ManganError::PayloadTooLarge("bhttp_body_too_large"));
    }
    let body_end = pos
        .checked_add(body_len)
        .filter(|&e| e <= bytes.len())
        .ok_or(ManganError::InvalidInput("bhttp_body_overflow"))?;
    let mut body = try_alloc_vec(body_len, "bhttp_body_oom")?;
    body.extend_from_slice(&bytes[pos..body_end]);
    pos = body_end;
    if pos < bytes.len() {
        let _trailers = read_field_section(bytes, &mut pos)?;
        let padding = &bytes[pos..];
        if padding.len() > MAX_BHTTP_PADDING_BYTES {
            return Err(ManganError::PayloadTooLarge("bhttp_excessive_padding"));
        }
        if !ct_is_all_zero(padding) {
            return Err(ManganError::InvalidInput("bhttp_nonzero_padding"));
        }
    }
    Ok(BhttpResponse {
        status: status as u16,
        headers,
        body,
    })
}

/// Encodes a Known-Length Response Message (RFC 9292 §3.3, for gateway/testing).
pub fn encode_bhttp_response(resp: &BhttpResponse) -> Result<Vec<u8>> {
    if !(200..=599).contains(&resp.status) {
        return Err(ManganError::InvalidInput("bhttp_invalid_status"));
    }
    if resp.body.len() > MAX_BHTTP_BODY_BYTES {
        return Err(ManganError::PayloadTooLarge("bhttp_body_too_large"));
    }
    let est_cap = resp
        .body
        .len()
        .checked_add(64)
        .ok_or(ManganError::PayloadTooLarge("bhttp_response_size_overflow"))?;
    let mut out = try_alloc_vec(est_cap, "bhttp_response_oom")?;
    write_quic_varint(&mut out, 1)?;
    write_quic_varint(&mut out, resp.status as u64)?;
    write_field_section(&mut out, &resp.headers)?;
    write_quic_varint(&mut out, resp.body.len() as u64)?;
    out.extend_from_slice(&resp.body);
    write_quic_varint(&mut out, 0)?;
    Ok(out)
}

// ============================================================================
// RFC 9458 Oblivious HTTP (OHTTP) Client Encapsulation / Decapsulation
// ============================================================================

pub struct OhttpClientState {
    enc: Zeroizing<[u8; 32]>,
    ctx: HpkeContext,
}

impl std::fmt::Debug for OhttpClientState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OhttpClientState")
            .field("ctx", &self.ctx)
            .finish()
    }
}

/// Encapsulates a Binary HTTP request into an RFC 9458 `message/ohttp-req` payload.
pub fn ohttp_encapsulate_request(
    key_id: u8,
    gateway_pk: &[u8; 32],
    bhttp_request: &[u8],
) -> Result<(Vec<u8>, OhttpClientState)> {
    if bhttp_request.is_empty() || bhttp_request.len() > MAX_OHTTP_PAYLOAD_BYTES {
        return Err(ManganError::PayloadTooLarge("ohttp_request_invalid_len"));
    }
    let hdr: [u8; 7] = [
        key_id,
        (HPKE_KEM_X25519_SHA256 >> 8) as u8,
        (HPKE_KEM_X25519_SHA256 & 0xff) as u8,
        (HPKE_KDF_HKDF_SHA256 >> 8) as u8,
        (HPKE_KDF_HKDF_SHA256 & 0xff) as u8,
        (HPKE_AEAD_AES_128_GCM >> 8) as u8,
        (HPKE_AEAD_AES_128_GCM & 0xff) as u8,
    ];
    let mut info = Vec::with_capacity(22 + hdr.len());
    info.extend_from_slice(b"message/bhttp request\x00");
    info.extend_from_slice(&hdr);

    let (enc, mut ctx) = hpke_setup_base_sender(gateway_pk, &info)?;
    let ct = ctx.seal(b"", bhttp_request)?;

    let wire_cap = hdr
        .len()
        .checked_add(enc.len())
        .and_then(|v| v.checked_add(ct.len()))
        .ok_or(ManganError::PayloadTooLarge("ohttp_wire_overflow"))?;
    let mut wire = try_alloc_vec(wire_cap, "ohttp_wire_oom")?;
    wire.extend_from_slice(&hdr);
    wire.extend_from_slice(&enc);
    wire.extend_from_slice(&ct);

    Ok((
        wire,
        OhttpClientState {
            enc: Zeroizing::new(enc),
            ctx,
        },
    ))
}

/// Decapsulates an RFC 9458 `message/ohttp-res` payload using the matching client state.
pub fn ohttp_decapsulate_response(
    state: &OhttpClientState,
    enc_response: &[u8],
) -> Result<Vec<u8>> {
    if enc_response.len() < HPKE_MAX_NK_NN + AES_GCM_TAG_LEN {
        return Err(ManganError::CryptoFailed("ohttp_response_too_short"));
    }
    if enc_response.len() > MAX_OHTTP_PAYLOAD_BYTES + HPKE_MAX_NK_NN + AES_GCM_TAG_LEN {
        return Err(ManganError::PayloadTooLarge("ohttp_response_too_large"));
    }
    let response_nonce = &enc_response[..HPKE_MAX_NK_NN];
    let ct = &enc_response[HPKE_MAX_NK_NN..];

    let secret = state
        .ctx
        .export(b"message/bhttp response", HPKE_MAX_NK_NN)?;
    let mut salt = Zeroizing::new(Vec::with_capacity(32 + HPKE_MAX_NK_NN));
    salt.extend_from_slice(state.enc.as_slice());
    salt.extend_from_slice(response_nonce);

    let prk = extract_hkdf(Some(&salt), &secret);
    let mut aead_key = Zeroizing::new([0u8; HPKE_NK]);
    prk.expand(b"key", aead_key.as_mut())
        .map_err(|_| ManganError::CryptoFailed("ohttp_res_key_expand_failed"))?;
    let mut aead_nonce = Zeroizing::new([0u8; HPKE_NN]);
    prk.expand(b"nonce", aead_nonce.as_mut())
        .map_err(|_| ManganError::CryptoFailed("ohttp_res_nonce_expand_failed"))?;

    let cipher = Aes128Gcm::new_from_slice(aead_key.as_slice())
        .map_err(|_| ManganError::CryptoFailed("ohttp_res_cipher_init_failed"))?;
    cipher
        .decrypt(&Nonce::from(*aead_nonce), Payload { msg: ct, aad: b"" })
        .map_err(|_| ManganError::CryptoFailed("ohttp_res_decrypt_failed"))
}

/// Gateway helper (used for local integration tests): decapsulates OHTTP request & seals response.
pub fn ohttp_gateway_roundtrip(
    expected_key_id: u8,
    gateway_sk: &[u8; 32],
    enc_request: &[u8],
    bhttp_response: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    if enc_request.len() < 7 + 32 + AES_GCM_TAG_LEN {
        return Err(ManganError::CryptoFailed("ohttp_req_too_short"));
    }
    if bhttp_response.is_empty() {
        return Err(ManganError::InvalidInput("ohttp_empty_response"));
    }
    if enc_request.len() > MAX_OHTTP_PAYLOAD_BYTES + 7 + 32 + AES_GCM_TAG_LEN
        || bhttp_response.len() > MAX_OHTTP_PAYLOAD_BYTES
    {
        return Err(ManganError::PayloadTooLarge("ohttp_payload_too_large"));
    }
    let hdr = &enc_request[..7];
    let expected_hdr: [u8; 7] = [
        expected_key_id,
        (HPKE_KEM_X25519_SHA256 >> 8) as u8,
        (HPKE_KEM_X25519_SHA256 & 0xff) as u8,
        (HPKE_KDF_HKDF_SHA256 >> 8) as u8,
        (HPKE_KDF_HKDF_SHA256 & 0xff) as u8,
        (HPKE_AEAD_AES_128_GCM >> 8) as u8,
        (HPKE_AEAD_AES_128_GCM & 0xff) as u8,
    ];
    if hdr[0] != expected_key_id {
        return Err(ManganError::CryptoFailed("ohttp_key_id_mismatch"));
    }
    if hdr[1..7] != expected_hdr[1..7] {
        return Err(ManganError::CryptoFailed("ohttp_unsupported_ciphersuite"));
    }
    let mut enc = [0u8; 32];
    enc.copy_from_slice(&enc_request[7..39]);
    let ct = &enc_request[39..];

    let mut info = Vec::with_capacity(22 + 7);
    info.extend_from_slice(b"message/bhttp request\x00");
    info.extend_from_slice(hdr);

    let mut ctx = hpke_setup_base_recipient(&enc, gateway_sk, &info)?;
    let mut req_pt = Zeroizing::new(ctx.open(b"", ct)?);
    if req_pt.is_empty() {
        return Err(ManganError::CryptoFailed("ohttp_empty_request"));
    }

    let mut response_nonce = Zeroizing::new([0u8; HPKE_MAX_NK_NN]);
    getrandom::fill(response_nonce.as_mut())
        .map_err(|_| ManganError::CryptoFailed("csprng_unavailable"))?;

    let secret = ctx.export(b"message/bhttp response", HPKE_MAX_NK_NN)?;
    let mut salt = Zeroizing::new(Vec::with_capacity(32 + HPKE_MAX_NK_NN));
    salt.extend_from_slice(&enc);
    salt.extend_from_slice(response_nonce.as_slice());

    let prk = extract_hkdf(Some(&salt), &secret);
    let mut aead_key = Zeroizing::new([0u8; HPKE_NK]);
    prk.expand(b"key", aead_key.as_mut())
        .map_err(|_| ManganError::CryptoFailed("ohttp_res_key_expand_failed"))?;
    let mut aead_nonce = Zeroizing::new([0u8; HPKE_NN]);
    prk.expand(b"nonce", aead_nonce.as_mut())
        .map_err(|_| ManganError::CryptoFailed("ohttp_res_nonce_expand_failed"))?;

    let cipher = Aes128Gcm::new_from_slice(aead_key.as_slice())
        .map_err(|_| ManganError::CryptoFailed("ohttp_res_cipher_init_failed"))?;
    let resp_ct = cipher
        .encrypt(
            &Nonce::from(*aead_nonce),
            Payload {
                msg: bhttp_response,
                aad: b"",
            },
        )
        .map_err(|_| ManganError::CryptoFailed("ohttp_res_encrypt_failed"))?;

    let resp_cap = response_nonce
        .len()
        .checked_add(resp_ct.len())
        .ok_or(ManganError::PayloadTooLarge("ohttp_resp_overflow"))?;
    let mut wire_resp = try_alloc_vec(resp_cap, "ohttp_resp_oom")?;
    wire_resp.extend_from_slice(response_nonce.as_slice());
    wire_resp.extend_from_slice(&resp_ct);
    Ok((std::mem::take(&mut *req_pt), wire_resp))
}

// ============================================================================
// RFC 9230 Oblivious DNS over HTTPS (ODoH) Encapsulation / Decapsulation
// ============================================================================

pub const ODOH_MSG_TYPE_QUERY: u8 = 0x01;
pub const ODOH_MSG_TYPE_RESPONSE: u8 = 0x02;

pub struct OdohClientState {
    query_plaintext: Zeroizing<Vec<u8>>,
    ctx: HpkeContext,
}

impl std::fmt::Debug for OdohClientState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OdohClientState")
            .field("query_len", &self.query_plaintext.len())
            .field("ctx", &self.ctx)
            .finish()
    }
}

fn parse_odoh_plaintext(pt: &[u8]) -> Result<Vec<u8>> {
    if pt.len() < 4 + MIN_DNS_WIRE_BYTES {
        return Err(ManganError::CryptoFailed("odoh_plaintext_too_short"));
    }
    let dns_len = u16::from_be_bytes([pt[0], pt[1]]) as usize;
    if dns_len < MIN_DNS_WIRE_BYTES {
        return Err(ManganError::CryptoFailed("odoh_dns_payload_too_short"));
    }
    let pad_len_pos = 2usize
        .checked_add(dns_len)
        .filter(|&p| p + 2 <= pt.len())
        .ok_or(ManganError::CryptoFailed("odoh_dns_len_overflow"))?;
    let pad_len = u16::from_be_bytes([pt[pad_len_pos], pt[pad_len_pos + 1]]) as usize;
    let pad_start = pad_len_pos + 2;
    if pad_start.checked_add(pad_len) != Some(pt.len()) {
        return Err(ManganError::CryptoFailed("odoh_invalid_padding_len"));
    }
    if !ct_is_all_zero(&pt[pad_start..]) {
        return Err(ManganError::CryptoFailed("odoh_nonzero_padding"));
    }
    Ok(pt[2..pad_len_pos].to_vec())
}

/// Encapsulates a raw DNS wire query into an RFC 9230 `application/oblivious-dns-message` query.
pub fn odoh_encapsulate_query(
    key_id: &[u8],
    target_pk: &[u8; 32],
    dns_query: &[u8],
) -> Result<(Vec<u8>, OdohClientState)> {
    if key_id.is_empty()
        || key_id.len() > 64
        || dns_query.len() < MIN_DNS_WIRE_BYTES
        || dns_query.len() > 1024
    {
        return Err(ManganError::InvalidInput("odoh_invalid_query_params"));
    }
    // RFC 9230 §4.1 + RFC 8467: pad query plaintext to 128-byte block boundary.
    let base_len = 2 + dns_query.len() + 2;
    let pad_len = (ODOH_PADDING_BLOCK_BYTES - (base_len % ODOH_PADDING_BLOCK_BYTES))
        % ODOH_PADDING_BLOCK_BYTES;
    let mut pt = Zeroizing::new(Vec::with_capacity(base_len + pad_len));
    pt.extend_from_slice(&(dns_query.len() as u16).to_be_bytes());
    pt.extend_from_slice(dns_query);
    pt.extend_from_slice(&(pad_len as u16).to_be_bytes());
    pt.resize(base_len + pad_len, 0u8);

    let mut aad = Vec::with_capacity(1 + 2 + key_id.len());
    aad.push(ODOH_MSG_TYPE_QUERY);
    aad.extend_from_slice(&(key_id.len() as u16).to_be_bytes());
    aad.extend_from_slice(key_id);

    let (enc, mut ctx) = hpke_setup_base_sender(target_pk, b"odoh query")?;
    let ct = ctx.seal(&aad, &pt)?;

    let mut enc_msg = Vec::with_capacity(enc.len() + ct.len());
    enc_msg.extend_from_slice(&enc);
    enc_msg.extend_from_slice(&ct);
    let enc_msg_len = u16::try_from(enc_msg.len())
        .map_err(|_| ManganError::CryptoFailed("odoh_enc_msg_too_large"))?;

    let mut wire = Vec::with_capacity(aad.len() + 2 + enc_msg.len());
    wire.extend_from_slice(&aad);
    wire.extend_from_slice(&enc_msg_len.to_be_bytes());
    wire.extend_from_slice(&enc_msg);

    Ok((
        wire,
        OdohClientState {
            query_plaintext: pt,
            ctx,
        },
    ))
}

/// Decapsulates an RFC 9230 ODoH response message and returns the inner DNS wire response.
pub fn odoh_decapsulate_response(state: &OdohClientState, wire_resp: &[u8]) -> Result<Vec<u8>> {
    if wire_resp.len() < 5 || wire_resp[0] != ODOH_MSG_TYPE_RESPONSE {
        return Err(ManganError::CryptoFailed("odoh_invalid_response_header"));
    }
    let nonce_len = u16::from_be_bytes([wire_resp[1], wire_resp[2]]) as usize;
    if nonce_len != HPKE_MAX_NK_NN || 3 + nonce_len + 2 > wire_resp.len() {
        return Err(ManganError::CryptoFailed("odoh_invalid_response_nonce"));
    }
    let response_nonce = &wire_resp[3..3 + nonce_len];
    let msg_len_pos = 3 + nonce_len;
    let enc_len = u16::from_be_bytes([wire_resp[msg_len_pos], wire_resp[msg_len_pos + 1]]) as usize;
    let ct_start = msg_len_pos + 2;
    if enc_len < AES_GCM_TAG_LEN || ct_start.checked_add(enc_len) != Some(wire_resp.len()) {
        return Err(ManganError::CryptoFailed("odoh_truncated_response"));
    }
    let ct = &wire_resp[ct_start..ct_start + enc_len];
    let aad = &wire_resp[..msg_len_pos];

    let odoh_secret = state.ctx.export(b"odoh response", HPKE_NK)?;
    let mut salt = Zeroizing::new(Vec::with_capacity(
        state.query_plaintext.len() + response_nonce.len(),
    ));
    salt.extend_from_slice(&state.query_plaintext);
    salt.extend_from_slice(response_nonce);

    let prk = extract_hkdf(Some(&salt), &odoh_secret);
    let mut aead_key = Zeroizing::new([0u8; HPKE_NK]);
    prk.expand(b"odoh key", aead_key.as_mut())
        .map_err(|_| ManganError::CryptoFailed("odoh_key_expand_failed"))?;
    let mut aead_nonce = Zeroizing::new([0u8; HPKE_NN]);
    prk.expand(b"odoh nonce", aead_nonce.as_mut())
        .map_err(|_| ManganError::CryptoFailed("odoh_nonce_expand_failed"))?;

    let cipher = Aes128Gcm::new_from_slice(aead_key.as_slice())
        .map_err(|_| ManganError::CryptoFailed("odoh_cipher_init_failed"))?;
    let pt = Zeroizing::new(
        cipher
            .decrypt(&Nonce::from(*aead_nonce), Payload { msg: ct, aad })
            .map_err(|_| ManganError::CryptoFailed("odoh_decrypt_failed"))?,
    );

    parse_odoh_plaintext(&pt)
}

/// Target resolver helper (used for local integration tests).
pub fn odoh_target_roundtrip(
    target_sk: &[u8; 32],
    wire_query: &[u8],
    dns_response: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    if dns_response.len() < MIN_DNS_WIRE_BYTES || dns_response.len() > (u16::MAX as usize) - 20 {
        return Err(ManganError::InvalidInput("odoh_dns_response_invalid_len"));
    }
    if wire_query.len() < 5 || wire_query[0] != ODOH_MSG_TYPE_QUERY {
        return Err(ManganError::CryptoFailed("odoh_bad_query_header"));
    }
    let key_id_len = u16::from_be_bytes([wire_query[1], wire_query[2]]) as usize;
    if key_id_len == 0 || key_id_len > 64 {
        return Err(ManganError::CryptoFailed("odoh_bad_key_id_len"));
    }
    let msg_len_pos = 3usize
        .checked_add(key_id_len)
        .filter(|&p| p + 2 <= wire_query.len())
        .ok_or(ManganError::CryptoFailed("odoh_truncated_query"))?;
    let aad = &wire_query[..msg_len_pos];
    let enc_len =
        u16::from_be_bytes([wire_query[msg_len_pos], wire_query[msg_len_pos + 1]]) as usize;
    let body_start = msg_len_pos + 2;
    if enc_len < 32 + AES_GCM_TAG_LEN || body_start.checked_add(enc_len) != Some(wire_query.len()) {
        return Err(ManganError::CryptoFailed("odoh_bad_enc_len"));
    }
    let mut enc = [0u8; 32];
    enc.copy_from_slice(&wire_query[body_start..body_start + 32]);
    let ct = &wire_query[body_start + 32..body_start + enc_len];

    let mut ctx = hpke_setup_base_recipient(&enc, target_sk, b"odoh query")?;
    let query_pt = Zeroizing::new(ctx.open(aad, ct)?);
    let dns_q = parse_odoh_plaintext(&query_pt)?;

    let mut resp_pt = Zeroizing::new(Vec::with_capacity(2 + dns_response.len() + 2));
    resp_pt.extend_from_slice(&(dns_response.len() as u16).to_be_bytes());
    resp_pt.extend_from_slice(dns_response);
    resp_pt.extend_from_slice(&0u16.to_be_bytes());

    let mut response_nonce = Zeroizing::new([0u8; HPKE_MAX_NK_NN]);
    getrandom::fill(response_nonce.as_mut())
        .map_err(|_| ManganError::CryptoFailed("csprng_unavailable"))?;

    let mut resp_aad = Vec::with_capacity(1 + 2 + response_nonce.len());
    resp_aad.push(ODOH_MSG_TYPE_RESPONSE);
    resp_aad.extend_from_slice(&(response_nonce.len() as u16).to_be_bytes());
    resp_aad.extend_from_slice(response_nonce.as_slice());

    let odoh_secret = ctx.export(b"odoh response", HPKE_NK)?;
    let mut salt = Zeroizing::new(Vec::with_capacity(query_pt.len() + response_nonce.len()));
    salt.extend_from_slice(&query_pt);
    salt.extend_from_slice(response_nonce.as_slice());

    let prk = extract_hkdf(Some(&salt), &odoh_secret);
    let mut aead_key = Zeroizing::new([0u8; HPKE_NK]);
    prk.expand(b"odoh key", aead_key.as_mut())
        .map_err(|_| ManganError::CryptoFailed("odoh_key_expand_failed"))?;
    let mut aead_nonce = Zeroizing::new([0u8; HPKE_NN]);
    prk.expand(b"odoh nonce", aead_nonce.as_mut())
        .map_err(|_| ManganError::CryptoFailed("odoh_nonce_expand_failed"))?;

    let cipher = Aes128Gcm::new_from_slice(aead_key.as_slice())
        .map_err(|_| ManganError::CryptoFailed("odoh_cipher_init_failed"))?;
    let resp_ct = cipher
        .encrypt(
            &Nonce::from(*aead_nonce),
            Payload {
                msg: &resp_pt,
                aad: &resp_aad,
            },
        )
        .map_err(|_| ManganError::CryptoFailed("odoh_encrypt_failed"))?;
    let resp_ct_len = u16::try_from(resp_ct.len())
        .map_err(|_| ManganError::CryptoFailed("odoh_resp_ct_too_large"))?;

    let mut wire_resp = Vec::with_capacity(resp_aad.len() + 2 + resp_ct.len());
    wire_resp.extend_from_slice(&resp_aad);
    wire_resp.extend_from_slice(&resp_ct_len.to_be_bytes());
    wire_resp.extend_from_slice(&resp_ct);
    Ok((dns_q, wire_resp))
}
