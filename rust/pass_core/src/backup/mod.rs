//! `.bpass26` encrypted capsules: full backups and shared item capsules.
//!
//! - Two factors: `backup_key = Argon2id(master password || 0x00 || backup passphrase,
//!   salt, m = up to 512 MiB)`. No hardware pepper, so a capsule restores on another
//!   device; a random ML-KEM-1024 + X25519 key pair (sealed under `backup_key`) adds the
//!   post-quantum layer: `data_key = HKDF(backup_key || hybrid secret)`.
//! - The payload is a `.vp26` container (256 KiB double-AEAD chunks) holding typed
//!   records: manifest, password entries, media items (plaintext re-encrypted), thumbnails
//!   and the engraved log chain.
//! - Creation ends with a mandatory dry run: the capsule header must open with the
//!   re-typed password and passphrase before the file is kept.
//! - Restore merges securely: identical content (SHA-256) is skipped, different content
//!   with a clashing id / title is kept as a new item named「（復元 YYYY-MM-DD）」, and the
//!   backed-up log chain is stored as a separate read-only archive with its own
//!   verification status — never mixed into this device's chain.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha512;
use zeroize::Zeroizing;

use crate::crypto::container::{ContainerReader, ContainerWriter};
use crate::crypto::dual::{open_small, seal_small, DualKey};
use crate::error::{PassError, Result};
use crate::kdf::{argon2id, KdfParams};
use crate::log_chain::LogStore;
use crate::pqc::{self, HybridCiphertext, HybridSecret, MLKEM1024_CT_LEN};
use crate::secure::{random_array, SecureBuf};
use crate::util::{check_id, hex, new_id, now_ms, ByteReader, ByteWriter};
use crate::vault::session::{
    secret_content_hash, split_name, ArchiveRecord, ContentHasher, MediaRecord, SecretRecord,
    Session, ARCHIVES_DIR,
};

pub const CAPSULE_MAGIC: &[u8; 8] = b"BPASS26C";
pub const CAPSULE_VERSION: u16 = 1;
const VERIFY_TEXT: &[u8] = b"BPASS26-CAPSULE-OK";

const REC_MANIFEST: u8 = 1;
const REC_SECRETS: u8 = 2;
const REC_MEDIA: u8 = 3;
const REC_THUMB: u8 = 4;
const REC_LOG: u8 = 5;
const REC_END: u8 = 0xFF;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CapsuleKind {
    Backup,
    Share,
}

struct CapsuleHeader {
    kind: CapsuleKind,
    kdf: KdfParams,
    salt: [u8; 32],
    capsule_id: [u8; 16],
    created_at_ms: i64,
    slot_salt: [u8; 32],
    kem_ct: HybridCiphertext,
    wrapped_kem_secret: Vec<u8>,
    verify_tag: Vec<u8>,
}

impl CapsuleHeader {
    fn aad(&self, label: &[u8]) -> Vec<u8> {
        let mut a = CAPSULE_MAGIC.to_vec();
        a.extend_from_slice(&CAPSULE_VERSION.to_be_bytes());
        a.extend_from_slice(&self.capsule_id);
        a.push(match self.kind {
            CapsuleKind::Backup => 1,
            CapsuleKind::Share => 2,
        });
        a.extend_from_slice(&self.created_at_ms.to_be_bytes());
        a.extend_from_slice(&self.kdf.m_kib.to_be_bytes());
        a.extend_from_slice(&self.kdf.t_cost.to_be_bytes());
        a.extend_from_slice(&self.kdf.p_lanes.to_be_bytes());
        a.extend_from_slice(&self.salt);
        a.extend_from_slice(label);
        a
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut w = ByteWriter::with_capacity(2000);
        w.u8(match self.kind {
            CapsuleKind::Backup => 1,
            CapsuleKind::Share => 2,
        })
        .u32(self.kdf.m_kib)
        .u32(self.kdf.t_cost)
        .u32(self.kdf.p_lanes)
        .raw(&self.salt)
        .raw(&self.capsule_id)
        .i64(self.created_at_ms)
        .raw(&self.slot_salt)
        .bytes32(&self.kem_ct.mlkem_ct)
        .raw(&self.kem_ct.x25519_eph_pk)
        .bytes32(&self.wrapped_kem_secret)
        .bytes32(&self.verify_tag);
        w.into_vec()
    }

    fn parse(b: &[u8]) -> Result<Self> {
        let mut r = ByteReader::new(b);
        let kind = match r.u8()? {
            1 => CapsuleKind::Backup,
            2 => CapsuleKind::Share,
            k => return Err(PassError::Format(format!("capsule kind {k}"))),
        };
        let kdf = KdfParams {
            m_kib: r.u32()?,
            t_cost: r.u32()?,
            p_lanes: r.u32()?,
        };
        kdf.validate()?;
        if kdf.m_kib > 1024 * 1024 || kdf.t_cost > 32 {
            return Err(PassError::Format("capsule kdf exceeds safety cap".into()));
        }
        let salt = r.array()?;
        let capsule_id = r.array()?;
        let created_at_ms = r.i64()?;
        if created_at_ms < 0 {
            return Err(PassError::Format("negative capsule timestamp".into()));
        }
        let slot_salt = r.array()?;
        let mlkem_ct = r.bytes32(MLKEM1024_CT_LEN)?.to_vec();
        if mlkem_ct.len() != MLKEM1024_CT_LEN {
            return Err(PassError::Format("capsule ml-kem ciphertext length".into()));
        }
        let x25519_eph_pk = r.array()?;
        let expected_kem_wrap =
            pqc::MLKEM_SEED_LEN + pqc::X25519_LEN + crate::crypto::dual::DUAL_OVERHEAD;
        let expected_verify_tag = VERIFY_TEXT.len() + crate::crypto::dual::DUAL_OVERHEAD;
        let wrapped_kem_secret = r.bytes32(512)?.to_vec();
        if wrapped_kem_secret.len() != expected_kem_wrap {
            return Err(PassError::Format("capsule wrapped kem length".into()));
        }
        let verify_tag = r.bytes32(256)?.to_vec();
        if verify_tag.len() != expected_verify_tag {
            return Err(PassError::Format("capsule verify tag length".into()));
        }
        let h = CapsuleHeader {
            kind,
            kdf,
            salt,
            capsule_id,
            created_at_ms,
            slot_salt,
            kem_ct: HybridCiphertext {
                mlkem_ct,
                x25519_eph_pk,
            },
            wrapped_kem_secret,
            verify_tag,
        };
        if !r.is_empty() {
            return Err(PassError::Format("capsule header trailing bytes".into()));
        }
        Ok(h)
    }
}

fn info(label: &str, id: &[u8; 16]) -> Vec<u8> {
    let mut v = label.as_bytes().to_vec();
    v.extend_from_slice(id);
    v
}

fn backup_key(
    master_pw: &[u8],
    passphrase: &[u8],
    salt: &[u8; 32],
    kdf: KdfParams,
) -> Result<SecureBuf> {
    let total = master_pw
        .len()
        .checked_add(1)
        .and_then(|v| v.checked_add(passphrase.len()))
        .ok_or_else(|| PassError::InvalidInput("backup key material overflow".into()))?;
    let mut material = SecureBuf::zeroed(total);
    material.as_mut_slice()[..master_pw.len()].copy_from_slice(master_pw);
    material.as_mut_slice()[master_pw.len()] = 0;
    material.as_mut_slice()[master_pw.len() + 1..].copy_from_slice(passphrase);
    argon2id(material.as_slice(), &[], salt, kdf, 64)
}

fn data_key(bk: &SecureBuf, ss: &SecureBuf, h: &CapsuleHeader) -> SecureBuf {
    let mut ikm = SecureBuf::zeroed(bk.len() + ss.len());
    ikm.as_mut_slice()[..bk.len()].copy_from_slice(bk.as_slice());
    ikm.as_mut_slice()[bk.len()..].copy_from_slice(ss.as_slice());
    let hk = Hkdf::<Sha512>::new(Some(&h.slot_salt), ikm.as_slice());
    let mut out = SecureBuf::zeroed(64);
    hk.expand(
        &info("BPASS26/capsule-data/v1", &h.capsule_id),
        out.as_mut_slice(),
    )
    .expect("64 bytes");
    out
}

fn verify_key(dk: &SecureBuf, h: &CapsuleHeader) -> DualKey {
    DualKey::derive(
        dk.as_slice(),
        &h.slot_salt,
        &info("BPASS26/capsule-verify/v1", &h.capsule_id),
    )
}

/// Reads the capsule header and derives the payload key (wrong factors → WrongPassword).
fn open_header(
    f: &mut File,
    master_pw: &[u8],
    passphrase: &[u8],
) -> Result<(CapsuleHeader, SecureBuf, u64)> {
    f.seek(SeekFrom::Start(0))?;
    let mut fixed = [0u8; 14];
    f.read_exact(&mut fixed)
        .map_err(|_| PassError::Format("not a .bpass26 capsule".into()))?;
    if &fixed[..8] != CAPSULE_MAGIC {
        return Err(PassError::Format("not a .bpass26 capsule".into()));
    }
    let version = u16::from_be_bytes([fixed[8], fixed[9]]);
    if version != CAPSULE_VERSION {
        return Err(PassError::Unsupported(format!("capsule version {version}")));
    }
    let hlen = u32::from_be_bytes([fixed[10], fixed[11], fixed[12], fixed[13]]) as usize;
    if hlen > 8192 {
        return Err(PassError::Format("capsule header length".into()));
    }
    let mut hb = vec![0u8; hlen];
    f.read_exact(&mut hb)?;
    let h = CapsuleHeader::parse(&hb)?;
    let bk = backup_key(master_pw, passphrase, &h.salt, h.kdf)?;
    let k1 = DualKey::derive(
        bk.as_slice(),
        &h.slot_salt,
        &info("BPASS26/capsule-kem/v1", &h.capsule_id),
    );
    let secret = open_small(&k1, &h.aad(b"kem"), &h.wrapped_kem_secret)
        .map_err(|_| PassError::WrongPassword)?;
    let hybrid = HybridSecret::from_bytes(secret.as_slice())?;
    let ss = pqc::decapsulate(
        &hybrid,
        &h.kem_ct,
        &info("BPASS26/capsule/v1", &h.capsule_id),
    )?;
    let dk = data_key(&bk, &ss, &h);
    let ok = open_small(&verify_key(&dk, &h), &h.aad(b"verify"), &h.verify_tag)
        .map_err(|_| PassError::Tampered("capsule verification tag".into()))?;
    if !crate::secure::ct_eq(ok.as_slice(), VERIFY_TEXT) {
        return Err(PassError::Tampered("capsule verification text".into()));
    }
    Ok((h, dk, 14 + hlen as u64))
}

/// Read/Seek view of a file starting at `base` (the payload container).
struct SubFile {
    f: File,
    base: u64,
}

impl Read for SubFile {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.f.read(buf)
    }
}

impl Seek for SubFile {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        let target = match pos {
            SeekFrom::Start(o) => self.base.checked_add(o).ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "seek overflow")
            })?,
            SeekFrom::End(delta) => {
                let end = self.f.seek(SeekFrom::End(0))?;
                let abs = (end as i128) + (delta as i128);
                if abs < self.base as i128 || abs > u64::MAX as i128 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "seek before subfile base",
                    ));
                }
                abs as u64
            }
            SeekFrom::Current(delta) => {
                let cur = self.f.stream_position()?;
                let abs = (cur as i128) + (delta as i128);
                if abs < self.base as i128 || abs > u64::MAX as i128 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "seek before subfile base",
                    ));
                }
                abs as u64
            }
        };
        let abs = self.f.seek(SeekFrom::Start(target))?;
        Ok(abs.saturating_sub(self.base))
    }
}

/// Sequential plaintext reader over a container (decrypts chunk by chunk).
struct PayloadReader {
    inner: ContainerReader<SubFile>,
    next_chunk: u64,
    buf: Zeroizing<Vec<u8>>,
    pos: usize,
    read_bytes: u64,
}

impl PayloadReader {
    fn remaining_bytes(&self) -> u64 {
        self.inner.plaintext_len().saturating_sub(self.read_bytes)
    }
}

impl Read for PayloadReader {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        while self.pos >= self.buf.len() {
            if self.next_chunk >= self.inner.chunk_count() {
                return Ok(0);
            }
            let data = self
                .inner
                .chunk(self.next_chunk)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
            self.buf = Zeroizing::new(data.to_vec());
            self.inner.clear_cache();
            self.pos = 0;
            self.next_chunk += 1;
        }
        let n = (self.buf.len() - self.pos).min(out.len());
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        self.read_bytes = self.read_bytes.saturating_add(n as u64);
        Ok(n)
    }
}

fn write_record<W: Write>(
    w: &mut ContainerWriter<W>,
    kind: u8,
    meta: &[u8],
    data: &[u8],
) -> Result<()> {
    let meta_len = u32::try_from(meta.len())
        .map_err(|_| PassError::InvalidInput("capsule record meta overflow".into()))?;
    let mut hdr = Vec::with_capacity(5);
    hdr.push(kind);
    hdr.extend_from_slice(&meta_len.to_be_bytes());
    w.write(&hdr)?;
    w.write(meta)?;
    w.write(&(data.len() as u64).to_be_bytes())?;
    w.write(data)
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CapsuleManifest {
    pub kind: Option<CapsuleKind>,
    pub created_at_ms: i64,
    pub secrets: usize,
    pub media: usize,
    pub has_log: bool,
    pub app: String,
}

#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateReport {
    pub path: String,
    pub bytes: u64,
    pub secrets: usize,
    pub media: usize,
    pub has_log: bool,
}

pub struct CreateRequest<'a> {
    pub dest: &'a Path,
    pub kind: CapsuleKind,
    pub master_pw: &'a [u8],
    pub passphrase: &'a [u8],
    /// Re-typed values for the mandatory dry run.
    pub master_pw_confirm: &'a [u8],
    pub passphrase_confirm: &'a [u8],
    pub kdf: KdfParams,
    /// `None` = everything; `Some` = only these media ids (share capsule).
    pub media_ids: Option<&'a [String]>,
    pub include_secrets: bool,
    pub log_dir: Option<&'a Path>,
}

/// Writes a capsule atomically via a sibling temp file, verifies it on the same open file
/// descriptor with the confirmation values, and publishes to `dest` without overwriting
/// any pre-existing file.
pub fn create(session: &Session, req: &CreateRequest) -> Result<CreateReport> {
    if fs::symlink_metadata(req.dest).is_ok() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "destination capsule already exists",
        )
        .into());
    }
    let file_name = req
        .dest
        .file_name()
        .ok_or_else(|| PassError::InvalidInput("capsule path without file name".into()))?;
    let dir = req
        .dest
        .parent()
        .ok_or_else(|| PassError::InvalidInput("capsule path without parent".into()))?;
    if !dir.as_os_str().is_empty() {
        fs::create_dir_all(dir)?;
    }
    let suffix = new_id()?;
    let mut tmp_name = file_name.to_os_string();
    tmp_name.push(format!(".{suffix}.tmp"));
    let tmp_path = req.dest.with_file_name(tmp_name);

    let res = create_inner(session, req, &tmp_path, dir);
    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}

fn create_inner(
    session: &Session,
    req: &CreateRequest,
    tmp_path: &Path,
    dir: &Path,
) -> Result<CreateReport> {
    let capsule_id: [u8; 16] = random_array()?;
    let salt: [u8; 32] = random_array()?;
    let slot_salt: [u8; 32] = random_array()?;
    let bk = backup_key(req.master_pw, req.passphrase, &salt, req.kdf)?;
    let hybrid = HybridSecret::generate()?;
    let mut h = CapsuleHeader {
        kind: req.kind,
        kdf: req.kdf,
        salt,
        capsule_id,
        created_at_ms: now_ms(),
        slot_salt,
        kem_ct: HybridCiphertext {
            mlkem_ct: Vec::new(),
            x25519_eph_pk: [0; 32],
        },
        wrapped_kem_secret: Vec::new(),
        verify_tag: Vec::new(),
    };
    let k1 = DualKey::derive(
        bk.as_slice(),
        &slot_salt,
        &info("BPASS26/capsule-kem/v1", &capsule_id),
    );
    h.wrapped_kem_secret = seal_small(&k1, &h.aad(b"kem"), hybrid.to_secure_bytes().as_slice())?;
    let (ct, ss) = pqc::encapsulate(&hybrid.public(), &info("BPASS26/capsule/v1", &capsule_id))?;
    h.kem_ct = ct;
    let dk = data_key(&bk, &ss, &h);
    h.verify_tag = seal_small(&verify_key(&dk, &h), &h.aad(b"verify"), VERIFY_TEXT)?;

    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(tmp_path)?;
    let hb = h.to_bytes();
    let hb_len = u32::try_from(hb.len())
        .map_err(|_| PassError::InvalidInput("capsule header overflow".into()))?;
    f.write_all(CAPSULE_MAGIC)?;
    f.write_all(&CAPSULE_VERSION.to_be_bytes())?;
    f.write_all(&hb_len.to_be_bytes())?;
    f.write_all(&hb)?;
    let mut w = ContainerWriter::create(f, dk.as_slice(), capsule_id)?;

    let media: Vec<&MediaRecord> = session
        .index
        .media
        .iter()
        .filter(|m| {
            req.media_ids
                .map(|ids| ids.iter().any(|i| i == &m.id))
                .unwrap_or(true)
        })
        .collect();
    let secrets: Vec<&SecretRecord> = if req.include_secrets {
        session.index.secrets.iter().collect()
    } else {
        Vec::new()
    };
    let log_files = match req.log_dir {
        Some(d) if LogStore::new(d).exists() => Some(LogStore::new(d).raw_files()?),
        _ => None,
    };
    let manifest = CapsuleManifest {
        kind: Some(req.kind),
        created_at_ms: h.created_at_ms,
        secrets: secrets.len(),
        media: media.len(),
        has_log: log_files.is_some(),
        app: format!("DAYTOOL Bucket PASS 2026 / pass_core {}", crate::VERSION),
    };
    let manifest_bytes =
        serde_json::to_vec(&manifest).map_err(|_| PassError::Crypto("manifest json"))?;
    write_record(&mut w, REC_MANIFEST, &manifest_bytes, &[])?;
    if req.include_secrets {
        let json = Zeroizing::new(
            serde_json::to_vec(&secrets).map_err(|_| PassError::Crypto("secrets json"))?,
        );
        write_record(&mut w, REC_SECRETS, &[], &json)?;
    }
    for m in &media {
        let meta = serde_json::to_vec(m).map_err(|_| PassError::Crypto("media json"))?;
        let meta_len = u32::try_from(meta.len())
            .map_err(|_| PassError::InvalidInput("media metadata overflow".into()))?;
        let mut reader = session.open_blob(&m.id)?;
        let len = reader.plaintext_len();
        let mut hdr = vec![REC_MEDIA];
        hdr.extend_from_slice(&meta_len.to_be_bytes());
        w.write(&hdr)?;
        w.write(&meta)?;
        w.write(&len.to_be_bytes())?;
        reader.for_each_chunk(|c| w.write(c))?;
        if m.has_thumb {
            match session.read_thumb(&m.id) {
                Ok(t) => write_record(&mut w, REC_THUMB, m.id.as_bytes(), &t)?,
                Err(PassError::NotFound(_)) => {}
                Err(e) => return Err(e),
            }
        }
    }
    if let Some((log, ckp)) = &log_files {
        let total = log
            .len()
            .checked_add(ckp.len())
            .and_then(|v| v.checked_add(8))
            .ok_or_else(|| PassError::InvalidInput("log archive overflow".into()))?;
        let mut data = Vec::new();
        data.try_reserve_exact(total)
            .map_err(|_| PassError::InvalidInput("log archive allocation failed".into()))?;
        data.extend_from_slice(&(log.len() as u64).to_be_bytes());
        data.extend_from_slice(log);
        data.extend_from_slice(ckp);
        write_record(&mut w, REC_LOG, &[], &data)?;
    }
    write_record(&mut w, REC_END, &[], &[])?;
    let (mut f, _) = w.finish()?;
    f.sync_all()?;
    let bytes = f.metadata()?.len();

    // Mandatory dry run on the SAME open descriptor (no path-based TOCTOU).
    match open_header(&mut f, req.master_pw_confirm, req.passphrase_confirm) {
        Ok(_) => {}
        Err(PassError::WrongPassword) => {
            return Err(PassError::InvalidInput(
                "dry_run_mismatch: 再入力したパスワードまたはパスフレーズが一致しません".into(),
            ))
        }
        Err(e) => return Err(e),
    }
    drop(f);

    // Publish atomically without overwriting any existing destination file.
    match fs::hard_link(tmp_path, req.dest) {
        Ok(()) => {
            let _ = fs::remove_file(tmp_path);
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Err(e.into()),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::Unsupported | std::io::ErrorKind::PermissionDenied
            ) =>
        {
            if fs::symlink_metadata(req.dest).is_ok() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    "destination capsule already exists",
                )
                .into());
            }
            fs::rename(tmp_path, req.dest)?;
        }
        Err(e) => return Err(e.into()),
    }
    crate::util::sync_dir(dir);

    Ok(CreateReport {
        path: req.dest.to_string_lossy().into_owned(),
        bytes,
        secrets: secrets.len(),
        media: media.len(),
        has_log: log_files.is_some(),
    })
}

/// Checks the two factors and authenticates every encrypted chunk of a capsule without restoring.
pub fn verify(path: &Path, master_pw: &[u8], passphrase: &[u8]) -> Result<CapsuleManifest> {
    let mut f = crate::util::open_regular_readonly(path)?;
    let (h, dk, base) = open_header(&mut f, master_pw, passphrase)?;
    let mut reader = payload_reader(f, base, &dk, h.capsule_id)?;
    let (kind, meta, _len) = read_record_header(&mut reader)?;
    if kind != REC_MANIFEST {
        return Err(PassError::Tampered("capsule manifest missing".into()));
    }
    let manifest: CapsuleManifest = serde_json::from_slice(&meta)
        .map_err(|_| PassError::Tampered("capsule manifest".into()))?;
    // Authenticate every chunk in the container so mid-file tampering cannot slip past verify().
    reader.inner.for_each_chunk(|_| Ok(()))?;
    Ok(manifest)
}

fn payload_reader(
    f: File,
    base: u64,
    dk: &SecureBuf,
    expected_capsule_id: [u8; 16],
) -> Result<PayloadReader> {
    let inner = ContainerReader::open(SubFile { f, base }, dk.as_slice())?;
    if !crate::secure::ct_eq(&inner.header().item_uuid, &expected_capsule_id) {
        return Err(PassError::Tampered("capsule payload UUID mismatch".into()));
    }
    Ok(PayloadReader {
        inner,
        next_chunk: 0,
        buf: Zeroizing::new(Vec::new()),
        pos: 0,
        read_bytes: 0,
    })
}

fn read_record_header(r: &mut PayloadReader) -> Result<(u8, Vec<u8>, u64)> {
    let mut t = [0u8; 5];
    r.read_exact(&mut t)
        .map_err(|_| PassError::Tampered("capsule record truncated".into()))?;
    let meta_len = u32::from_be_bytes([t[1], t[2], t[3], t[4]]) as usize;
    if meta_len > 16 * 1024 * 1024 || (meta_len as u64) > r.remaining_bytes() {
        return Err(PassError::Tampered("capsule record meta length".into()));
    }
    let mut meta = Vec::new();
    meta.try_reserve_exact(meta_len)
        .map_err(|_| PassError::Tampered("capsule record meta allocation failed".into()))?;
    meta.resize(meta_len, 0u8);
    r.read_exact(&mut meta)
        .map_err(|_| PassError::Tampered("capsule record truncated".into()))?;
    let mut l = [0u8; 8];
    r.read_exact(&mut l)
        .map_err(|_| PassError::Tampered("capsule record truncated".into()))?;
    let data_len = u64::from_be_bytes(l);
    if data_len > r.remaining_bytes() {
        return Err(PassError::Tampered("capsule record data length".into()));
    }
    Ok((t[0], meta, data_len))
}

#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MergeReport {
    pub secrets_added: usize,
    pub secrets_renamed: usize,
    pub secrets_skipped_duplicate: usize,
    pub media_added: usize,
    pub media_renamed: usize,
    pub media_skipped_duplicate: usize,
    pub archive: Option<ArchiveRecord>,
}

fn sanitize_restore_label(label: &str) -> String {
    let cleaned: String = label
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(
                    c,
                    '/' | '\\'
                        | '<'
                        | '>'
                        | ':'
                        | '"'
                        | '|'
                        | '?'
                        | '*'
                        | '\u{202a}'..='\u{202e}'
                        | '\u{2066}'..='\u{2069}'
                )
        })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "復元".into()
    } else {
        trimmed.chars().take(64).collect()
    }
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

fn with_label(name: &str, label: &str) -> String {
    let (stem, ext) = split_name(name);
    crate::vault::session::sanitize_name(&format!("{stem}（{label}）{ext}"))
}

/// Restores a capsule into the unlocked vault. `label` is the localized「復元 YYYY-MM-DD」.
/// Stages all index changes and newly created files so a mid-stream error rolls back cleanly.
pub fn restore(
    session: &mut Session,
    path: &Path,
    master_pw: &[u8],
    passphrase: &[u8],
    label: &str,
) -> Result<MergeReport> {
    let mut created_files: Vec<PathBuf> = Vec::new();
    let mut created_dirs: Vec<PathBuf> = Vec::new();
    let res = restore_staged(
        session,
        path,
        master_pw,
        passphrase,
        label,
        &mut created_files,
        &mut created_dirs,
    );
    if res.is_err() {
        for f in created_files {
            let _ = fs::remove_file(f);
        }
        for d in created_dirs {
            let _ = fs::remove_dir_all(d);
        }
    }
    res
}

const MAX_SECRETS_RECORD_BYTES: u64 = 128 * 1024 * 1024;
const MAX_LOG_RECORD_BYTES: u64 = 256 * 1024 * 1024;
const MAX_RESTORE_RECORDS: usize = 100_000;

fn restore_staged(
    session: &mut Session,
    path: &Path,
    master_pw: &[u8],
    passphrase: &[u8],
    label: &str,
    created_files: &mut Vec<PathBuf>,
    created_dirs: &mut Vec<PathBuf>,
) -> Result<MergeReport> {
    let safe_label = sanitize_restore_label(label);
    let mut f = crate::util::open_regular_readonly(path)?;
    let (h, dk, base) = open_header(&mut f, master_pw, passphrase)?;
    let mut r = payload_reader(f, base, &dk, h.capsule_id)?;
    let mut report = MergeReport::default();

    let mut seen_secret_hashes: HashSet<String> = session
        .index
        .secrets
        .iter()
        .map(secret_content_hash)
        .collect();
    let mut seen_media_hashes: HashSet<String> = session
        .index
        .media
        .iter()
        .map(|m| m.content_hash.clone())
        .collect();
    let mut staged_secrets: Vec<SecretRecord> = Vec::new();
    let mut staged_media: Vec<MediaRecord> = Vec::new();
    let mut staged_archives: Vec<ArchiveRecord> = Vec::new();
    let mut id_map: HashMap<String, String> = HashMap::new();
    let blobs = session.blobs_dir();
    fs::create_dir_all(&blobs)?;
    let saw_end;
    let mut saw_manifest = false;
    let mut record_count = 0usize;

    loop {
        record_count += 1;
        if record_count > MAX_RESTORE_RECORDS {
            return Err(PassError::Tampered(
                "capsule record count exceeds cap".into(),
            ));
        }
        let (kind, meta, len) = read_record_header(&mut r)?;
        if record_count == 1 && kind != REC_MANIFEST {
            return Err(PassError::Tampered("capsule manifest missing".into()));
        }
        match kind {
            REC_MANIFEST => {
                if saw_manifest || len != 0 {
                    return Err(PassError::Tampered("duplicate or invalid manifest".into()));
                }
                let _m: CapsuleManifest = serde_json::from_slice(&meta)
                    .map_err(|_| PassError::Tampered("manifest".into()))?;
                saw_manifest = true;
            }
            REC_SECRETS => {
                if len > MAX_SECRETS_RECORD_BYTES {
                    return Err(PassError::Tampered("secrets record length".into()));
                }
                let len_usize = usize::try_from(len)
                    .map_err(|_| PassError::Tampered("secrets record length".into()))?;
                let mut raw_buf = Vec::new();
                raw_buf
                    .try_reserve_exact(len_usize)
                    .map_err(|_| PassError::Tampered("secrets record allocation failed".into()))?;
                raw_buf.resize(len_usize, 0u8);
                let mut buf = Zeroizing::new(raw_buf);
                r.read_exact(&mut buf)
                    .map_err(|_| PassError::Tampered("secrets record".into()))?;
                let incoming: Vec<SecretRecord> = serde_json::from_slice(&buf)
                    .map_err(|_| PassError::Tampered("secrets json".into()))?;
                for mut s in incoming {
                    if crate::vault::session::validate_secret_fields(
                        &s.title,
                        &s.username,
                        &s.url,
                        &s.notes,
                        &s.tags,
                        &s.value,
                    )
                    .is_err()
                    {
                        continue;
                    }
                    if session
                        .index
                        .secrets
                        .len()
                        .saturating_add(staged_secrets.len())
                        >= crate::vault::session::MAX_SECRETS
                    {
                        return Err(PassError::InvalidInput(
                            "シークレットの登録件数上限に達しています".into(),
                        ));
                    }
                    let shash = secret_content_hash(&s);
                    if !seen_secret_hashes.insert(shash) {
                        report.secrets_skipped_duplicate += 1;
                        continue;
                    }
                    let clash = check_id(&s.id).is_err()
                        || session
                            .index
                            .secrets
                            .iter()
                            .chain(staged_secrets.iter())
                            .any(|e| e.id == s.id || e.title == s.title);
                    if clash {
                        s.id = new_id()?;
                        let suffix = format!("（{safe_label}）");
                        let max_prefix = 512usize.saturating_sub(suffix.len());
                        let prefix = truncate_utf8_bytes(&s.title, max_prefix);
                        s.title = format!("{prefix}{suffix}");
                        report.secrets_renamed += 1;
                    } else {
                        report.secrets_added += 1;
                    }
                    staged_secrets.push(s);
                }
            }
            REC_MEDIA => {
                let mut rec: MediaRecord = serde_json::from_slice(&meta)
                    .map_err(|_| PassError::Tampered("media json".into()))?;
                rec.name = crate::vault::session::sanitize_name(&rec.name);
                let new_item = new_id()?;
                let blob_path = blobs.join(format!("{new_item}.vp26"));
                let mut opts = OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                }
                let file = opts.open(&blob_path)?;
                created_files.push(blob_path.clone());
                let mut w = ContainerWriter::create(
                    file,
                    session.root_dek().as_slice(),
                    check_id(&new_item)?,
                )?;
                let mut hasher = ContentHasher::new();
                let mut left = len;
                let mut buf = Zeroizing::new(vec![0u8; 256 * 1024]);
                while left > 0 {
                    let n = left.min(buf.len() as u64) as usize;
                    r.read_exact(&mut buf[..n])
                        .map_err(|_| PassError::Tampered("media record".into()))?;
                    hasher.update(&buf[..n]);
                    w.write(&buf[..n])?;
                    left -= n as u64;
                }
                let (file, _) = w.finish()?;
                file.sync_all()?;
                drop(file);
                let hash = hasher.finish();
                if !seen_media_hashes.insert(hash.clone()) {
                    let _ = fs::remove_file(&blob_path);
                    created_files.pop();
                    report.media_skipped_duplicate += 1;
                    continue;
                }
                let old_id = rec.id.clone();
                let clash = session
                    .index
                    .media
                    .iter()
                    .chain(staged_media.iter())
                    .any(|m| m.id == rec.id || m.name == rec.name);
                rec.id = new_item.clone();
                rec.content_hash = hash;
                rec.size = len;
                rec.has_thumb = false;
                if clash {
                    rec.name = with_label(&rec.name, &safe_label);
                    report.media_renamed += 1;
                } else {
                    report.media_added += 1;
                }
                id_map.insert(old_id, new_item);
                staged_media.push(rec);
            }
            REC_THUMB => {
                let old_id =
                    String::from_utf8(meta).map_err(|_| PassError::Tampered("thumb id".into()))?;
                if len > 16 * 1024 * 1024 {
                    return Err(PassError::Tampered("thumb length".into()));
                }
                let len_usize =
                    usize::try_from(len).map_err(|_| PassError::Tampered("thumb length".into()))?;
                let mut raw_buf = Vec::new();
                raw_buf
                    .try_reserve_exact(len_usize)
                    .map_err(|_| PassError::Tampered("thumb allocation failed".into()))?;
                raw_buf.resize(len_usize, 0u8);
                let mut buf = Zeroizing::new(raw_buf);
                r.read_exact(&mut buf)
                    .map_err(|_| PassError::Tampered("thumb record".into()))?;
                if let Some(new_id) = id_map.get(&old_id).cloned() {
                    let tpath = session.thumb_path(&new_id)?;
                    session.write_thumb(&new_id, &buf)?;
                    created_files.push(tpath);
                    if let Some(m) = staged_media.iter_mut().find(|m| m.id == new_id) {
                        m.has_thumb = true;
                    }
                }
            }
            REC_LOG => {
                if len > MAX_LOG_RECORD_BYTES {
                    return Err(PassError::Tampered("log record length".into()));
                }
                let len_usize = usize::try_from(len)
                    .map_err(|_| PassError::Tampered("log record length".into()))?;
                let mut raw_buf = Vec::new();
                raw_buf
                    .try_reserve_exact(len_usize)
                    .map_err(|_| PassError::Tampered("log record allocation failed".into()))?;
                raw_buf.resize(len_usize, 0u8);
                let mut buf = Zeroizing::new(raw_buf);
                r.read_exact(&mut buf)
                    .map_err(|_| PassError::Tampered("log record".into()))?;
                if buf.len() < 8 {
                    return Err(PassError::Tampered("log record".into()));
                }
                let log_len_u64 = u64::from_be_bytes(buf[..8].try_into().unwrap());
                let log_len = usize::try_from(log_len_u64)
                    .map_err(|_| PassError::Tampered("log record split".into()))?;
                let split_end = log_len
                    .checked_add(8)
                    .ok_or_else(|| PassError::Tampered("log record split".into()))?;
                if split_end > buf.len() {
                    return Err(PassError::Tampered("log record split".into()));
                }
                let archive_id = new_id()?;
                let dir = session.dir.join(ARCHIVES_DIR).join(&archive_id);
                created_dirs.push(dir.clone());
                let store = LogStore::new(&dir);
                store.write_archive(&buf[8..split_end], &buf[split_end..])?;
                let (verified, entries, summary) = match store.verify(true, 4) {
                    Ok(v) => (
                        v.ok,
                        v.entries,
                        if v.ok {
                            "署名・連鎖とも検証済み".to_string()
                        } else {
                            format!("改ざんの疑い {} 件", v.breaks.len())
                        },
                    ),
                    Err(e) => (false, 0, format!("読み取れません: {}", e.code())),
                };
                let rec = ArchiveRecord {
                    id: archive_id,
                    label: format!("バックアップ {}", crate::util::hex(&h.capsule_id[..4])),
                    imported_at_ms: now_ms(),
                    entries,
                    verified,
                    summary,
                };
                staged_archives.push(rec.clone());
                report.archive = Some(rec);
            }
            REC_END => {
                if !meta.is_empty() || len != 0 || r.remaining_bytes() != 0 {
                    return Err(PassError::Tampered(
                        "unexpected trailing data after capsule end marker".into(),
                    ));
                }
                saw_end = true;
                break;
            }
            other => {
                return Err(PassError::Tampered(format!(
                    "unknown capsule record {other}"
                )))
            }
        }
    }
    if !saw_end {
        return Err(PassError::Tampered("capsule end marker missing".into()));
    }
    crate::util::sync_dir(&blobs);
    if !staged_archives.is_empty() {
        crate::util::sync_dir(&session.dir.join(ARCHIVES_DIR));
    }
    let prev_secrets = session.index.secrets.len();
    let prev_media = session.index.media.len();
    let prev_archives = session.index.archives.len();
    session.index.secrets.extend(staged_secrets);
    session.index.media.extend(staged_media);
    session.index.archives.extend(staged_archives);
    if let Err(e) = session.save_index() {
        session.index.secrets.truncate(prev_secrets);
        session.index.media.truncate(prev_media);
        session.index.archives.truncate(prev_archives);
        return Err(e);
    }
    Ok(report)
}

pub fn default_capsule_name(kind: CapsuleKind) -> String {
    let id = new_id().unwrap_or_else(|_| "00000000".into());
    match kind {
        CapsuleKind::Backup => format!("BucketPASS2026_backup_{}.bpass26", &id[..8]),
        CapsuleKind::Share => format!("BucketPASS2026_share_{}.bpass26", &id[..8]),
    }
}

/// Where archived chains live inside the vault directory.
pub fn archive_dir(vault_dir: &Path, id: &str) -> Result<PathBuf> {
    check_id(id)?;
    Ok(vault_dir.join(ARCHIVES_DIR).join(id))
}

pub fn hex_id(b: &[u8]) -> String {
    hex(b)
}

#[cfg(test)]
mod tests;
