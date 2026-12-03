//! `.vp26` chunked encrypted container (media blobs, thumbnails, the secrets index).
//!
//! ```text
//! header (64 B):  magic "VP26BPAS" | version u16 | flags u16 | chunk_size u32
//!                 | item_uuid [16] | file_salt [32]
//! record (each):  chunk_salt [16] | flags u8 (bit0 = final) | stored_len u32
//!                 | dual-AEAD( data || zero pad || u32_be(real_len) ) + 32 B tags
//! ```
//!
//! - Plaintext is cut into 256 KiB chunks; only the final chunk is shorter, and it is padded
//!   up to a 4 KiB boundary with its real length inside the ciphertext, so the stored size
//!   reveals the plaintext size only to 4 KiB granularity.
//! - item key = HKDF-SHA-512(Root DEK, salt = file_salt, "BPASS26/item/v1" || uuid);
//!   chunk keys = HKDF-SHA-512(item key, salt = chunk_salt, "BPASS26/chunk/v1" || idx).
//!   A fresh random `chunk_salt` per record means even a re-encrypted chunk index (resume
//!   after an interruption) never reuses a key/nonce pair.
//! - AAD = magic || version || item_uuid || u64_be(idx) || is_final || u32_be(stored_len):
//!   reordering, truncation, splicing between files and flag flips all fail authentication.

use std::io::{Read, Seek, SeekFrom, Write};

use hkdf::Hkdf;
use sha2::Sha512;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use super::dual::{DualKey, DUAL_OVERHEAD};
use crate::error::{PassError, Result};
use crate::secure::{random_array, SecureBuf};

pub const MAGIC: &[u8; 8] = b"VP26BPAS";
pub const VERSION: u16 = 1;
pub const CHUNK: usize = 256 * 1024;
pub const PAGE: usize = 4096;
pub const HEADER_LEN: u64 = 64;
pub const REC_HDR: usize = 16 + 1 + 4;
pub const FULL_STORED: usize = CHUNK + 4;
pub const FULL_REC: u64 = (REC_HDR + FULL_STORED + DUAL_OVERHEAD) as u64;
const MIN_FINAL_REC: u64 = (REC_HDR + PAGE + DUAL_OVERHEAD) as u64;
const MAX_FINAL_STORED: usize = (CHUNK + 4).div_ceil(PAGE) * PAGE;
const MAX_FINAL_REC: u64 = (REC_HDR + MAX_FINAL_STORED + DUAL_OVERHEAD) as u64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContainerHeader {
    pub item_uuid: [u8; 16],
    pub file_salt: [u8; 32],
}

impl ContainerHeader {
    pub fn new(item_uuid: [u8; 16]) -> Result<Self> {
        Ok(ContainerHeader {
            item_uuid,
            file_salt: random_array()?,
        })
    }

    pub fn to_bytes(&self) -> [u8; HEADER_LEN as usize] {
        let mut out = [0u8; HEADER_LEN as usize];
        out[..8].copy_from_slice(MAGIC);
        out[8..10].copy_from_slice(&VERSION.to_be_bytes());
        // 10..12 flags = 0
        out[12..16].copy_from_slice(&(CHUNK as u32).to_be_bytes());
        out[16..32].copy_from_slice(&self.item_uuid);
        out[32..64].copy_from_slice(&self.file_salt);
        out
    }

    pub fn parse(b: &[u8]) -> Result<Self> {
        if b.len() < HEADER_LEN as usize || &b[..8] != MAGIC {
            return Err(PassError::Format("not a VP26 container".into()));
        }
        let version = u16::from_be_bytes([b[8], b[9]]);
        if version != VERSION {
            return Err(PassError::Unsupported(format!(
                "container version {version}"
            )));
        }
        let flags = u16::from_be_bytes([b[10], b[11]]);
        if flags != 0 {
            return Err(PassError::Unsupported(format!(
                "container flags 0x{flags:04x}"
            )));
        }
        let chunk = u32::from_be_bytes([b[12], b[13], b[14], b[15]]) as usize;
        if chunk != CHUNK {
            return Err(PassError::Format("unexpected chunk size".into()));
        }
        let mut h = ContainerHeader {
            item_uuid: [0; 16],
            file_salt: [0; 32],
        };
        h.item_uuid.copy_from_slice(&b[16..32]);
        h.file_salt.copy_from_slice(&b[32..64]);
        Ok(h)
    }

    pub fn item_key(&self, root_dek: &[u8]) -> SecureBuf {
        let hk = Hkdf::<Sha512>::new(Some(&self.file_salt), root_dek);
        let mut info = Vec::with_capacity(32);
        info.extend_from_slice(b"BPASS26/item/v1");
        info.extend_from_slice(&self.item_uuid);
        let mut out = SecureBuf::zeroed(64);
        hk.expand(&info, out.as_mut_slice()).expect("64 <= 255*64");
        out
    }
}

fn chunk_key(item_key: &SecureBuf, chunk_salt: &[u8; 16], idx: u64) -> DualKey {
    let mut info = [0u8; 24];
    info[..16].copy_from_slice(b"BPASS26/chunk/v1");
    info[16..].copy_from_slice(&idx.to_be_bytes());
    DualKey::derive(item_key.as_slice(), chunk_salt, &info)
}

fn aad(uuid: &[u8; 16], idx: u64, is_final: bool, stored_len: u32) -> [u8; 39] {
    let mut a = [0u8; 39];
    a[..8].copy_from_slice(MAGIC);
    a[8..10].copy_from_slice(&VERSION.to_be_bytes());
    a[10..26].copy_from_slice(uuid);
    a[26..34].copy_from_slice(&idx.to_be_bytes());
    a[34] = is_final as u8;
    a[35..39].copy_from_slice(&stored_len.to_be_bytes());
    a
}

fn ct_is_all_zero(bytes: &[u8]) -> bool {
    let acc = bytes.iter().fold(0u8, |a, &b| a | b);
    bool::from(acc.ct_eq(&0u8))
}

fn validate_root_dek(root_dek: &[u8]) -> Result<()> {
    if root_dek.len() < 32 || ct_is_all_zero(root_dek) {
        return Err(PassError::InvalidInput("invalid container root key".into()));
    }
    Ok(())
}

/// Streaming encryptor. Feed plaintext with [`write`](Self::write); [`finish`](Self::finish)
/// writes the final (padded) record.
pub struct ContainerWriter<W: Write> {
    w: W,
    header: ContainerHeader,
    item_key: SecureBuf,
    next_idx: u64,
    pending: Zeroizing<Vec<u8>>,
    plain_written: u64,
}

impl<W: Write> ContainerWriter<W> {
    /// Writes the header of a new container.
    pub fn create(mut w: W, root_dek: &[u8], item_uuid: [u8; 16]) -> Result<Self> {
        validate_root_dek(root_dek)?;
        let header = ContainerHeader::new(item_uuid)?;
        w.write_all(&header.to_bytes())?;
        Self::with_header(w, root_dek, header, 0)
    }

    /// Continues a container whose first `completed_chunks` full records are already on
    /// disk (`w` must be positioned right after them), validating key and chunk count.
    pub fn try_resume(
        w: W,
        root_dek: &[u8],
        header: ContainerHeader,
        completed_chunks: u64,
    ) -> Result<Self> {
        validate_root_dek(root_dek)?;
        Self::with_header(w, root_dek, header, completed_chunks)
    }

    /// Continues a container whose first `completed_chunks` full records are already on
    /// disk (`w` must be positioned right after them).
    pub fn resume(w: W, root_dek: &[u8], header: ContainerHeader, completed_chunks: u64) -> Self {
        Self::try_resume(w, root_dek, header, completed_chunks)
            .expect("ContainerWriter::resume requires valid root key and chunk count")
    }

    fn with_header(w: W, root_dek: &[u8], header: ContainerHeader, next_idx: u64) -> Result<Self> {
        let plain_written = next_idx
            .checked_mul(CHUNK as u64)
            .ok_or(PassError::Crypto("container resume chunk overflow"))?;
        let item_key = header.item_key(root_dek);
        let mut pending = Zeroizing::new(Vec::new());
        pending
            .try_reserve_exact(MAX_FINAL_STORED + DUAL_OVERHEAD)
            .map_err(|_| PassError::Crypto("container buffer allocation failed"))?;
        Ok(ContainerWriter {
            w,
            header,
            item_key,
            next_idx,
            pending,
            plain_written,
        })
    }

    pub fn header(&self) -> &ContainerHeader {
        &self.header
    }

    /// Full records already written (all non-final).
    pub fn completed_chunks(&self) -> u64 {
        self.next_idx
    }

    /// Plaintext bytes accepted so far (including the buffered partial chunk).
    pub fn plaintext_len(&self) -> u64 {
        self.plain_written
    }

    pub fn write(&mut self, mut data: &[u8]) -> Result<()> {
        while !data.is_empty() {
            if self.pending.len() == CHUNK {
                // More data follows, so the buffered chunk is not the last one.
                self.flush_chunk(false)?;
            }
            let take = (CHUNK - self.pending.len()).min(data.len());
            let new_plain = self
                .plain_written
                .checked_add(take as u64)
                .ok_or(PassError::Crypto("container plaintext length overflow"))?;
            self.pending.extend_from_slice(&data[..take]);
            self.plain_written = new_plain;
            data = &data[take..];
        }
        Ok(())
    }

    fn flush_chunk(&mut self, is_final: bool) -> Result<()> {
        let next_after = self
            .next_idx
            .checked_add(1)
            .ok_or(PassError::Crypto("chunk index overflow"))?;
        let real_len = self.pending.len();
        let stored_len = if is_final {
            (real_len + 4).div_ceil(PAGE).max(1) * PAGE
        } else {
            debug_assert_eq!(real_len, CHUNK);
            FULL_STORED
        };
        let res = (|| -> Result<()> {
            self.pending.resize(stored_len - 4, 0);
            self.pending
                .extend_from_slice(&(real_len as u32).to_be_bytes());
            let chunk_salt = Zeroizing::new(random_array::<16>()?);
            let idx = self.next_idx;
            let key = chunk_key(&self.item_key, &chunk_salt, idx);
            let a = aad(&self.header.item_uuid, idx, is_final, stored_len as u32);
            key.seal_in_place(idx, &a, &mut self.pending)?;
            let mut rec_hdr = [0u8; REC_HDR];
            rec_hdr[..16].copy_from_slice(chunk_salt.as_slice());
            rec_hdr[16] = is_final as u8;
            rec_hdr[17..21].copy_from_slice(&(stored_len as u32).to_be_bytes());
            self.w.write_all(&rec_hdr)?;
            self.w.write_all(&self.pending)?;
            Ok(())
        })();
        self.pending.zeroize();
        if let Err(e) = res {
            self.plain_written = self.plain_written.saturating_sub(real_len as u64);
            return Err(e);
        }
        self.next_idx = next_after;
        Ok(())
    }

    /// Flushes the buffered full chunks only when they are known not to be final; used to
    /// checkpoint a resumable job. Returns the number of complete records on disk.
    pub fn checkpoint(&mut self) -> Result<u64> {
        self.w.flush()?;
        Ok(self.next_idx)
    }

    pub fn finish(mut self) -> Result<(W, u64)> {
        self.flush_chunk(true)?;
        self.w.flush()?;
        Ok((self.w, self.plain_written))
    }

    /// Drops the buffered plaintext without writing it (interruption).
    pub fn abandon(mut self) -> W {
        self.pending.zeroize();
        self.w
    }

    pub fn get_mut(&mut self) -> &mut W {
        &mut self.w
    }
}

/// Random-access decryptor with a one-chunk plaintext cache (zeroized on drop).
pub struct ContainerReader<R: Read + Seek> {
    r: R,
    header: ContainerHeader,
    item_key: SecureBuf,
    chunk_count: u64,
    plain_len: u64,
    cache_idx: Option<u64>,
    cache: Zeroizing<Vec<u8>>,
}

impl<R: Read + Seek> ContainerReader<R> {
    pub fn open(mut r: R, root_dek: &[u8]) -> Result<Self> {
        validate_root_dek(root_dek)?;
        let file_len = r.seek(SeekFrom::End(0))?;
        if file_len < HEADER_LEN + MIN_FINAL_REC {
            return Err(PassError::Tampered("container too short".into()));
        }
        r.seek(SeekFrom::Start(0))?;
        let mut hb = [0u8; HEADER_LEN as usize];
        r.read_exact(&mut hb)?;
        let header = ContainerHeader::parse(&hb)?;
        let body = file_len - HEADER_LEN;
        let k = body / FULL_REC;
        let mut found = None;
        for full_before in [k, k.wrapping_sub(1)] {
            if full_before > k {
                continue;
            }
            let rem = body - full_before * FULL_REC;
            if !(MIN_FINAL_REC..=MAX_FINAL_REC).contains(&rem) {
                continue;
            }
            let pos = full_before
                .checked_mul(FULL_REC)
                .and_then(|v| v.checked_add(HEADER_LEN))
                .ok_or_else(|| PassError::Tampered("container offset overflow".into()))?;
            r.seek(SeekFrom::Start(pos))?;
            let mut rh = [0u8; REC_HDR];
            r.read_exact(&mut rh)?;
            let stored = u32::from_be_bytes([rh[17], rh[18], rh[19], rh[20]]) as u64;
            let aligned_final = stored % (PAGE as u64) == 0
                && (PAGE as u64..=MAX_FINAL_STORED as u64).contains(&stored);
            let total_matches = stored
                .checked_add((REC_HDR + DUAL_OVERHEAD) as u64)
                .is_some_and(|t| t == rem);
            if rh[16] == 1 && aligned_final && total_matches {
                found = Some(
                    full_before
                        .checked_add(1)
                        .ok_or_else(|| PassError::Tampered("chunk count overflow".into()))?,
                );
                break;
            }
        }
        let chunk_count =
            found.ok_or_else(|| PassError::Tampered("container truncated or extended".into()))?;
        let item_key = header.item_key(root_dek);
        let mut reader = ContainerReader {
            r,
            header,
            item_key,
            chunk_count,
            plain_len: 0,
            cache_idx: None,
            cache: Zeroizing::new(Vec::new()),
        };
        let last = reader.decrypt_chunk(chunk_count - 1)?;
        reader.plain_len = (chunk_count - 1)
            .checked_mul(CHUNK as u64)
            .and_then(|v| v.checked_add(last.len() as u64))
            .ok_or_else(|| PassError::Tampered("container length overflow".into()))?;
        reader.cache = last;
        reader.cache_idx = Some(chunk_count - 1);
        Ok(reader)
    }

    pub fn header(&self) -> &ContainerHeader {
        &self.header
    }

    pub fn plaintext_len(&self) -> u64 {
        self.plain_len
    }

    pub fn chunk_count(&self) -> u64 {
        self.chunk_count
    }

    fn decrypt_chunk(&mut self, idx: u64) -> Result<Zeroizing<Vec<u8>>> {
        if idx >= self.chunk_count {
            return Err(PassError::InvalidInput("chunk index out of range".into()));
        }
        let is_final = idx == self.chunk_count - 1;
        let offset = idx
            .checked_mul(FULL_REC)
            .and_then(|v| v.checked_add(HEADER_LEN))
            .ok_or_else(|| PassError::Tampered("chunk offset overflow".into()))?;
        self.r.seek(SeekFrom::Start(offset))?;
        let mut rh = [0u8; REC_HDR];
        self.r.read_exact(&mut rh)?;
        let stored = u32::from_be_bytes([rh[17], rh[18], rh[19], rh[20]]) as usize;
        let flag_final = rh[16] & 1 == 1;
        if flag_final != is_final || rh[16] & !1 != 0 {
            return Err(PassError::Tampered(format!("chunk {idx} flags")));
        }
        let bad_len = if is_final {
            !(PAGE..=MAX_FINAL_STORED).contains(&stored) || stored % PAGE != 0
        } else {
            stored != FULL_STORED
        };
        if bad_len {
            return Err(PassError::Tampered(format!("chunk {idx} length")));
        }
        let mut chunk_salt = Zeroizing::new([0u8; 16]);
        chunk_salt.copy_from_slice(&rh[..16]);
        let enc_len = stored
            .checked_add(DUAL_OVERHEAD)
            .ok_or_else(|| PassError::Tampered(format!("chunk {idx} length overflow")))?;
        let mut raw_buf = Vec::new();
        raw_buf
            .try_reserve_exact(enc_len)
            .map_err(|_| PassError::Crypto("chunk buffer allocation failed"))?;
        raw_buf.resize(enc_len, 0u8);
        let mut buf = Zeroizing::new(raw_buf);
        self.r.read_exact(&mut buf)?;
        let key = chunk_key(&self.item_key, &chunk_salt, idx);
        let a = aad(&self.header.item_uuid, idx, is_final, stored as u32);
        key.open_in_place(idx, &a, &mut buf)?;
        let n = buf.len();
        let real_len =
            u32::from_be_bytes([buf[n - 4], buf[n - 3], buf[n - 2], buf[n - 1]]) as usize;
        if real_len > CHUNK || real_len > n - 4 || (!is_final && real_len != CHUNK) {
            return Err(PassError::Tampered(format!("chunk {idx} length tag")));
        }
        // Padding must be zero (it is authenticated anyway; this catches encoder bugs).
        if !ct_is_all_zero(&buf[real_len..n - 4]) {
            return Err(PassError::Tampered(format!("chunk {idx} padding")));
        }
        buf.truncate(real_len);
        Ok(buf)
    }

    /// Plaintext of chunk `idx` (cached).
    pub fn chunk(&mut self, idx: u64) -> Result<&[u8]> {
        if self.cache_idx != Some(idx) {
            self.cache_idx = None;
            self.cache.zeroize();
            self.cache = self.decrypt_chunk(idx)?;
            self.cache_idx = Some(idx);
        }
        Ok(&self.cache)
    }

    /// Copies plaintext starting at `offset` into `out`; returns bytes copied (0 at EOF).
    pub fn read_at(&mut self, offset: u64, out: &mut [u8]) -> Result<usize> {
        let mut copied = 0usize;
        let mut pos = offset;
        while copied < out.len() && pos < self.plain_len {
            let idx = pos / CHUNK as u64;
            let within = (pos % CHUNK as u64) as usize;
            let data = self.chunk(idx)?;
            if within >= data.len() {
                break;
            }
            let n = (data.len() - within).min(out.len() - copied);
            out[copied..copied + n].copy_from_slice(&data[within..within + n]);
            copied += n;
            pos += n as u64;
        }
        Ok(copied)
    }

    /// Streams the whole plaintext to `sink`, chunk by chunk.
    pub fn for_each_chunk<F: FnMut(&[u8]) -> Result<()>>(&mut self, mut sink: F) -> Result<()> {
        for idx in 0..self.chunk_count {
            let data = self.decrypt_chunk(idx)?;
            sink(&data)?;
        }
        Ok(())
    }

    /// Releases cached plaintext immediately.
    pub fn clear_cache(&mut self) {
        self.cache.zeroize();
        self.cache_idx = None;
    }
}

/// Reads the header of a container file without any key.
pub fn read_header<R: Read + Seek>(r: &mut R) -> Result<ContainerHeader> {
    r.seek(SeekFrom::Start(0))?;
    let mut hb = [0u8; HEADER_LEN as usize];
    r.read_exact(&mut hb)?;
    ContainerHeader::parse(&hb)
}

/// Seals a small in-memory payload as a whole container.
pub fn seal_bytes(root_dek: &[u8], item_uuid: [u8; 16], data: &[u8]) -> Result<Vec<u8>> {
    let est = data
        .len()
        .checked_add(4096 + 128)
        .ok_or_else(|| PassError::InvalidInput("container payload overflow".into()))?;
    let mut out = Vec::new();
    out.try_reserve_exact(est)
        .map_err(|_| PassError::InvalidInput("container allocation failed".into()))?;
    let mut w = ContainerWriter::create(out, root_dek, item_uuid)?;
    w.write(data)?;
    let (out, _) = w.finish()?;
    Ok(out)
}

/// Opens a container held in memory; checks that it belongs to `expected_uuid` when given.
pub fn open_bytes(
    root_dek: &[u8],
    bytes: &[u8],
    expected_uuid: Option<[u8; 16]>,
) -> Result<Zeroizing<Vec<u8>>> {
    const MAX_INLINE_BYTES: usize = 128 * 1024 * 1024;
    let mut reader = ContainerReader::open(std::io::Cursor::new(bytes), root_dek)?;
    if let Some(u) = expected_uuid {
        if reader.header().item_uuid != u {
            return Err(PassError::Tampered(
                "container belongs to another item".into(),
            ));
        }
    }
    let plain_len = usize::try_from(reader.plaintext_len())
        .map_err(|_| PassError::Format("inline container too large".into()))?;
    if plain_len > MAX_INLINE_BYTES {
        return Err(PassError::Format(
            "inline container exceeds memory cap".into(),
        ));
    }
    let mut out = Zeroizing::new(Vec::new());
    out.try_reserve_exact(plain_len)
        .map_err(|_| PassError::Format("inline container allocation failed".into()))?;
    reader.for_each_chunk(|c| {
        out.extend_from_slice(c);
        Ok(())
    })?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn dek() -> Vec<u8> {
        (0u8..64).collect()
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 31 % 251) as u8).collect()
    }

    #[test]
    fn roundtrip_various_sizes() {
        for len in [
            0usize,
            1,
            4091,
            4092,
            4093,
            CHUNK - 1,
            CHUNK,
            CHUNK + 1,
            3 * CHUNK + 777,
        ] {
            let data = pattern(len);
            let sealed = seal_bytes(&dek(), [1; 16], &data).unwrap();
            // Stored size only reveals 4 KiB granularity of the last chunk.
            let body = sealed.len() as u64 - HEADER_LEN;
            let full = len.saturating_sub(1) / CHUNK;
            let last_stored = (sealed.len() as u64 - HEADER_LEN - full as u64 * FULL_REC) as usize
                - REC_HDR
                - DUAL_OVERHEAD;
            assert_eq!(last_stored % PAGE, 0, "len {len} body {body}");
            let opened = open_bytes(&dek(), &sealed, Some([1; 16])).unwrap();
            assert_eq!(&opened[..], &data[..], "len {len}");
        }
    }

    #[test]
    fn random_access_reads() {
        let data = pattern(2 * CHUNK + 5000);
        let sealed = seal_bytes(&dek(), [2; 16], &data).unwrap();
        let mut r = ContainerReader::open(Cursor::new(&sealed), &dek()).unwrap();
        assert_eq!(r.plaintext_len(), data.len() as u64);
        let mut buf = vec![0u8; 10_000];
        let n = r.read_at(CHUNK as u64 - 5000, &mut buf).unwrap();
        assert_eq!(n, 10_000);
        assert_eq!(&buf[..], &data[CHUNK - 5000..CHUNK + 5000]);
        let n = r.read_at(data.len() as u64 - 10, &mut buf).unwrap();
        assert_eq!(n, 10);
        assert_eq!(r.read_at(data.len() as u64, &mut buf).unwrap(), 0);
    }

    #[test]
    fn wrong_key_and_wrong_item_fail() {
        let sealed = seal_bytes(&dek(), [3; 16], b"secret").unwrap();
        let other: Vec<u8> = (1u8..65).collect();
        assert!(open_bytes(&other, &sealed, None).is_err());
        assert!(matches!(
            open_bytes(&dek(), &sealed, Some([4; 16])),
            Err(PassError::Tampered(_))
        ));
    }

    #[test]
    fn truncation_reorder_and_bitflips_are_detected() {
        let data = pattern(3 * CHUNK + 10);
        let sealed = seal_bytes(&dek(), [5; 16], &data).unwrap();
        // Drop the final record: the last remaining record is not final.
        let cut = (HEADER_LEN + 3 * FULL_REC) as usize;
        assert!(open_bytes(&dek(), &sealed[..cut], None).is_err());
        // Swap records 0 and 1.
        let mut swapped = sealed.clone();
        let a = HEADER_LEN as usize;
        let b = a + FULL_REC as usize;
        let rec0 = sealed[a..b].to_vec();
        let rec1 = sealed[b..b + FULL_REC as usize].to_vec();
        swapped[a..b].copy_from_slice(&rec1);
        swapped[b..b + FULL_REC as usize].copy_from_slice(&rec0);
        assert!(open_bytes(&dek(), &swapped, None).is_err());
        // Flip the final flag of record 0.
        let mut flagged = sealed.clone();
        flagged[a + 16] ^= 1;
        assert!(open_bytes(&dek(), &flagged, None).is_err());
        // Flip bytes in header salt, a body chunk and the tail.
        for pos in [40usize, a + 100, sealed.len() - 1] {
            let mut bad = sealed.clone();
            bad[pos] ^= 0x01;
            assert!(open_bytes(&dek(), &bad, None).is_err(), "pos {pos}");
        }
        // Appended garbage.
        let mut longer = sealed.clone();
        longer.extend_from_slice(&[0u8; 100]);
        assert!(open_bytes(&dek(), &longer, None).is_err());
    }

    #[test]
    fn resume_continues_the_same_container() {
        let data = pattern(4 * CHUNK + 123);
        let uuid = [9u8; 16];
        // First attempt: two full chunks written, then interrupted.
        let mut w = ContainerWriter::create(Vec::new(), &dek(), uuid).unwrap();
        w.write(&data[..2 * CHUNK + 100]).unwrap();
        // Chunks 0 and 1 are on disk; the 100 buffered bytes are dropped by the interruption.
        assert_eq!(w.completed_chunks(), 2);
        let header = *w.header();
        let done = w.completed_chunks();
        let partial = w.abandon();
        assert_eq!(partial.len() as u64, HEADER_LEN + done * FULL_REC);
        // Resume from the completed records only.
        let mut w2 = ContainerWriter::resume(partial, &dek(), header, done);
        w2.write(&data[done as usize * CHUNK..]).unwrap();
        let (out, total) = w2.finish().unwrap();
        assert_eq!(total, data.len() as u64);
        let opened = open_bytes(&dek(), &out, Some(uuid)).unwrap();
        assert_eq!(&opened[..], &data[..]);
    }
}
