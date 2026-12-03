//! Unlocked vault state: the Root DEK and the decrypted index (password entries, media
//! records, archived log chains, settings). Everything here is wiped on lock.

use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::header::VaultHeader;
use crate::crypto::container::{self, ContainerReader, ContainerWriter, CHUNK};
use crate::error::{PassError, Result};
use crate::password_judge::BlockList;
use crate::secure::SecureBuf;
use crate::util::{atomic_write, check_id, hex, new_id, now_ms};

pub const HEADER_FILE: &str = "vault_header.bin";
pub const INDEX_FILE: &str = "secrets.vdb";
pub const BLOBS_DIR: &str = "blobs";
pub const ARCHIVES_DIR: &str = "archives";
pub const MAX_SECRET_CHARS: usize = 100;
/// Largest item decrypted into one buffer for viewing (images, text). Bigger items are
/// exported or streamed.
pub const MAX_INLINE_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
pub struct SecretRecord {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub tags: Vec<String>,
    pub value: String,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

impl std::fmt::Debug for SecretRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretRecord")
            .field("id", &self.id)
            .field("title", &"<redacted>")
            .field("username", &"<redacted>")
            .field("url", &"<redacted>")
            .field("notes", &"<redacted>")
            .field("tags_len", &self.tags.len())
            .field("value", &"<redacted>")
            .field("created_at_ms", &self.created_at_ms)
            .field("updated_at_ms", &self.updated_at_ms)
            .finish()
    }
}

/// What the list screen gets: everything except the protected value.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretSummary {
    pub id: String,
    pub title: String,
    pub username: String,
    pub url: String,
    pub notes: String,
    pub tags: Vec<String>,
    pub value_length: usize,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Clone, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
pub struct SecretInput {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub value: String,
}

impl std::fmt::Debug for SecretInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretInput")
            .field("id", &self.id)
            .field("title", &"<redacted>")
            .field("username", &"<redacted>")
            .field("url", &"<redacted>")
            .field("notes", &"<redacted>")
            .field("tags_len", &self.tags.len())
            .field("value", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
pub struct MediaRecord {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub category: String,
    pub mime: String,
    pub size: u64,
    pub content_hash: String,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    #[serde(default)]
    pub has_thumb: bool,
    #[serde(default)]
    pub width: u32,
    #[serde(default)]
    pub height: u32,
    #[serde(default)]
    pub duration_ms: u64,
    #[serde(default)]
    pub stripped: bool,
    #[serde(default)]
    pub removed: Vec<String>,
    #[serde(default)]
    pub orientation: u16,
}

impl MediaRecord {
    /// A record with every optional field empty.
    pub fn basic(
        id: String,
        name: String,
        kind: crate::media_sanitize::MediaKind,
        size: u64,
        content_hash: String,
        now: i64,
    ) -> Self {
        MediaRecord {
            id,
            name,
            kind: format!("{kind:?}").to_lowercase(),
            category: kind.category().into(),
            mime: kind.mime().into(),
            size,
            content_hash,
            created_at_ms: now,
            updated_at_ms: now,
            has_thumb: false,
            width: 0,
            height: 0,
            duration_ms: 0,
            stripped: false,
            removed: Vec::new(),
            orientation: 0,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ArchiveRecord {
    pub id: String,
    pub label: String,
    pub imported_at_ms: i64,
    pub entries: u64,
    pub verified: bool,
    pub summary: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct VaultSettings {
    /// "24h" | "7d" | "manual"
    pub resume_ttl: String,
    pub auto_mute: bool,
    pub software_decode: bool,
    pub strip_jpeg: bool,
    pub strip_png: bool,
    pub strip_video: bool,
    pub keep_orientation: bool,
    pub clipboard_warned: bool,
}

impl Default for VaultSettings {
    fn default() -> Self {
        VaultSettings {
            resume_ttl: "7d".into(),
            auto_mute: true,
            software_decode: false,
            strip_jpeg: true,
            strip_png: true,
            strip_video: true,
            keep_orientation: true,
            clipboard_warned: false,
        }
    }
}

impl VaultSettings {
    pub fn resume_ttl_ms(&self) -> Option<i64> {
        match self.resume_ttl.as_str() {
            "24h" => Some(24 * 3600 * 1000),
            "manual" => None,
            _ => Some(7 * 24 * 3600 * 1000),
        }
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultIndex {
    #[serde(default)]
    pub version: u32,
    #[serde(default)]
    pub secrets: Vec<SecretRecord>,
    #[serde(default)]
    pub media: Vec<MediaRecord>,
    #[serde(default)]
    pub archives: Vec<ArchiveRecord>,
    #[serde(default)]
    pub settings: VaultSettings,
    #[serde(default)]
    pub block_salt: String,
    #[serde(default)]
    pub block_hashes: Vec<String>,
}

impl std::fmt::Debug for VaultIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultIndex")
            .field("version", &self.version)
            .field("secrets_count", &self.secrets.len())
            .field("media_count", &self.media.len())
            .field("archives_count", &self.archives.len())
            .field("settings", &self.settings)
            .field("block_salt", &"<redacted>")
            .field("block_hashes_count", &self.block_hashes.len())
            .finish()
    }
}

impl Drop for VaultIndex {
    fn drop(&mut self) {
        self.secrets.clear();
        self.media.clear();
        self.block_salt.zeroize();
        self.block_hashes.zeroize();
    }
}

/// Chained content hash over 256 KiB chunks:
/// `H0 = SHA-256(label)`, `Hi = SHA-256(Hi-1 || SHA-256(chunk i))`, result
/// `SHA-256(Hn || u64 length)`. Resumable at chunk boundaries (only `Hi` is stored).
#[derive(Clone)]
pub struct ContentHasher {
    chain: [u8; 32],
    cur: Sha256,
    cur_len: usize,
    total: u64,
}

impl Default for ContentHasher {
    fn default() -> Self {
        Self::new()
    }
}

impl ContentHasher {
    pub fn new() -> Self {
        ContentHasher {
            chain: Sha256::digest(b"BPASS26/content/v1").into(),
            cur: Sha256::new(),
            cur_len: 0,
            total: 0,
        }
    }

    pub fn resume(chain: [u8; 32], total: u64) -> Self {
        ContentHasher {
            chain,
            cur: Sha256::new(),
            cur_len: 0,
            total,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let take = (CHUNK - self.cur_len).min(data.len());
            self.cur.update(&data[..take]);
            self.cur_len += take;
            self.total = self.total.saturating_add(take as u64);
            data = &data[take..];
            if self.cur_len == CHUNK {
                self.fold();
            }
        }
    }

    fn fold(&mut self) {
        let digest = std::mem::take(&mut self.cur).finalize();
        let mut h = Sha256::new();
        h.update(self.chain);
        h.update(digest);
        self.chain = h.finalize().into();
        self.cur_len = 0;
    }

    /// State at the last chunk boundary (valid when `total % CHUNK == 0`).
    pub fn boundary_state(&self) -> ([u8; 32], u64) {
        (self.chain, self.total - self.cur_len as u64)
    }

    pub fn finish(mut self) -> String {
        if self.cur_len > 0 {
            self.fold();
        }
        let mut h = Sha256::new();
        h.update(self.chain);
        h.update(self.total.to_be_bytes());
        hex(&h.finalize())
    }

    pub fn of(data: &[u8]) -> String {
        let mut h = ContentHasher::new();
        h.update(data);
        h.finish()
    }
}

/// Title without a restore suffix「（復元 …）」, so a restored copy still matches its source.
fn base_title(title: &str) -> &str {
    match title.rfind("（復元") {
        Some(i) if title.ends_with('）') => &title[..i],
        _ => title,
    }
}

pub fn secret_content_hash(s: &SecretRecord) -> String {
    let mut h = Sha256::new();
    let title = base_title(&s.title).to_string();
    for part in [&title, &s.username, &s.url, &s.notes, &s.value] {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part.as_bytes());
    }
    for t in &s.tags {
        h.update((t.len() as u64).to_be_bytes());
        h.update(t.as_bytes());
    }
    hex(&h.finalize())
}

pub fn validate_secret_value(value: &str) -> Result<()> {
    if value.is_empty() {
        return Err(PassError::InvalidInput("保護する文字列が空です".into()));
    }
    if value.chars().count() > MAX_SECRET_CHARS {
        return Err(PassError::InvalidInput(format!(
            "保護する文字列は{MAX_SECRET_CHARS}文字以内です"
        )));
    }
    if value.contains('\n') || value.contains('\r') {
        return Err(PassError::InvalidInput(
            "保護する文字列に改行は使えません".into(),
        ));
    }
    Ok(())
}

const MAX_INDEX_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_THUMB_BYTES: u64 = 16 * 1024 * 1024;
pub(crate) const MAX_SECRETS: usize = 50_000;

pub(crate) fn validate_secret_fields(
    title: &str,
    username: &str,
    url: &str,
    notes: &str,
    tags: &[String],
    value: &str,
) -> Result<()> {
    validate_secret_value(value)?;
    if title.len() > 512
        || username.len() > 512
        || url.len() > 2048
        || notes.len() > 65_536
        || tags.len() > 64
        || tags.iter().any(|t| t.len() > 128)
    {
        return Err(PassError::InvalidInput(
            "シークレット項目が上限サイズを超えています".into(),
        ));
    }
    Ok(())
}

fn validate_secret_input(input: &SecretInput) -> Result<()> {
    validate_secret_fields(
        &input.title,
        &input.username,
        &input.url,
        &input.notes,
        &input.tags,
        &input.value,
    )
}

pub(crate) fn read_bounded_file(path: &Path, limit: u64, what: &str) -> Result<Vec<u8>> {
    let mut f = crate::util::open_regular_readonly(path)?;
    let meta_len = f.metadata()?.len();
    if meta_len > limit {
        return Err(PassError::Format(format!("{what} exceeds size limit")));
    }
    let mut out = Vec::new();
    let cap = usize::try_from(meta_len)
        .map_err(|_| PassError::Format(format!("{what} exceeds size limit")))?;
    out.try_reserve_exact(cap)
        .map_err(|_| PassError::Format(format!("{what} allocation failed")))?;
    let mut limited = f.by_ref().take(limit.saturating_add(1));
    limited.read_to_end(&mut out)?;
    if out.len() as u64 > limit {
        return Err(PassError::Format(format!("{what} exceeds size limit")));
    }
    Ok(out)
}

pub struct Session {
    pub dir: PathBuf,
    pub header: VaultHeader,
    root_dek: SecureBuf,
    pub index: VaultIndex,
    pub unlocked_via_recovery: bool,
}

impl Drop for Session {
    fn drop(&mut self) {
        // Records zeroize themselves; clear the vectors explicitly so nothing lingers.
        self.index.secrets.clear();
        self.index.media.clear();
        self.index.block_hashes.zeroize();
        self.index.block_salt.zeroize();
    }
}

impl Session {
    /// Opens the index of an unlocked vault.
    pub fn open(
        dir: &Path,
        header: VaultHeader,
        root_dek: SecureBuf,
        via_recovery: bool,
    ) -> Result<Session> {
        let path = dir.join(INDEX_FILE);
        let bytes = read_bounded_file(&path, MAX_INDEX_FILE_BYTES, "secrets.vdb")
            .map_err(|_| PassError::Tampered("secrets.vdb is missing or oversized".into()))?;
        let plain = container::open_bytes(root_dek.as_slice(), &bytes, Some(header.vault_id))?;
        let index: VaultIndex = serde_json::from_slice(&plain)
            .map_err(|_| PassError::Tampered("secrets.vdb content".into()))?;
        if index.version != 1 {
            return Err(PassError::Unsupported(format!(
                "secrets.vdb version {}",
                index.version
            )));
        }
        Ok(Session {
            dir: dir.to_path_buf(),
            header,
            root_dek,
            index,
            unlocked_via_recovery: via_recovery,
        })
    }

    /// Fresh vault: empty index written immediately.
    pub fn create(
        dir: &Path,
        header: VaultHeader,
        root_dek: SecureBuf,
        block: Option<&BlockList>,
    ) -> Result<Session> {
        fs::create_dir_all(dir.join(BLOBS_DIR))?;
        let mut index = VaultIndex::default();
        index.version = 1;
        match block {
            Some(b) => {
                index.block_salt = hex(&b.salt);
                index.block_hashes = b.hex_hashes();
            }
            None => {
                let salt: [u8; 32] = crate::secure::random_array()?;
                index.block_salt = hex(&salt);
            }
        }
        let s = Session {
            dir: dir.to_path_buf(),
            header,
            root_dek,
            index,
            unlocked_via_recovery: false,
        };
        s.save_index()?;
        Ok(s)
    }

    pub fn root_dek(&self) -> &SecureBuf {
        &self.root_dek
    }

    pub fn vault_id(&self) -> [u8; 16] {
        self.header.vault_id
    }

    pub fn save_index(&self) -> Result<()> {
        let plain = Zeroizing::new(
            serde_json::to_vec(&self.index).map_err(|_| PassError::Crypto("index serialize"))?,
        );
        let sealed = container::seal_bytes(self.root_dek.as_slice(), self.header.vault_id, &plain)?;
        atomic_write(&self.dir.join(INDEX_FILE), &sealed)
    }

    pub fn block_list(&self) -> Option<BlockList> {
        BlockList::from_hex(&self.index.block_salt, &self.index.block_hashes).ok()
    }

    pub fn set_block_list(&mut self, list: &BlockList) -> Result<()> {
        let prev_salt = std::mem::replace(&mut self.index.block_salt, hex(&list.salt));
        let prev_hashes = std::mem::replace(&mut self.index.block_hashes, list.hex_hashes());
        if let Err(e) = self.save_index() {
            self.index.block_salt = prev_salt;
            self.index.block_hashes = prev_hashes;
            return Err(e);
        }
        let mut prev_salt = prev_salt;
        let mut prev_hashes = prev_hashes;
        prev_salt.zeroize();
        prev_hashes.zeroize();
        Ok(())
    }

    // --- paths ------------------------------------------------------------------------

    pub fn blobs_dir(&self) -> PathBuf {
        self.dir.join(BLOBS_DIR)
    }

    pub fn blob_path(&self, id: &str) -> Result<PathBuf> {
        check_id(id)?;
        Ok(self.blobs_dir().join(format!("{id}.vp26")))
    }

    pub fn thumb_path(&self, id: &str) -> Result<PathBuf> {
        check_id(id)?;
        Ok(self.blobs_dir().join(format!("{id}.thumb.vp26")))
    }

    pub fn resume_path(&self, id: &str) -> Result<PathBuf> {
        check_id(id)?;
        Ok(self.blobs_dir().join(format!("{id}.vp26.resume")))
    }

    // --- password entries -------------------------------------------------------------

    pub fn list_secrets(&self) -> Vec<SecretSummary> {
        self.index
            .secrets
            .iter()
            .map(|s| SecretSummary {
                id: s.id.clone(),
                title: s.title.clone(),
                username: s.username.clone(),
                url: s.url.clone(),
                notes: s.notes.clone(),
                tags: s.tags.clone(),
                value_length: s.value.chars().count(),
                created_at_ms: s.created_at_ms,
                updated_at_ms: s.updated_at_ms,
            })
            .collect()
    }

    pub fn reveal_secret(&self, id: &str) -> Result<Zeroizing<String>> {
        self.index
            .secrets
            .iter()
            .find(|s| s.id == id)
            .map(|s| Zeroizing::new(s.value.clone()))
            .ok_or_else(|| PassError::NotFound("secret".into()))
    }

    pub fn upsert_secret(&mut self, input: &SecretInput) -> Result<String> {
        validate_secret_input(input)?;
        let now = now_ms();
        let title = if input.title.trim().is_empty() {
            "無題".to_string()
        } else {
            input.title.clone()
        };
        match &input.id {
            Some(id) if !id.is_empty() => {
                check_id(id)?;
                let pos = self
                    .index
                    .secrets
                    .iter()
                    .position(|s| &s.id == id)
                    .ok_or_else(|| PassError::NotFound("secret".into()))?;
                let created_at_ms = self.index.secrets[pos].created_at_ms;
                let replacement = SecretRecord {
                    id: id.clone(),
                    title,
                    username: input.username.clone(),
                    url: input.url.clone(),
                    notes: input.notes.clone(),
                    tags: input.tags.clone(),
                    value: input.value.clone(),
                    created_at_ms,
                    updated_at_ms: now,
                };
                let prev = std::mem::replace(&mut self.index.secrets[pos], replacement);
                if let Err(e) = self.save_index() {
                    self.index.secrets[pos] = prev;
                    return Err(e);
                }
                drop(prev);
                Ok(id.clone())
            }
            _ => {
                if self.index.secrets.len() >= MAX_SECRETS {
                    return Err(PassError::InvalidInput(
                        "シークレットの登録件数上限に達しています".into(),
                    ));
                }
                let id = new_id()?;
                self.index.secrets.push(SecretRecord {
                    id: id.clone(),
                    title,
                    username: input.username.clone(),
                    url: input.url.clone(),
                    notes: input.notes.clone(),
                    tags: input.tags.clone(),
                    value: input.value.clone(),
                    created_at_ms: now,
                    updated_at_ms: now,
                });
                if let Err(e) = self.save_index() {
                    self.index.secrets.pop();
                    return Err(e);
                }
                Ok(id)
            }
        }
    }

    pub fn delete_secret(&mut self, id: &str) -> Result<()> {
        let Some(pos) = self.index.secrets.iter().position(|s| s.id == id) else {
            return Err(PassError::NotFound("secret".into()));
        };
        let removed = self.index.secrets.remove(pos);
        if let Err(e) = self.save_index() {
            self.index.secrets.insert(pos, removed);
            return Err(e);
        }
        Ok(())
    }

    /// Bulk import (TXT / JSON dry run already reviewed by the user). Invalid rows are
    /// counted and skipped. Returns (imported, skipped).
    pub fn import_secrets(&mut self, inputs: &[SecretInput]) -> Result<(usize, usize)> {
        let now = now_ms();
        let prev_len = self.index.secrets.len();
        let mut staged: Vec<SecretRecord> = Vec::new();
        let mut skipped = 0;
        for input in inputs {
            if validate_secret_input(input).is_err()
                || prev_len.saturating_add(staged.len()) >= MAX_SECRETS
            {
                skipped += 1;
                continue;
            }
            staged.push(SecretRecord {
                id: new_id()?,
                title: if input.title.trim().is_empty() {
                    "取り込み".into()
                } else {
                    input.title.clone()
                },
                username: input.username.clone(),
                url: input.url.clone(),
                notes: input.notes.clone(),
                tags: input.tags.clone(),
                value: input.value.clone(),
                created_at_ms: now,
                updated_at_ms: now,
            });
        }
        let ok = staged.len();
        if ok == 0 {
            return Ok((0, skipped));
        }
        self.index.secrets.extend(staged);
        if let Err(e) = self.save_index() {
            self.index.secrets.truncate(prev_len);
            return Err(e);
        }
        Ok((ok, skipped))
    }

    // --- media ------------------------------------------------------------------------

    pub fn media(&self, id: &str) -> Result<&MediaRecord> {
        self.index
            .media
            .iter()
            .find(|m| m.id == id)
            .ok_or_else(|| PassError::NotFound("media".into()))
    }

    pub fn open_blob(&self, id: &str) -> Result<ContainerReader<fs::File>> {
        let rec = self.media(id)?;
        let f = crate::util::open_regular_readonly(&self.blob_path(&rec.id)?)?;
        let reader = ContainerReader::open(f, self.root_dek.as_slice())?;
        let expected = check_id(id)?;
        if reader.header().item_uuid != expected {
            return Err(PassError::Tampered("blob belongs to another item".into()));
        }
        Ok(reader)
    }

    /// Whole plaintext of a (small) item, for the image viewer and the text editor.
    pub fn read_media(&self, id: &str) -> Result<Zeroizing<Vec<u8>>> {
        let mut reader = self.open_blob(id)?;
        if reader.plaintext_len() > MAX_INLINE_BYTES {
            return Err(PassError::InvalidInput(
                "大きすぎるため画面に表示できません（書き出しを使ってください）".into(),
            ));
        }
        let plain_len = usize::try_from(reader.plaintext_len())
            .map_err(|_| PassError::InvalidInput("media size overflow".into()))?;
        let mut raw = Vec::new();
        raw.try_reserve_exact(plain_len)
            .map_err(|_| PassError::InvalidInput("media allocation failed".into()))?;
        let mut out = Zeroizing::new(raw);
        reader.for_each_chunk(|c| {
            out.extend_from_slice(c);
            Ok(())
        })?;
        Ok(out)
    }

    pub fn read_thumb(&self, id: &str) -> Result<Zeroizing<Vec<u8>>> {
        let rec = self.media(id)?;
        if !rec.has_thumb {
            return Err(PassError::NotFound("thumbnail".into()));
        }
        let bytes = read_bounded_file(&self.thumb_path(id)?, MAX_THUMB_BYTES, "thumbnail")?;
        let thumb_uuid = thumb_uuid(&check_id(id)?);
        container::open_bytes(self.root_dek.as_slice(), &bytes, Some(thumb_uuid))
    }

    pub fn write_thumb(&self, id: &str, jpeg: &[u8]) -> Result<()> {
        if jpeg.len() as u64 > MAX_THUMB_BYTES {
            return Err(PassError::InvalidInput(
                "thumbnail exceeds size limit".into(),
            ));
        }
        let sealed =
            container::seal_bytes(self.root_dek.as_slice(), thumb_uuid(&check_id(id)?), jpeg)?;
        atomic_write(&self.thumb_path(id)?, &sealed)
    }

    /// Encrypts in-memory content as a new item (text notes, over-long import lines).
    pub fn add_inline_item(
        &mut self,
        name: &str,
        kind: crate::media_sanitize::MediaKind,
        data: &[u8],
    ) -> Result<String> {
        if data.len() as u64 > MAX_INLINE_BYTES {
            return Err(PassError::InvalidInput(
                "サイズが大きすぎます（128 MiB 上限）".into(),
            ));
        }
        if kind == crate::media_sanitize::MediaKind::Text {
            std::str::from_utf8(data)
                .map_err(|_| PassError::InvalidInput("UTF-8 ではありません".into()))?;
        }
        let id = new_id()?;
        let raw_id = check_id(&id)?;
        let path = self.blob_path(&id)?;
        let sealed = container::seal_bytes(self.root_dek.as_slice(), raw_id, data)?;
        atomic_write(&path, &sealed)?;
        let now = now_ms();
        self.index.media.push(MediaRecord::basic(
            id.clone(),
            sanitize_name(name),
            kind,
            data.len() as u64,
            ContentHasher::of(data),
            now,
        ));
        if let Err(e) = self.save_index() {
            self.index.media.pop();
            let _ = fs::remove_file(&path);
            return Err(e);
        }
        Ok(id)
    }

    /// Re-encrypts edited text in place (fresh file salt: no key / nonce reuse), keeping
    /// the previous encrypted blob until `secrets.vdb` commits so index and blob never diverge.
    pub fn save_text(&mut self, id: &str, text: &[u8]) -> Result<()> {
        if text.len() as u64 > MAX_INLINE_BYTES {
            return Err(PassError::InvalidInput(
                "テキストが大きすぎます（128 MiB 上限）".into(),
            ));
        }
        std::str::from_utf8(text)
            .map_err(|_| PassError::InvalidInput("UTF-8 ではありません".into()))?;
        let rec = self.media(id)?;
        if rec.category != "text" {
            return Err(PassError::InvalidInput(
                "テキスト以外は編集できません".into(),
            ));
        }
        let blob_path = self.blob_path(id)?;
        let blobs_dir = self.blobs_dir();
        let sealed = container::seal_bytes(self.root_dek.as_slice(), check_id(id)?, text)?;
        let suffix = new_id()?;
        let staged_path = blobs_dir.join(format!("{id}.vp26.stage.{suffix}"));
        let backup_path = blobs_dir.join(format!("{id}.vp26.bak.{suffix}"));
        atomic_write(&staged_path, &sealed)?;
        let had_old = blob_path.exists();
        if had_old {
            if let Err(e) = fs::rename(&blob_path, &backup_path) {
                let _ = fs::remove_file(&staged_path);
                return Err(e.into());
            }
        }
        if let Err(e) = fs::rename(&staged_path, &blob_path) {
            if had_old {
                let _ = fs::rename(&backup_path, &blob_path);
            }
            let _ = fs::remove_file(&staged_path);
            return Err(e.into());
        }
        crate::util::sync_dir(&blobs_dir);
        let hash = ContentHasher::of(text);
        let prev = self
            .index
            .media
            .iter()
            .find(|m| m.id == id)
            .map(|r| (r.size, r.content_hash.clone(), r.updated_at_ms));
        if let Some(r) = self.index.media.iter_mut().find(|m| m.id == id) {
            r.size = text.len() as u64;
            r.content_hash = hash;
            r.updated_at_ms = now_ms();
        }
        if let Err(e) = self.save_index() {
            if had_old {
                let _ = fs::rename(&backup_path, &blob_path);
                crate::util::sync_dir(&blobs_dir);
            }
            if let (Some((sz, ch, ts)), Some(r)) =
                (prev, self.index.media.iter_mut().find(|m| m.id == id))
            {
                r.size = sz;
                r.content_hash = ch;
                r.updated_at_ms = ts;
            }
            return Err(e);
        }
        if had_old {
            let _ = fs::remove_file(&backup_path);
            crate::util::sync_dir(&blobs_dir);
        }
        Ok(())
    }

    pub fn rename_media(&mut self, id: &str, name: &str) -> Result<()> {
        let Some(pos) = self.index.media.iter().position(|m| m.id == id) else {
            return Err(PassError::NotFound("media".into()));
        };
        let prev_name = std::mem::replace(&mut self.index.media[pos].name, sanitize_name(name));
        let prev_ts = std::mem::replace(&mut self.index.media[pos].updated_at_ms, now_ms());
        if let Err(e) = self.save_index() {
            self.index.media[pos].name = prev_name;
            self.index.media[pos].updated_at_ms = prev_ts;
            return Err(e);
        }
        Ok(())
    }

    pub fn delete_media(&mut self, id: &str) -> Result<()> {
        let blob = self.blob_path(id)?;
        let thumb = self.thumb_path(id)?;
        let resume = self.resume_path(id)?;
        let Some(pos) = self.index.media.iter().position(|m| m.id == id) else {
            return Err(PassError::NotFound("media".into()));
        };
        let removed = self.index.media.remove(pos);
        if let Err(e) = self.save_index() {
            self.index.media.insert(pos, removed);
            return Err(e);
        }
        let _ = fs::remove_file(blob);
        let _ = fs::remove_file(thumb);
        let _ = fs::remove_file(resume);
        crate::util::sync_dir(&self.blobs_dir());
        Ok(())
    }

    /// Decrypted export into a folder chosen in the PASS file browser. Never overwrites:
    /// `name (1).ext`, `name (2).ext`... are tried with `create_new`.
    pub fn export_media(&self, id: &str, dest_dir: &Path) -> Result<PathBuf> {
        let rec = self.media(id)?;
        let mut reader = self.open_blob(id)?;
        let safe_name = sanitize_name(&rec.name);
        let (stem, ext) = split_name(&safe_name);
        fs::create_dir_all(dest_dir)?;
        let mut n = 0u32;
        let (mut file, path) = loop {
            let candidate = if n == 0 {
                format!("{stem}{ext}")
            } else {
                format!("{stem} ({n}){ext}")
            };
            if candidate.contains('/')
                || candidate.contains('\\')
                || candidate == ".."
                || candidate == "."
            {
                return Err(PassError::InvalidInput("unsafe export filename".into()));
            }
            let path = dest_dir.join(&candidate);
            if path.parent() != Some(dest_dir) {
                return Err(PassError::InvalidInput(
                    "export path escaped directory".into(),
                ));
            }
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            match opts.open(&path) {
                Ok(f) => break (f, path),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && n < 10_000 => n += 1,
                Err(e) => return Err(e.into()),
            }
        };
        let res = reader.for_each_chunk(|c| {
            use std::io::Write;
            file.write_all(c)?;
            Ok(())
        });
        match res.and_then(|_| file.sync_all().map_err(PassError::from)) {
            Ok(()) => {
                crate::util::sync_dir(dest_dir);
                Ok(path)
            }
            Err(e) => {
                drop(file);
                crate::util::shred_file(&path);
                crate::util::sync_dir(dest_dir);
                Err(e)
            }
        }
    }

    pub fn settings_mut(&mut self) -> &mut VaultSettings {
        &mut self.index.settings
    }
}

pub fn thumb_uuid(item: &[u8; 16]) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update(b"BPASS26/thumb/v1");
    h.update(item);
    let d = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}

/// Display name without path separators, control characters, or FAT/Android-illegal chars.
pub fn sanitize_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let cleaned: String = base
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(
                    c,
                    '<' | '>' | ':' | '"' | '|' | '?' | '*' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
                )
        })
        .collect();
    let cleaned = cleaned.trim_matches(|c: char| c.is_whitespace() || c == '.');
    if cleaned.is_empty() {
        "untitled".into()
    } else {
        cleaned.chars().take(200).collect()
    }
}

pub fn split_name(name: &str) -> (String, String) {
    let n = sanitize_name(name);
    match n.rfind('.') {
        Some(i) if i > 0 && n.len() - i >= 2 && n.len() - i <= 10 => {
            (n[..i].to_string(), n[i..].to_string())
        }
        _ => (n, String::new()),
    }
}

/// Reads `len` bytes at `offset` of a plain file and hashes them (resume fingerprints).
pub fn sha256_range(path: &Path, offset: u64, len: u64) -> Result<[u8; 32]> {
    let mut f = crate::util::open_regular_readonly(path)?;
    f.seek(SeekFrom::Start(offset))?;
    let mut h = Sha256::new();
    let mut left = len;
    let mut buf = Zeroizing::new(vec![0u8; 64 * 1024]);
    while left > 0 {
        let want = left.min(buf.len() as u64) as usize;
        let n = match f.read(&mut buf[..want]) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        left -= n as u64;
    }
    Ok(h.finalize().into())
}

/// Convenience for tests and inline items: seals `data` as a blob for `id` atomically.
pub fn write_blob(root_dek: &[u8], path: &Path, id: [u8; 16], data: &[u8]) -> Result<()> {
    let file_name = path
        .file_name()
        .ok_or_else(|| PassError::InvalidInput("blob path without file name".into()))?;
    let dir = path
        .parent()
        .ok_or_else(|| PassError::InvalidInput("blob path without parent".into()))?;
    if !dir.as_os_str().is_empty() {
        fs::create_dir_all(dir)?;
    }
    let suffix = new_id()?;
    let mut tmp_name = file_name.to_os_string();
    tmp_name.push(format!(".{suffix}.tmp"));
    let tmp = path.with_file_name(tmp_name);
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let write_res = (|| -> Result<()> {
        let f = opts.open(&tmp)?;
        let mut w = ContainerWriter::create(f, root_dek, id)?;
        w.write(data)?;
        let (f, _) = w.finish()?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        crate::util::shred_file(&tmp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp, path) {
        crate::util::shred_file(&tmp);
        return Err(e.into());
    }
    crate::util::sync_dir(dir);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_hasher_chunking_and_resume() {
        let data: Vec<u8> = (0..(3 * CHUNK + 1234)).map(|i| (i % 251) as u8).collect();
        let whole = ContentHasher::of(&data);
        let mut a = ContentHasher::new();
        a.update(&data[..CHUNK + 10]);
        a.update(&data[CHUNK + 10..]);
        assert_eq!(a.finish(), whole);
        // Resume at a chunk boundary from the stored chain value.
        let mut b = ContentHasher::new();
        b.update(&data[..2 * CHUNK]);
        let (chain, total) = b.boundary_state();
        assert_eq!(total, 2 * CHUNK as u64);
        let mut c = ContentHasher::resume(chain, total);
        c.update(&data[2 * CHUNK..]);
        assert_eq!(c.finish(), whole);
        assert_ne!(ContentHasher::of(b"a"), ContentHasher::of(b"b"));
    }

    #[test]
    fn secret_value_rules() {
        assert!(validate_secret_value("p@ss 日本語 OK").is_ok());
        assert!(validate_secret_value(&"あ".repeat(100)).is_ok());
        assert!(validate_secret_value(&"あ".repeat(101)).is_err());
        assert!(validate_secret_value("line1\nline2").is_err());
        assert!(validate_secret_value("").is_err());
    }

    #[test]
    fn names_are_sanitized() {
        assert_eq!(sanitize_name("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_name("..hidden"), "hidden");
        assert_eq!(
            split_name("photo.final.JPG"),
            ("photo.final".into(), ".JPG".into())
        );
        assert_eq!(split_name("README"), ("README".into(), "".into()));
        assert_eq!(sanitize_name("a\u{0}b"), "ab");
        assert_eq!(sanitize_name("foo:bar*baz?.txt."), "foobarbaz.txt");
        assert_eq!(sanitize_name("safe\u{202e}gpj.exe"), "safegpj.exe");
        assert_eq!(split_name("a."), ("a".into(), "".into()));
    }
}
