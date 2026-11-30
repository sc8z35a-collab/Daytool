use super::*;
use crate::crypto::container::ContainerReader;

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "pass_core_job_{name}_{}",
        crate::util::new_id().unwrap()
    ));
    fs::create_dir_all(&d).unwrap();
    d
}

/// ftyp | moov(udta with a GPS atom) | mdat(payload): valid for the box parser.
fn synthetic_mp4(payload_len: usize) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&24u32.to_be_bytes());
    v.extend_from_slice(b"ftypisom\0\0\0\0isommp41");
    let gps = b"\xa9xyz+35.6895+139.6917/";
    let udta_len = 8 + 8 + gps.len();
    let moov_len = 8 + udta_len;
    v.extend_from_slice(&(moov_len as u32).to_be_bytes());
    v.extend_from_slice(b"moov");
    v.extend_from_slice(&(udta_len as u32).to_be_bytes());
    v.extend_from_slice(b"udta");
    v.extend_from_slice(&((8 + gps.len()) as u32).to_be_bytes());
    v.extend_from_slice(b"\xa9xyz");
    v.extend_from_slice(gps);
    v.extend_from_slice(&((8 + payload_len) as u32).to_be_bytes());
    v.extend_from_slice(b"mdat");
    v.extend((0..payload_len).map(|i| (i * 7 % 251) as u8));
    v
}

fn dek() -> SecureBuf {
    SecureBuf::from_slice(&[0x42u8; 64])
}

fn decrypt(path: &Path) -> Vec<u8> {
    let mut r = ContainerReader::open(File::open(path).unwrap(), dek().as_slice()).unwrap();
    let mut out = Vec::new();
    r.for_each_chunk(|c| {
        out.extend_from_slice(c);
        Ok(())
    })
    .unwrap();
    out
}

fn request<'a>(path: &'a Path, name: &'a str) -> ImportRequest<'a> {
    ImportRequest {
        source_path: path,
        display_name: name,
        strip: true,
        keep_orientation: true,
        width: 0,
        height: 0,
        duration_ms: 0,
    }
}

#[test]
fn import_strips_and_encrypts_video() {
    let dir = tmpdir("plain");
    let src = dir.join("in.mp4");
    let data = synthetic_mp4(3 * CHUNK + 999);
    fs::write(&src, &data).unwrap();
    let id = crate::util::new_id().unwrap();
    let work = prepare_new(&dir, &dek(), &request(&src, "in.mp4"), &id).unwrap();
    let shared = JobShared::new("j1".into(), id.clone(), 0);
    let out = run(work, &shared).unwrap();
    assert_eq!(out.status, "done");
    assert!(out.report.removed.iter().any(|r| r.kind.contains("udta")));
    let plain = decrypt(&dir.join(format!("{id}.vp26")));
    assert_eq!(plain.len(), data.len());
    assert!(!plain.windows(7).any(|w| w == b"35.6895"));
    assert_eq!(out.content_hash, ContentHasher::of(&plain));
    assert!(!dir.join(format!("{id}.vp26.resume")).exists());
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn interrupted_video_resumes_bit_exact() {
    let dir = tmpdir("resume");
    let src = dir.join("big.mp4");
    let data = synthetic_mp4(9 * CHUNK + 12345);
    fs::write(&src, &data).unwrap();

    // Reference: uninterrupted import of the same file.
    let ref_id = crate::util::new_id().unwrap();
    let ref_out = run(
        prepare_new(&dir, &dek(), &request(&src, "big.mp4"), &ref_id).unwrap(),
        &JobShared::new("r".into(), ref_id.clone(), 0),
    )
    .unwrap();
    let reference = decrypt(&dir.join(format!("{ref_id}.vp26")));

    let id = crate::util::new_id().unwrap();
    let shared = JobShared::new("j2".into(), id.clone(), 0);
    shared
        .cancel_after_bytes
        .store((4 * CHUNK + 100) as u64, Ordering::Relaxed);
    let out = run(
        prepare_new(&dir, &dek(), &request(&src, "big.mp4"), &id).unwrap(),
        &shared,
    )
    .unwrap();
    assert_eq!(out.status, "interrupted");
    let ckp = unhex(out.checkpoint_hex.as_deref().unwrap()).unwrap();
    let partial = dir.join(format!("{id}.vp26.resume"));
    // Only completed records are on disk: no plaintext tail, no final record.
    let meta = open_meta(&meta_root(&dek()), &ckp).unwrap();
    assert_eq!(meta.completed_chunks, 4);
    assert_eq!(
        fs::metadata(&partial).unwrap().len(),
        HEADER_LEN + 4 * FULL_REC
    );
    assert!(!fs::read(&partial)
        .unwrap()
        .windows(16)
        .any(|w| w == &data[4 * CHUNK..4 * CHUNK + 16]));

    // Wrong key cannot read the checkpoint.
    assert!(open_meta(&meta_root(&SecureBuf::from_slice(&[1u8; 64])), &ckp).is_err());

    let resumed = prepare_resume(&dir, &dek(), meta).unwrap();
    let shared2 = JobShared::new("j3".into(), id.clone(), 0);
    let out2 = run(resumed, &shared2).unwrap();
    assert_eq!(out2.status, "done");
    let plain = decrypt(&dir.join(format!("{id}.vp26")));
    assert_eq!(plain, reference, "bit-exact with an uninterrupted import");
    assert_eq!(out2.content_hash, ref_out.content_hash);
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn text_resume_re_reads_the_stream() {
    let dir = tmpdir("text");
    let src = dir.join("note.md");
    let text = "# メモ\n日本語のテキスト✓ 1234\n".repeat(60_000);
    fs::write(&src, text.as_bytes()).unwrap();
    let id = crate::util::new_id().unwrap();
    let shared = JobShared::new("t1".into(), id.clone(), 0);
    shared
        .cancel_after_bytes
        .store((2 * CHUNK + 5) as u64, Ordering::Relaxed);
    let out = run(
        prepare_new(&dir, &dek(), &request(&src, "note.md"), &id).unwrap(),
        &shared,
    )
    .unwrap();
    assert_eq!(out.status, "interrupted");
    let meta = open_meta(
        &meta_root(&dek()),
        &unhex(out.checkpoint_hex.as_deref().unwrap()).unwrap(),
    )
    .unwrap();
    let out2 = run(
        prepare_resume(&dir, &dek(), meta).unwrap(),
        &JobShared::new("t2".into(), id.clone(), 0),
    )
    .unwrap();
    assert_eq!(out2.status, "done");
    assert_eq!(decrypt(&dir.join(format!("{id}.vp26"))), text.as_bytes());
    assert_eq!(out2.content_hash, ContentHasher::of(text.as_bytes()));
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn modified_or_missing_source_refuses_resume() {
    let dir = tmpdir("modified");
    let src = dir.join("v.mp4");
    let mut data = synthetic_mp4(8 * CHUNK);
    fs::write(&src, &data).unwrap();
    let id = crate::util::new_id().unwrap();
    let shared = JobShared::new("m1".into(), id.clone(), 0);
    shared
        .cancel_after_bytes
        .store((3 * CHUNK) as u64, Ordering::Relaxed);
    let out = run(
        prepare_new(&dir, &dek(), &request(&src, "v.mp4"), &id).unwrap(),
        &shared,
    )
    .unwrap();
    let ckp = unhex(out.checkpoint_hex.as_deref().unwrap()).unwrap();

    // Same size, one byte changed inside the head sample, mtime restored.
    let mtime = fs::metadata(&src).unwrap().modified().unwrap();
    data[500] ^= 0xFF;
    fs::write(&src, &data).unwrap();
    let f = File::options().write(true).open(&src).unwrap();
    f.set_modified(mtime).unwrap();
    drop(f);
    let meta = open_meta(&meta_root(&dek()), &ckp).unwrap();
    assert!(matches!(
        verify_resume(&dir, &meta),
        Err(PassError::Tampered(_))
    ));

    fs::remove_file(&src).unwrap();
    assert!(verify_resume(&dir, &meta).is_err());
    assert!(discard_partial(&dir, &id).unwrap() > 0);
    assert!(!dir.join(format!("{id}.vp26.resume")).exists());
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn ttl_expiry_and_malformed_media() {
    let dir = tmpdir("ttl");
    let src = dir.join("v.mp4");
    fs::write(&src, synthetic_mp4(CHUNK)).unwrap();
    let id = crate::util::new_id().unwrap();
    let work = prepare_new(&dir, &dek(), &request(&src, "v.mp4"), &id).unwrap();
    let created = work.meta.created_at_ms;
    let info = resume_info(&dir, &work.meta, Some(7 * 24 * 3600 * 1000), created + 1000);
    assert!(!info.expired);
    let info = resume_info(
        &dir,
        &work.meta,
        Some(7 * 24 * 3600 * 1000),
        created + 8 * 24 * 3600 * 1000,
    );
    assert!(info.expired);
    assert!(!resume_info(&dir, &work.meta, None, created + 1_000_000_000_000).expired);
    drop(work);

    // A broken container is reported and leaves nothing behind.
    let bad = dir.join("bad.mp4");
    let mut b = synthetic_mp4(1000);
    let len = b.len();
    b[len - 1008..len - 1004].copy_from_slice(&0x7FFF_0000u32.to_be_bytes()); // mdat size too big
    fs::write(&bad, &b).unwrap();
    let id2 = crate::util::new_id().unwrap();
    let res = run(
        prepare_new(&dir, &dek(), &request(&bad, "bad.mp4"), &id2).unwrap(),
        &JobShared::new("b".into(), id2.clone(), 0),
    );
    assert!(matches!(res, Err(PassError::MalformedMedia(_))));
    assert!(!dir.join(format!("{id2}.vp26.resume")).exists());
    // Unknown type is refused before anything is written.
    let exe = dir.join("x.exe");
    fs::write(&exe, b"MZ\x90\x00").unwrap();
    let id3 = crate::util::new_id().unwrap();
    assert!(matches!(
        prepare_new(&dir, &dek(), &request(&exe, "x.exe"), &id3),
        Err(PassError::Unsupported(_))
    ));
    fs::remove_dir_all(&dir).ok();
}
