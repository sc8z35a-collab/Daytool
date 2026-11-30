use super::*;
use std::io::Cursor;

const JPEG_GPS: &[u8] = include_bytes!("../../tests/fixtures/media/photo_gps.jpg");
const JPEG_PROG: &[u8] = include_bytes!("../../tests/fixtures/media/photo_progressive.jpg");
const PNG_META: &[u8] = include_bytes!("../../tests/fixtures/media/image_meta.png");
const MP4_GPS: &[u8] = include_bytes!("../../tests/fixtures/media/video_gps.mp4");
const MOV_GPS: &[u8] = include_bytes!("../../tests/fixtures/media/video_gps.mov");

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn run_jpeg(input: &[u8]) -> (Vec<u8>, SanitizeReport) {
    let mut out = Vec::new();
    let mut report = SanitizeReport::default();
    let mut sink = |d: &[u8]| -> Result<()> {
        out.extend_from_slice(d);
        Ok(())
    };
    sanitize_jpeg(Cursor::new(input), &mut sink, &mut report, true).unwrap();
    (out, report)
}

fn decode_jpeg(data: &[u8]) -> Vec<u8> {
    jpeg_decoder::Decoder::new(Cursor::new(data))
        .decode()
        .unwrap()
}

#[test]
fn detects_kinds_by_magic() {
    assert_eq!(detect_kind(JPEG_GPS, "x.bin"), Some(MediaKind::Jpeg));
    assert_eq!(detect_kind(PNG_META, "x"), Some(MediaKind::Png));
    assert_eq!(detect_kind(MP4_GPS, "a.mp4"), Some(MediaKind::Mp4));
    assert_eq!(detect_kind(MOV_GPS, "a.mov"), Some(MediaKind::Mov));
    assert_eq!(detect_kind(b"hello", "notes.md"), Some(MediaKind::Text));
    assert_eq!(detect_kind(b"hello", "notes.exe"), None);
    // A renamed JPEG is still detected as JPEG; HEIF is refused.
    assert_eq!(detect_kind(JPEG_GPS, "fake.txt"), Some(MediaKind::Jpeg));
    let mut heif = vec![0, 0, 0, 24];
    heif.extend_from_slice(b"ftypheic");
    heif.extend_from_slice(&[0; 12]);
    assert_eq!(detect_kind(&heif, "a.heic"), None);
}

#[test]
fn jpeg_metadata_removed_pixels_identical_orientation_kept() {
    let (out, report) = run_jpeg(JPEG_GPS);
    for secret in [
        &b"SecretCamMaker"[..],
        b"SecretCamModel",
        b"secret jpeg comment",
        b"GPSLatitude",
        b"MOTIONPHOTO",
        b"SECRETVIDEO",
    ] {
        assert!(contains(JPEG_GPS, secret));
        assert!(
            !contains(&out, secret),
            "{}",
            String::from_utf8_lossy(secret)
        );
    }
    assert_eq!(report.orientation_kept, Some(6));
    assert!(report.trailing_bytes_removed > 0);
    assert!(report.removed.iter().any(|r| r.kind.contains("EXIF")));
    assert!(report.removed.iter().any(|r| r.kind.contains("XMP")));
    assert!(report.removed.iter().any(|r| r.kind.contains("COM")));
    // Lossless: the decoded pixels are exactly the same.
    assert_eq!(decode_jpeg(&out), decode_jpeg(JPEG_GPS));
    // The minimal EXIF block still carries the orientation.
    let app1 = out.windows(2).position(|w| w == [0xFF, 0xE1]).unwrap();
    assert_eq!(exif_orientation(&out[app1 + 4..app1 + 4 + 32]), Some(6));
    // Idempotent.
    let (again, _) = run_jpeg(&out);
    assert_eq!(again, out);
}

#[test]
fn progressive_jpeg_with_many_scans() {
    let (out, report) = run_jpeg(JPEG_PROG);
    assert!(!contains(&out, b"secret progressive comment"));
    assert!(!contains(&out, b"SecretCamMaker"));
    assert!(report.stripped);
    assert_eq!(decode_jpeg(&out), decode_jpeg(JPEG_PROG));
    assert!(out.windows(2).filter(|w| *w == [0xFF, 0xDA]).count() > 1);
}

#[test]
fn png_text_exif_time_removed_pixels_identical() {
    let mut out = Vec::new();
    let mut report = SanitizeReport::default();
    let mut sink = |d: &[u8]| -> Result<()> {
        out.extend_from_slice(d);
        Ok(())
    };
    sanitize_png(Cursor::new(PNG_META), &mut sink, &mut report).unwrap();
    for t in [
        &b"tEXt"[..],
        b"zTXt",
        b"iTXt",
        b"tIME",
        b"eXIf",
        b"secret-location",
        b"GPSLatitude",
        b"TRAILING-SECRET",
    ] {
        assert!(contains(PNG_META, t));
        assert!(!contains(&out, t), "{}", String::from_utf8_lossy(t));
    }
    let decode = |d: &[u8]| {
        let mut dec = png::Decoder::new(Cursor::new(d.to_vec()))
            .read_info()
            .unwrap();
        let mut buf = vec![0u8; dec.output_buffer_size().unwrap()];
        let info = dec.next_frame(&mut buf).unwrap();
        buf.truncate(info.buffer_size());
        buf
    };
    assert_eq!(decode(&out), decode(PNG_META));
    assert!(report.removed.len() >= 4);
}

fn chunk_offsets(data: &[u8]) -> Vec<u64> {
    // All stco entries (the fixtures use 32-bit tables).
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(p) = data[i..].windows(4).position(|w| w == b"stco") {
        let at = i + p + 4 + 4; // skip type + version/flags
        let n = u32::from_be_bytes(data[at..at + 4].try_into().unwrap()) as usize;
        for k in 0..n {
            let o = at + 4 + k * 4;
            out.push(u32::from_be_bytes(data[o..o + 4].try_into().unwrap()) as u64);
        }
        i = at;
    }
    out
}

fn run_isobmff(input: &[u8]) -> (Vec<u8>, SanitizeReport) {
    let mut cur = Cursor::new(input.to_vec());
    let patches = plan_isobmff(&mut cur).unwrap();
    assert!(!patches.is_empty());
    let mut report = SanitizeReport::default();
    report_for_patches(&patches, &mut report);
    let mut out = Vec::new();
    let mut sink = |d: &[u8]| -> Result<()> {
        out.extend_from_slice(d);
        Ok(())
    };
    copy_with_patches(&mut cur, 0, &patches, &mut sink, &|| false).unwrap();
    (out, report)
}

#[test]
fn mp4_and_mov_metadata_zeroed_with_offsets_unchanged() {
    for (input, secrets) in [
        (
            MP4_GPS,
            vec![
                &b"secret title"[..],
                b"secret mp4 comment",
                b"35.6895",
                b"SecretPhoneMaker",
            ],
        ),
        (MOV_GPS, vec![&b"secret mov title"[..], b"35.6895"]),
    ] {
        let (out, report) = run_isobmff(input);
        assert_eq!(out.len(), input.len(), "same length");
        for s in &secrets {
            assert!(contains(input, s));
            assert!(!contains(&out, s), "{}", String::from_utf8_lossy(s));
        }
        assert!(report
            .removed
            .iter()
            .any(|r| r.kind.contains("udta") || r.kind.contains("meta")));
        // Chunk offsets and media data are untouched.
        assert_eq!(chunk_offsets(&out), chunk_offsets(input));
        let mdat = input.windows(4).position(|w| w == b"mdat").unwrap();
        let mdat_size = u32::from_be_bytes(input[mdat - 4..mdat].try_into().unwrap()) as usize;
        assert_eq!(
            &out[mdat - 4..mdat - 4 + mdat_size],
            &input[mdat - 4..mdat - 4 + mdat_size]
        );
        // A second pass finds nothing left to strip (only free boxes remain).
        let mut cur = Cursor::new(out.clone());
        assert!(plan_isobmff(&mut cur).unwrap().is_empty());
        // When ffmpeg is available, the stripped file must still decode completely.
        if std::process::Command::new("ffmpeg")
            .arg("-version")
            .output()
            .is_ok()
        {
            let path = std::env::temp_dir().join(format!(
                "pass_core_strip_{}.mp4",
                crate::util::new_id().unwrap()
            ));
            std::fs::write(&path, &out).unwrap();
            let st = std::process::Command::new("ffmpeg")
                .args(["-v", "error", "-xerror", "-i"])
                .arg(&path)
                .args(["-f", "null", "-"])
                .output()
                .unwrap();
            std::fs::remove_file(&path).ok();
            assert!(
                st.status.success(),
                "ffmpeg: {}",
                String::from_utf8_lossy(&st.stderr)
            );
        }
    }
}

#[test]
fn crafted_containers_fail_safely() {
    // Truncated JPEG / garbage after SOI / bad segment length.
    let mut sink = |_: &[u8]| -> Result<()> { Ok(()) };
    let mut rep = SanitizeReport::default();
    assert!(matches!(
        sanitize_jpeg(Cursor::new(&JPEG_GPS[..200]), &mut sink, &mut rep, true),
        Err(PassError::MalformedMedia(_))
    ));
    assert!(matches!(
        sanitize_jpeg(
            Cursor::new(&[0xFF, 0xD8, 0x12, 0x34][..]),
            &mut sink,
            &mut rep,
            true
        ),
        Err(PassError::MalformedMedia(_))
    ));
    assert!(matches!(
        sanitize_jpeg(
            Cursor::new(&[0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x01][..]),
            &mut sink,
            &mut rep,
            true
        ),
        Err(PassError::MalformedMedia(_))
    ));
    // PNG: absurd chunk length, IHDR not first.
    let mut bad = PNG_META[..8].to_vec();
    bad.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]);
    bad.extend_from_slice(b"IHDR");
    assert!(matches!(
        sanitize_png(Cursor::new(bad), &mut sink, &mut rep),
        Err(PassError::MalformedMedia(_))
    ));
    let mut bad = PNG_META[..8].to_vec();
    bad.extend_from_slice(&[0, 0, 0, 0]);
    bad.extend_from_slice(b"IDAT");
    assert!(matches!(
        sanitize_png(Cursor::new(bad), &mut sink, &mut rep),
        Err(PassError::MalformedMedia(_))
    ));
    // MP4: box larger than the file.
    let mut bad = MP4_GPS.to_vec();
    let moov = bad.windows(4).position(|w| w == b"moov").unwrap();
    bad[moov - 4..moov].copy_from_slice(&0x7FFF_FFF0u32.to_be_bytes());
    assert!(matches!(
        plan_isobmff(&mut Cursor::new(bad)),
        Err(PassError::MalformedMedia(_))
    ));
    // MP4: chunk offset pointing outside the file.
    let mut bad = MP4_GPS.to_vec();
    let stco = bad.windows(4).position(|w| w == b"stco").unwrap();
    let first = stco + 4 + 4 + 4;
    bad[first..first + 4].copy_from_slice(&0x7FFF_FFF0u32.to_be_bytes());
    assert!(matches!(
        plan_isobmff(&mut Cursor::new(bad)),
        Err(PassError::MalformedMedia(_))
    ));
    // Deeply nested trak boxes (depth bomb).
    let mut nested: Vec<u8> = Vec::new();
    let depth = 40u32;
    for i in 0..depth {
        let size = 8 * (depth - i);
        nested.extend_from_slice(&size.to_be_bytes());
        nested.extend_from_slice(if i == 0 { b"moov" } else { b"trak" });
    }
    assert!(matches!(
        plan_isobmff(&mut Cursor::new(nested)),
        Err(PassError::MalformedMedia(_))
    ));
    // No moov at all.
    let mut no_moov = vec![0, 0, 0, 16];
    no_moov.extend_from_slice(b"ftypisom");
    no_moov.extend_from_slice(&[0; 4]);
    assert!(plan_isobmff(&mut Cursor::new(no_moov)).is_err());
}

#[test]
fn text_validation() {
    let mut out = Vec::new();
    let mut sink = |d: &[u8]| -> Result<()> {
        out.extend_from_slice(d);
        Ok(())
    };
    // Multi-byte characters straddling the 256 KiB read boundary.
    let text = "日本語のメモ✓ ".repeat(40_000);
    assert_eq!(
        copy_text(Cursor::new(text.as_bytes()), &mut sink).unwrap(),
        text.len() as u64
    );
    assert_eq!(out, text.as_bytes());
    let mut sink2 = |_: &[u8]| -> Result<()> { Ok(()) };
    assert!(copy_text(Cursor::new(&[0x61, 0xFF, 0x62][..]), &mut sink2).is_err());
    assert!(copy_text(Cursor::new(&b"a\0b"[..]), &mut sink2).is_err());
    assert!(copy_text(Cursor::new(&[0xE6, 0x97][..]), &mut sink2).is_err());
}
