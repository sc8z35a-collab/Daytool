use super::*;
use crate::log_chain::tests::TestSigner;
use crate::log_chain::EventType;
use crate::media_sanitize::MediaKind;
use crate::pqc::MlDsaKeypair;
use crate::vault::header::{create_header, NewVault};
use crate::vault::session::SecretInput;

const FAST: KdfParams = KdfParams {
    m_kib: 64,
    t_cost: 1,
    p_lanes: 1,
};

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "pass_core_backup_{name}_{}",
        crate::util::new_id().unwrap()
    ));
    fs::create_dir_all(&d).unwrap();
    d
}

fn new_session(dir: &Path) -> Session {
    let signer = MlDsaKeypair::from_seed(&[3; 32]).unwrap();
    let (header, dek, _code) = create_header(&NewVault {
        password: b"Kx9#vQ2!mTz7@Lp4Rw%",
        pepper: b"pepper",
        hw_salt: [1; 32],
        kdf: FAST,
        recovery_kdf: FAST,
        attestation_genesis_hash: [0; 32],
        strongbox: false,
        header_signer: &signer,
        now_ms: 0,
    })
    .unwrap();
    Session::create(dir, header, dek, None).unwrap()
}

fn secret(title: &str, value: &str) -> SecretInput {
    let mut s = SecretInput::default();
    s.title = title.into();
    s.value = value.into();
    s.username = "user".into();
    s
}

fn populate(s: &mut Session) {
    s.upsert_secret(&secret("銀行", "B@nk-Pass-001")).unwrap();
    s.upsert_secret(&secret("メール", "Mail#Secret-22"))
        .unwrap();
    s.add_inline_item("memo.md", MediaKind::Text, "# 秘密のメモ\n本文".as_bytes())
        .unwrap();
    let big: Vec<u8> = (0..(600 * 1024)).map(|i| (i % 253) as u8).collect();
    let id = s
        .add_inline_item(
            "big.txt",
            MediaKind::Text,
            &big.iter().map(|b| b'a' + b % 26).collect::<Vec<u8>>(),
        )
        .unwrap();
    s.write_thumb(&id, b"\xFF\xD8thumb").unwrap();
    s.index
        .media
        .iter_mut()
        .find(|m| m.id == id)
        .unwrap()
        .has_thumb = true;
    s.save_index().unwrap();
}

fn request<'a>(
    dest: &'a Path,
    log_dir: Option<&'a Path>,
    pp_confirm: &'a [u8],
) -> CreateRequest<'a> {
    CreateRequest {
        dest,
        kind: CapsuleKind::Backup,
        master_pw: b"Kx9#vQ2!mTz7@Lp4Rw%",
        passphrase: b"Backup#Phrase-77xQ",
        master_pw_confirm: b"Kx9#vQ2!mTz7@Lp4Rw%",
        passphrase_confirm: pp_confirm,
        kdf: FAST,
        media_ids: None,
        include_secrets: true,
        log_dir,
    }
}

#[test]
fn backup_restore_merge_and_archive() {
    let dir_a = tmpdir("a");
    let mut a = new_session(&dir_a);
    populate(&mut a);
    let signer = TestSigner::new();
    let log = LogStore::new(&dir_a);
    for i in 0..5 {
        signer.append(&log, EventType::VaultPasswordAccess, i);
    }
    let cap = dir_a.join("b.bpass26");
    let rep = create(&a, &request(&cap, Some(&dir_a), b"Backup#Phrase-77xQ")).unwrap();
    assert_eq!(rep.secrets, 2);
    assert_eq!(rep.media, 2);
    assert!(rep.has_log);
    // No plaintext of any secret appears in the capsule.
    let raw = fs::read(&cap).unwrap();
    for needle in [
        &b"B@nk-Pass-001"[..],
        "銀行".as_bytes(),
        "秘密のメモ".as_bytes(),
        b"memo.md",
    ] {
        assert!(!raw.windows(needle.len()).any(|w| w == needle));
    }
    // Two factors are both required.
    assert!(matches!(
        verify(&cap, b"Kx9#vQ2!mTz7@Lp4Rw%", b"wrong-passphrase"),
        Err(PassError::WrongPassword)
    ));
    assert!(matches!(
        verify(&cap, b"wrong-master", b"Backup#Phrase-77xQ"),
        Err(PassError::WrongPassword)
    ));
    let manifest = verify(&cap, b"Kx9#vQ2!mTz7@Lp4Rw%", b"Backup#Phrase-77xQ").unwrap();
    assert_eq!(manifest.media, 2);

    // Restore on another "device" (different vault, different pepper).
    let dir_b = tmpdir("b");
    let mut b = new_session(&dir_b);
    b.upsert_secret(&secret("銀行", "Different-Value-9"))
        .unwrap(); // same title, other content
    let r = restore(
        &mut b,
        &cap,
        b"Kx9#vQ2!mTz7@Lp4Rw%",
        b"Backup#Phrase-77xQ",
        "復元 2026-11-30",
    )
    .unwrap();
    assert_eq!(r.secrets_added, 1);
    assert_eq!(r.secrets_renamed, 1);
    assert_eq!(r.media_added, 2);
    assert!(b
        .index
        .secrets
        .iter()
        .any(|s| s.title == "銀行（復元 2026-11-30）" && s.value == "B@nk-Pass-001"));
    assert!(b
        .index
        .secrets
        .iter()
        .any(|s| s.title == "銀行" && s.value == "Different-Value-9"));
    let memo = b
        .index
        .media
        .iter()
        .find(|m| m.name == "memo.md")
        .unwrap()
        .id
        .clone();
    assert_eq!(
        &b.read_media(&memo).unwrap()[..],
        "# 秘密のメモ\n本文".as_bytes()
    );
    assert!(b.index.media.iter().any(|m| m.has_thumb));
    let archive = r.archive.unwrap();
    assert!(archive.verified, "{}", archive.summary);
    assert_eq!(archive.entries, 5);
    // The archive is separate: this device's live chain was not touched.
    assert!(!LogStore::new(&dir_b).exists());

    // Restoring the same capsule again only finds duplicates.
    let again = restore(
        &mut b,
        &cap,
        b"Kx9#vQ2!mTz7@Lp4Rw%",
        b"Backup#Phrase-77xQ",
        "復元 2026-11-30",
    )
    .unwrap();
    assert_eq!(again.secrets_added + again.secrets_renamed, 0);
    assert_eq!(again.secrets_skipped_duplicate, 2);
    assert_eq!(again.media_skipped_duplicate, 2);
    fs::remove_dir_all(&dir_a).ok();
    fs::remove_dir_all(&dir_b).ok();
}

#[test]
fn dry_run_mismatch_removes_the_capsule() {
    let dir = tmpdir("dry");
    let mut s = new_session(&dir);
    populate(&mut s);
    let cap = dir.join("x.bpass26");
    let err = create(&s, &request(&cap, None, b"Backup#Phrase-77xq")).unwrap_err();
    assert!(err.to_string().contains("dry_run_mismatch"));
    assert!(!cap.exists());
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn tampered_capsule_is_refused() {
    let dir = tmpdir("tamper");
    let mut s = new_session(&dir);
    populate(&mut s);
    let cap = dir.join("t.bpass26");
    create(&s, &request(&cap, None, b"Backup#Phrase-77xQ")).unwrap();
    let mut raw = fs::read(&cap).unwrap();
    let pos = raw.len() - 200;
    raw[pos] ^= 0x01;
    fs::write(&cap, &raw).unwrap();
    let dir2 = tmpdir("tamper2");
    let mut other = new_session(&dir2);
    assert!(restore(
        &mut other,
        &cap,
        b"Kx9#vQ2!mTz7@Lp4Rw%",
        b"Backup#Phrase-77xQ",
        "復元"
    )
    .is_err());
    assert!(other.index.secrets.is_empty());
    fs::remove_dir_all(&dir).ok();
    fs::remove_dir_all(&dir2).ok();
}

#[test]
fn share_capsule_contains_only_selected_media() {
    let dir = tmpdir("share");
    let mut s = new_session(&dir);
    populate(&mut s);
    let pick = vec![s.index.media[0].id.clone()];
    let cap = dir.join("s.bpass26");
    let mut req = request(&cap, None, b"Backup#Phrase-77xQ");
    req.kind = CapsuleKind::Share;
    req.media_ids = Some(&pick);
    req.include_secrets = false;
    let rep = create(&s, &req).unwrap();
    assert_eq!((rep.secrets, rep.media), (0, 1));
    let m = verify(&cap, b"Kx9#vQ2!mTz7@Lp4Rw%", b"Backup#Phrase-77xQ").unwrap();
    assert_eq!(m.kind, Some(CapsuleKind::Share));
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn create_does_not_delete_preexisting_destination_file() {
    let dir = tmpdir("existing");
    let mut s = new_session(&dir);
    populate(&mut s);
    let cap = dir.join("existing.bpass26");
    fs::write(&cap, b"important-existing-backup").unwrap();
    let err = create(&s, &request(&cap, None, b"Backup#Phrase-77xQ")).unwrap_err();
    assert!(matches!(err, PassError::Io(_)), "{err:?}");
    assert_eq!(fs::read(&cap).unwrap(), b"important-existing-backup");
    fs::remove_dir_all(&dir).ok();
}
