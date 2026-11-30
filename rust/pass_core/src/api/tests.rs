//! End-to-end flow through the JNI-facing dispatcher (single test: the state is global).

use super::*;
use p256::ecdsa::signature::Signer;

fn call_ok(method: &str, json: &str, bins: &[&[u8]]) -> Value {
    let out = call(method, json, bins).unwrap_or_else(|e| panic!("{method}: {e}"));
    serde_json::from_slice(&out)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&out).into_owned()))
}

fn call_err(method: &str, json: &str, bins: &[&[u8]]) -> String {
    call(method, json, bins)
        .map(|_| String::new())
        .unwrap_err()
        .code()
        .to_string()
}

fn spki(sk: &p256::ecdsa::SigningKey) -> Vec<u8> {
    let mut v = vec![
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    v.extend_from_slice(sk.verifying_key().to_sec1_point(false).as_bytes());
    v
}

#[test]
fn full_flow_through_dispatcher() {
    let dir = std::env::temp_dir().join(format!("pass_core_api_{}", new_id().unwrap()));
    call_ok(
        "init",
        &json!({"vaultDir": dir.to_string_lossy()}).to_string(),
        &[],
    );
    let pepper = [7u8; 32];
    let hw_salt = [8u8; 32];
    let seed = [9u8; 32];
    let genesis = [1u8; 32];
    let fast = json!({"m_kib": 64, "t_cost": 1, "p_lanes": 1});

    // Judge + personal banned words (hash only).
    call_ok(
        "setBlockWords",
        &json!({"words": ["taro"]}).to_string(),
        &[],
    );
    let j = call_ok("evaluatePassword", "", &[b"Kx9#T4r0!mQz7@Lp"]);
    assert_eq!(j["level"], "danger");
    let gen = call("generatePassword", r#"{"length":20}"#, &[]).unwrap();
    assert_eq!(gen.len(), 20);

    // Weak password refused, strong one accepted.
    let create_args =
        json!({"kdf": fast, "recoveryKdf": fast, "allowWeakKdfForTests": true, "strongBox": true})
            .to_string();
    assert_eq!(
        call_err(
            "vaultCreate",
            &create_args,
            &[b"password12345", &pepper, &hw_salt, &seed, &genesis]
        ),
        "invalid_input"
    );
    let pw: &[u8] = b"Kx9#vQ2!mTz7@Lp4Rw%";
    let created = call_ok(
        "vaultCreate",
        &create_args,
        &[pw, &pepper, &hw_salt, &seed, &genesis],
    );
    let header = unhex(created["signedHeaderHex"].as_str().unwrap()).unwrap();
    let code = created["recoveryCode"].as_str().unwrap().to_string();
    assert_eq!(call_ok("status", "", &[])["unlocked"], true);
    let info = call_ok("headerInfo", "", &[&header]);
    assert_eq!(info["strongbox"], true);

    // Secrets.
    let rec = json!({"title": "銀行", "username": "me", "value": "B@nk-Pass-001"}).to_string();
    let id = call_ok("secretUpsert", "", &[rec.as_bytes()])["id"]
        .as_str()
        .unwrap()
        .to_string();
    let list = call_ok("secretsList", "", &[]);
    assert_eq!(list[0]["valueLength"], 13);
    assert!(list[0].get("value").is_none(), "values never listed");
    assert_eq!(
        call("secretReveal", &json!({"id": id}).to_string(), &[]).unwrap(),
        b"B@nk-Pass-001"
    );
    let too_long = json!({"title": "x", "value": "a".repeat(101)}).to_string();
    assert_eq!(
        call_err("secretUpsert", "", &[too_long.as_bytes()]),
        "invalid_input"
    );

    // Lock wipes; wrong password / foreign genesis refused; right one opens.
    let l = call_ok("lock", "", &[]);
    assert_eq!(l["wipedImmediately"], true);
    assert_eq!(call_err("secretsList", "", &[]), "locked");
    assert_eq!(
        call_err(
            "vaultUnlock",
            "",
            &[&header, b"Kx9#vQ2!mTz7@Lp4Rw&", &pepper, &seed, &genesis]
        ),
        "wrong_password"
    );
    assert_eq!(
        call_err(
            "vaultUnlock",
            "",
            &[&header, pw, &pepper, &seed, &[2u8; 32]]
        ),
        "attestation_mismatch"
    );
    assert_eq!(
        call_err(
            "vaultUnlock",
            "",
            &[&header, pw, &pepper, &[3u8; 32], &genesis]
        ),
        "tampered"
    );
    call_ok("vaultUnlock", "", &[&header, pw, &pepper, &seed, &genesis]);
    assert_eq!(call_ok("secretsList", "", &[]).as_array().unwrap().len(), 1);

    // Engraved log through the two-phase API (ECDSA stands in for the Keystore key).
    let sk = p256::ecdsa::SigningKey::from_slice(&[5u8; 32]).unwrap();
    let pk = spki(&sk);
    for k in 0..3 {
        let ev = json!({"eventType": "VAULT_PASSWORD_ACCESS", "result": "SUCCESS", "vaultName": "パスワード格納", "wallTimeMs": 1, "monotonicMs": k, "bootCount": 1}).to_string();
        let p = call_ok("logPrepare", &ev, &[&seed, &pk]);
        let sig: p256::ecdsa::Signature =
            sk.sign(&unhex(p["entryHashHex"].as_str().unwrap()).unwrap());
        call_ok(
            "logCommit",
            &json!({"pendingId": p["pendingId"]}).to_string(),
            &[&seed, &sig.to_bytes()],
        );
    }
    let v = call_ok("logVerify", r#"{"full":true}"#, &[]);
    assert_eq!(v["ok"], true);
    assert_eq!(v["entries"], 3);
    assert_eq!(call_ok("logList", r#"{"limit":10}"#, &[])["total"], 3);

    // Media import through a job, read back, stream.
    let src = dir.join("note.md");
    fs::write(&src, "# メモ\n本文".as_bytes()).unwrap();
    let prep = call_ok(
        "importPrepare",
        &json!({"path": src.to_string_lossy()}).to_string(),
        &[b"thumb-bytes"],
    );
    let out = call_ok(
        "importRun",
        &json!({"jobId": prep["jobId"]}).to_string(),
        &[],
    );
    assert_eq!(out["status"], "done");
    let media = call_ok("mediaList", "", &[]);
    let mid = media[0]["id"].as_str().unwrap().to_string();
    assert_eq!(media[0]["category"], "text");
    assert_eq!(media[0]["hasThumb"], true);
    assert_eq!(
        call("mediaRead", &json!({"id": mid}).to_string(), &[]).unwrap(),
        "# メモ\n本文".as_bytes()
    );
    let st = call_ok("streamOpen", &json!({"id": mid}).to_string(), &[]);
    let h = st["handle"].as_u64().unwrap();
    let mut buf = [0u8; 4];
    assert_eq!(stream_read(h, 2, &mut buf).unwrap(), 4);
    assert_eq!(
        &buf,
        "メ"
            .as_bytes()
            .iter()
            .chain(b"\xe3")
            .copied()
            .collect::<Vec<u8>>()
            .as_slice()
    );
    call_ok("lock", "", &[]);
    assert!(
        stream_read(h, 0, &mut buf).is_err(),
        "streams die with the lock"
    );

    // Recovery code: unlock, rotate (old code dead), change password.
    call_ok(
        "vaultUnlockRecovery",
        "",
        &[&header, code.to_lowercase().as_bytes(), &pepper, &seed],
    );
    assert_eq!(call_ok("status", "", &[])["viaRecovery"], true);
    let rot = call_ok(
        "vaultRotateRecovery",
        &json!({"recoveryKdf": fast}).to_string(),
        &[&pepper, &seed],
    );
    let header2 = unhex(rot["signedHeaderHex"].as_str().unwrap()).unwrap();
    let ch = call_ok(
        "vaultChangePassword",
        &json!({"kdf": fast}).to_string(),
        &[b"New#Kq9vQ2!mTz7@Lx", &pepper, &seed],
    );
    let header3 = unhex(ch["signedHeaderHex"].as_str().unwrap()).unwrap();
    call_ok("lock", "", &[]);
    assert_eq!(
        call_err(
            "vaultUnlockRecovery",
            "",
            &[&header2, code.as_bytes(), &pepper, &seed]
        ),
        "wrong_recovery_code"
    );
    assert_eq!(
        call_err("vaultUnlock", "", &[&header3, pw, &pepper, &seed, &genesis]),
        "wrong_password"
    );
    call_ok(
        "vaultUnlock",
        "",
        &[&header3, b"New#Kq9vQ2!mTz7@Lx", &pepper, &seed, &genesis],
    );

    // Outside a recovery sign-in, both settings changes need the current master password.
    let cp_args = json!({"kdf": fast}).to_string();
    let rr_args = json!({"recoveryKdf": fast}).to_string();
    let other: &[u8] = b"Other#Kq9vQ2!mTz7@Ly";
    assert_eq!(
        call_err("vaultChangePassword", &cp_args, &[other, &pepper, &seed]),
        "invalid_input"
    );
    assert_eq!(
        call_err(
            "vaultChangePassword",
            &cp_args,
            &[other, &pepper, &seed, pw]
        ),
        "wrong_password"
    );
    assert_eq!(
        call_err("vaultRotateRecovery", &rr_args, &[&pepper, &seed, &[]]),
        "invalid_input"
    );
    assert_eq!(
        call_err(
            "vaultRotateRecovery",
            &rr_args,
            &[&pepper, &seed, &[], other]
        ),
        "wrong_password"
    );
    let rot2 = call_ok(
        "vaultRotateRecovery",
        &rr_args,
        &[&pepper, &seed, &[], b"New#Kq9vQ2!mTz7@Lx"],
    );
    assert!(rot2["recoveryCode"].as_str().unwrap().len() >= 20);

    // Backup with dry run, then verify.
    let cap = dir.join("b.bpass26");
    let bargs = json!({"dest": cap.to_string_lossy(), "kdf": fast}).to_string();
    let np: &[u8] = b"New#Kq9vQ2!mTz7@Lx";
    let pp: &[u8] = b"Backup#Phrase-77xQ";
    assert_eq!(
        call_err("backupCreate", &bargs, &[pw, pp, pw, pp, &header3, &pepper]),
        "wrong_password"
    );
    let r = call_ok("backupCreate", &bargs, &[np, pp, np, pp, &header3, &pepper]);
    assert_eq!(r["secrets"], 1);
    assert_eq!(
        call_ok(
            "backupVerify",
            &json!({"path": cap.to_string_lossy()}).to_string(),
            &[np, pp]
        )["media"],
        1
    );

    // Settings round trip.
    let set = call_ok(
        "settingsSet",
        r#"{"resumeTtl":"24h","autoMute":false}"#,
        &[],
    );
    assert_eq!(set["resumeTtl"], "24h");
    assert_eq!(set["autoMute"], false);
    call_ok("lock", "", &[]);
    fs::remove_dir_all(&dir).ok();
}
