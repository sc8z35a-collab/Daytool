//! Standalone 2036 native CLI (`rocintime-cli`) built from `rocintime_core`.
//!
//! Uses constant-RAM streaming file I/O (`streaming.rs`, Idea 13) for arbitrarily large
//! 10 GiB+ video capsules, supports Idea 12 budget-aware signed `decryptor.wasm` embedding,
//! and provides offline air-gapped Dual PQC key ceremony commands (`keygen-pqc`, `sign-wasm`,
//! `verify-wasm`, Q37 / Q39). Zero network dependencies.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use rocintime_core::archive::EntryType;
use rocintime_core::capsule::{
    hex_decode, hex_encode, DualPqSigHex, SealSecret, UnlockSecret, EMBEDDED_KAT_VECTORS_JSON,
};
use rocintime_core::kdf::Argon2Config;
use rocintime_core::params::{LockDuration, DRAND_PUBLIC_KEY_G2};
use rocintime_core::signing::{
    pinned_release_public_key_checked, verify_wasm_for_embed, DualPqKeypair, DualPqPublicKey,
    DualPqSignature, CTX_WASM_V1, DUAL_PQ_PACKED_SEED_LEN,
};
use rocintime_core::streaming::{
    inspect_file_summary_streaming, scrub_files_streaming, seal_files_streaming,
    unlock_files_streaming, StreamInputFile, StreamSealOptions,
};
use rocintime_core::tlock_ibe::{BlsfulBackend, PairingBackend};
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, Zeroizing};

const MAX_CLI_WASM_BYTES: u64 = 32 * 1024 * 1024;
const MAX_CLI_JSON_BYTES: u64 = 1024 * 1024;
const MAX_CLI_RECOVERY_BYTES: u64 = 64 * 1024;
const MAX_CLI_COPY_INPUTS: usize = 32;

struct ZeroizingSheet([String; 4]);

impl Drop for ZeroizingSheet {
    fn drop(&mut self) {
        for s in &mut self.0 {
            s.zeroize();
        }
    }
}

fn usage() {
    eprintln!(
        "rocintime-cli v1.0 (Rocin'Time 10-Year Digital Time Capsule — Constant-RAM Streaming)\n\
         Commands:\n\
         \x20 seal --in <file> --type <text|jpeg|video> --out <capsule.zip> --round <u64> [--passphrase <pw> | --timelock-only] [--wasm <file>] [--wasm-sig-json <file>] [--no-auto-wasm-budget] [--fast-kdf] [--pk-hex <192hex>]\n\
         \x20 health --in <capsule.zip>\n\
         \x20 scrub --in <damaged.zip> [--in <copy2.zip> ...] --out <repaired.zip>\n\
         \x20 unlock --in <capsule.zip> [--in <copy2.zip> ...] --sig-hex <96-hex> --out-dir <dir> [--passphrase <pw> | --recovery-file <path>] [--pk-hex <192hex>]\n\
         \x20 keygen-pqc --out-seed <80B.seed> --out-pub <pub.json>\n\
         \x20 sign-wasm --seed <80B.seed> --wasm <rocintime_wasm.wasm> --out-sig <sig.json>\n\
         \x20 verify-wasm --pub <pub.json> --wasm <rocintime_wasm.wasm> --sig <sig.json>\n\
         \x20 kat"
    );
}

fn read_bounded(path: &Path, max_bytes: u64, label: &str) -> Result<Vec<u8>, String> {
    use std::io::Read as _;

    let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !meta.file_type().is_file() {
        return Err(format!("{label} must be a regular file"));
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "{label} exceeds maximum allowed size ({max_bytes} bytes)"
        ));
    }
    let file = fs::File::open(path).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    let mut limited = file.take(max_bytes.saturating_add(1));
    limited.read_to_end(&mut out).map_err(|e| e.to_string())?;
    if (out.len() as u64) > max_bytes {
        return Err(format!(
            "{label} exceeds maximum allowed size ({max_bytes} bytes)"
        ));
    }
    Ok(out)
}

fn read_bounded_string(path: &Path, max_bytes: u64, label: &str) -> Result<String, String> {
    let bytes = read_bounded(path, max_bytes, label)?;
    String::from_utf8(bytes).map_err(|e| format!("{label} invalid UTF-8: {e}"))
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        usage();
        return ExitCode::from(2);
    }
    let res = match args[0].as_str() {
        "seal" => cmd_seal(&args[1..]),
        "health" => cmd_health(&args[1..]),
        "scrub" => cmd_scrub(&args[1..]),
        "unlock" => cmd_unlock(&args[1..]),
        "keygen-pqc" => cmd_keygen_pqc(&args[1..]),
        "sign-wasm" => cmd_sign_wasm(&args[1..]),
        "verify-wasm" => cmd_verify_wasm(&args[1..]),
        "kat" => cmd_kat(),
        _ => {
            usage();
            Err("unknown command".into())
        }
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_seal(args: &[String]) -> Result<(), String> {
    let mut in_path: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut kind_str = String::from("text");
    let mut current_round: Option<u64> = None;
    let mut passphrase: Option<Zeroizing<String>> = None;
    let mut timelock_only = false;
    let mut fast_kdf = false;
    let mut enforce_budget = false;
    let mut auto_wasm_budget = true;
    let mut wasm_path: Option<PathBuf> = None;
    let mut wasm_sig_path: Option<PathBuf> = None;
    let mut pk_override: Option<[u8; 96]> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--in" => {
                i += 1;
                in_path = Some(PathBuf::from(args.get(i).ok_or("--in requires path")?));
            }
            "--out" => {
                i += 1;
                out_path = Some(PathBuf::from(args.get(i).ok_or("--out requires path")?));
            }
            "--type" => {
                i += 1;
                kind_str = args.get(i).ok_or("--type requires value")?.clone();
            }
            "--round" => {
                i += 1;
                current_round = Some(
                    args.get(i)
                        .ok_or("--round requires u64")?
                        .parse::<u64>()
                        .map_err(|_| "invalid --round")?,
                );
            }
            "--passphrase" => {
                i += 1;
                passphrase = Some(Zeroizing::new(
                    args.get(i).ok_or("--passphrase requires value")?.clone(),
                ));
            }
            "--wasm" => {
                i += 1;
                wasm_path = Some(PathBuf::from(args.get(i).ok_or("--wasm requires path")?));
            }
            "--wasm-sig-json" => {
                i += 1;
                wasm_sig_path = Some(PathBuf::from(
                    args.get(i).ok_or("--wasm-sig-json requires path")?,
                ));
            }
            "--timelock-only" => timelock_only = true,
            "--fast-kdf" => fast_kdf = true,
            "--enforce-budget" => enforce_budget = true,
            "--no-auto-wasm-budget" => auto_wasm_budget = false,
            "--pk-hex" => {
                i += 1;
                let bytes = hex_decode(args.get(i).ok_or("--pk-hex requires 192 hex chars")?)
                    .map_err(|e| e.to_string())?;
                pk_override = Some(bytes.try_into().map_err(|_| "--pk-hex must be 96 bytes")?);
            }
            other => return Err(format!("unknown flag: {other}")),
        }
        i += 1;
    }

    if timelock_only && passphrase.is_some() {
        return Err("cannot combine --timelock-only and --passphrase".into());
    }

    let in_p = in_path.ok_or("missing --in")?;
    let out_p = out_path.ok_or("missing --out")?;
    let round = current_round.ok_or("missing --round")?;
    let entry_type = match kind_str.as_str() {
        "text" => EntryType::TextUtf8,
        "jpeg" => EntryType::Jpeg,
        "video" => EntryType::Video,
        _ => return Err("type must be text|jpeg|video".into()),
    };
    let name = in_p
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("payload.bin")
        .to_string();

    let wasm_bytes: Option<Vec<u8>> = match wasm_path {
        Some(ref p) => Some(read_bounded(p, MAX_CLI_WASM_BYTES, "--wasm")?),
        None => None,
    };
    let wasm_sig_raw: Option<String> = match wasm_sig_path {
        Some(ref p) => {
            if wasm_bytes.is_none() {
                return Err("--wasm-sig-json requires --wasm".into());
            }
            Some(read_bounded_string(
                p,
                MAX_CLI_JSON_BYTES,
                "--wasm-sig-json",
            )?)
        }
        None => None,
    };
    let wasm_sig: Option<DualPqSigHex> = if let Some(ref bytes) = wasm_bytes {
        let pinned = pinned_release_public_key_checked().map_err(|e| e.to_string())?;
        verify_wasm_for_embed(bytes, wasm_sig_raw.as_deref(), pinned.as_ref())
            .map_err(|e| e.to_string())?
    } else {
        None
    };

    let argon2 = if fast_kdf {
        Argon2Config::fast_test()
    } else {
        Argon2Config::production_default()
    };
    let secret = if timelock_only {
        SealSecret::TimelockOnly {
            acknowledge_non_pq_and_public_unlock: true,
        }
    } else {
        let pw = passphrase
            .as_ref()
            .ok_or("passphrase required (or pass --timelock-only)")?;
        SealSecret::TwoFactorPassphrase {
            passphrase: pw.as_bytes(),
            argon2,
        }
    };

    let input = StreamInputFile {
        entry_type,
        name,
        mime: entry_type.default_mime().into(),
        path: in_p,
    };

    let sealed = seal_files_streaming(
        &[input],
        &out_p,
        StreamSealOptions {
            current_round: round,
            lock_duration: LockDuration::FixedTenYears,
            secret,
            beacon_pk_g2_override: pk_override,
            sanitize_media: true,
            enforce_size_budget: enforce_budget,
            optional_wasm: wasm_bytes.as_deref(),
            optional_wasm_sig: wasm_sig,
            auto_embed_wasm_within_budget: auto_wasm_budget,
        },
        None,
    )
    .map_err(|e| e.to_string())?;

    println!(
        "{}",
        serde_json::json!({
            "status": "sealed",
            "out": out_p.display().to_string(),
            "zip_bytes": sealed.output_zip_bytes,
            "unlock_round": sealed.manifest.core.unlock_round,
            "unlock_utc_unix": sealed.manifest.core.unlock_utc_unix,
            "tier": sealed.manifest.core.geometry_tier,
            "embedded_wasm": sealed.manifest.core.embedded_wasm.is_some(),
            "recovery_sheet": sealed.recovery_sheet,
        })
    );
    Ok(())
}

fn cmd_health(args: &[String]) -> Result<(), String> {
    let mut in_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--in" => {
                i += 1;
                in_path = Some(PathBuf::from(args.get(i).ok_or("--in requires path")?));
            }
            other => return Err(format!("unknown flag: {other}")),
        }
        i += 1;
    }
    let h = inspect_file_summary_streaming(&in_path.ok_or("missing --in")?)
        .map_err(|e| e.to_string())?;
    println!(
        "{}",
        serde_json::to_string_pretty(&h).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn cmd_scrub(args: &[String]) -> Result<(), String> {
    let mut inputs: Vec<PathBuf> = Vec::new();
    let mut out_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--in" => {
                i += 1;
                inputs.push(PathBuf::from(args.get(i).ok_or("--in requires path")?));
            }
            "--out" => {
                i += 1;
                out_path = Some(PathBuf::from(args.get(i).ok_or("--out requires path")?));
            }
            other => return Err(format!("unknown flag: {other}")),
        }
        i += 1;
    }
    if inputs.is_empty() || inputs.len() > MAX_CLI_COPY_INPUTS {
        return Err("number of --in paths out of bounds (1..=32)".into());
    }
    let out_p = out_path.ok_or("missing --out")?;
    let refs: Vec<&Path> = inputs.iter().map(PathBuf::as_path).collect();
    let res = scrub_files_streaming(&refs, &out_p, None).map_err(|e| e.to_string())?;
    println!(
        "{}",
        serde_json::json!({
            "status": "repaired",
            "out": out_p.display().to_string(),
            "zip_bytes": res.output_zip_bytes,
            "repaired_shards": res.repaired_shards,
            "used_carving": res.used_carving,
            "health_ratio": res.health.health_ratio,
            "healthy_superblocks": res.health.healthy_superblock_copies,
        })
    );
    Ok(())
}

fn cmd_unlock(args: &[String]) -> Result<(), String> {
    let mut inputs: Vec<PathBuf> = Vec::new();
    let mut sig_hex: Option<String> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut passphrase: Option<Zeroizing<String>> = None;
    let mut recovery_file: Option<PathBuf> = None;
    let mut pk_override: Option<[u8; 96]> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--in" => {
                i += 1;
                inputs.push(PathBuf::from(args.get(i).ok_or("--in requires path")?));
            }
            "--sig-hex" => {
                i += 1;
                sig_hex = Some(args.get(i).ok_or("--sig-hex requires value")?.clone());
            }
            "--out-dir" => {
                i += 1;
                out_dir = Some(PathBuf::from(args.get(i).ok_or("--out-dir requires path")?));
            }
            "--passphrase" => {
                i += 1;
                passphrase = Some(Zeroizing::new(
                    args.get(i).ok_or("--passphrase requires value")?.clone(),
                ));
            }
            "--recovery-file" => {
                i += 1;
                recovery_file = Some(PathBuf::from(
                    args.get(i).ok_or("--recovery-file requires path")?,
                ));
            }
            "--pk-hex" => {
                i += 1;
                let bytes = hex_decode(args.get(i).ok_or("--pk-hex requires 192 hex chars")?)
                    .map_err(|e| e.to_string())?;
                pk_override = Some(bytes.try_into().map_err(|_| "--pk-hex must be 96 bytes")?);
            }
            other => return Err(format!("unknown flag: {other}")),
        }
        i += 1;
    }

    if inputs.is_empty() || inputs.len() > MAX_CLI_COPY_INPUTS {
        return Err("number of --in paths out of bounds (1..=32)".into());
    }
    if passphrase.is_some() && recovery_file.is_some() {
        return Err("cannot combine --passphrase and --recovery-file".into());
    }
    let sig_bytes: [u8; 48] = hex_decode(&sig_hex.ok_or("missing --sig-hex")?)
        .map_err(|e| e.to_string())?
        .try_into()
        .map_err(|_| "--sig-hex must decode to 48 bytes")?;
    let out_d = out_dir.ok_or("missing --out-dir")?;

    let sheet_lines: Option<ZeroizingSheet> = if let Some(rf) = recovery_file {
        let text = Zeroizing::new(read_bounded_string(
            &rf,
            MAX_CLI_RECOVERY_BYTES,
            "--recovery-file",
        )?);
        let mut lines: Vec<String> = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect();
        if lines.len() != 4 {
            for l in &mut lines {
                l.zeroize();
            }
            return Err("recovery file must contain exactly 4 lines".into());
        }
        let arr = ZeroizingSheet([
            lines[0].clone(),
            lines[1].clone(),
            lines[2].clone(),
            lines[3].clone(),
        ]);
        for l in &mut lines {
            l.zeroize();
        }
        Some(arr)
    } else {
        None
    };

    let secret = if let Some(ref lines) = sheet_lines {
        UnlockSecret::RecoverySheet(&lines.0)
    } else if let Some(ref pw) = passphrase {
        UnlockSecret::Passphrase(pw.as_bytes())
    } else {
        UnlockSecret::TimelockOnly
    };

    let refs: Vec<&Path> = inputs.iter().map(PathBuf::as_path).collect();
    let unlocked = unlock_files_streaming(
        &refs,
        &sig_bytes,
        secret,
        LockDuration::FixedTenYears,
        pk_override,
        &out_d,
        None,
    )
    .map_err(|e| e.to_string())?;

    println!(
        "{}",
        serde_json::json!({
            "status": "unlocked",
            "used_carving": unlocked.used_carving,
            "repaired_shards": unlocked.repaired_shards,
            "files": unlocked.extracted_files,
        })
    );
    Ok(())
}

fn cmd_keygen_pqc(args: &[String]) -> Result<(), String> {
    let mut out_seed: Option<PathBuf> = None;
    let mut out_pub: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out-seed" => {
                i += 1;
                out_seed = Some(PathBuf::from(
                    args.get(i).ok_or("--out-seed requires path")?,
                ));
            }
            "--out-pub" => {
                i += 1;
                out_pub = Some(PathBuf::from(args.get(i).ok_or("--out-pub requires path")?));
            }
            other => return Err(format!("unknown flag: {other}")),
        }
        i += 1;
    }
    let seed_p = out_seed.ok_or("missing --out-seed")?;
    let pub_p = out_pub.ok_or("missing --out-pub")?;

    let (kp, raw_seed) = DualPqKeypair::generate_with_packed_seed().map_err(|e| e.to_string())?;
    let seed = Zeroizing::new(raw_seed);
    {
        use std::io::Write as _;
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&seed_p).map_err(|e| e.to_string())?;
        f.write_all(&*seed).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }

    let pk = kp.public_key();
    let pub_json = serde_json::json!({
        "ROCINTIME_RELEASE_MLDSA65_PK_HEX": hex_encode(&pk.mldsa65_pk),
        "ROCINTIME_RELEASE_SLH_DSA_PK_HEX": hex_encode(&pk.slh_dsa_pk),
    });
    fs::write(
        &pub_p,
        serde_json::to_string_pretty(&pub_json).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    println!(
        "{}",
        serde_json::json!({
            "status": "keygen_pqc_ok",
            "seed_path": seed_p.display().to_string(),
            "pub_path": pub_p.display().to_string(),
            "mldsa65_pk_bytes": pk.mldsa65_pk.len(),
            "slh_dsa_pk_bytes": pk.slh_dsa_pk.len(),
        })
    );
    Ok(())
}

fn cmd_sign_wasm(args: &[String]) -> Result<(), String> {
    let mut seed_path: Option<PathBuf> = None;
    let mut wasm_path: Option<PathBuf> = None;
    let mut out_sig: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--seed" => {
                i += 1;
                seed_path = Some(PathBuf::from(args.get(i).ok_or("--seed requires path")?));
            }
            "--wasm" => {
                i += 1;
                wasm_path = Some(PathBuf::from(args.get(i).ok_or("--wasm requires path")?));
            }
            "--out-sig" => {
                i += 1;
                out_sig = Some(PathBuf::from(args.get(i).ok_or("--out-sig requires path")?));
            }
            other => return Err(format!("unknown flag: {other}")),
        }
        i += 1;
    }
    let sp = seed_path.ok_or("missing --seed")?;
    let raw_seed = Zeroizing::new(read_bounded(&sp, DUAL_PQ_PACKED_SEED_LEN as u64, "--seed")?);
    if raw_seed.len() != DUAL_PQ_PACKED_SEED_LEN {
        return Err("seed file must be exactly 80 bytes".into());
    }
    let mut seed_arr = Zeroizing::new([0u8; DUAL_PQ_PACKED_SEED_LEN]);
    seed_arr.copy_from_slice(&raw_seed);
    let kp = DualPqKeypair::from_packed_seed(&seed_arr);

    let wasm = read_bounded(
        &wasm_path.ok_or("missing --wasm")?,
        MAX_CLI_WASM_BYTES,
        "--wasm",
    )?;
    if wasm.len() < 8 || &wasm[0..4] != b"\x00asm" {
        return Err("WASM file missing WebAssembly magic header".into());
    }
    let sha512: [u8; 64] = Sha512::digest(&wasm).into();
    let sig = kp.sign(&wasm, CTX_WASM_V1).map_err(|e| e.to_string())?;
    let out_p = out_sig.ok_or("missing --out-sig")?;
    let payload = serde_json::json!({
        "wasm_size_bytes": wasm.len(),
        "wasm_sha512_hex": hex_encode(&sha512),
        "mldsa65_sig_hex": hex_encode(&sig.mldsa65_sig),
        "slh_dsa_sha2_128s_sig_hex": hex_encode(&sig.slh_dsa_sig),
    });
    fs::write(
        &out_p,
        serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    println!(
        "{}",
        serde_json::json!({
            "status": "signed_wasm_dual_pqc",
            "out": out_p.display().to_string(),
            "wasm_sha512_hex": hex_encode(&sha512),
        })
    );
    Ok(())
}

fn cmd_verify_wasm(args: &[String]) -> Result<(), String> {
    let mut pub_path: Option<PathBuf> = None;
    let mut wasm_path: Option<PathBuf> = None;
    let mut sig_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--pub" => {
                i += 1;
                pub_path = Some(PathBuf::from(args.get(i).ok_or("--pub requires path")?));
            }
            "--wasm" => {
                i += 1;
                wasm_path = Some(PathBuf::from(args.get(i).ok_or("--wasm requires path")?));
            }
            "--sig" => {
                i += 1;
                sig_path = Some(PathBuf::from(args.get(i).ok_or("--sig requires path")?));
            }
            other => return Err(format!("unknown flag: {other}")),
        }
        i += 1;
    }
    let pub_val: serde_json::Value = serde_json::from_str(&read_bounded_string(
        &pub_path.ok_or("missing --pub")?,
        MAX_CLI_JSON_BYTES,
        "--pub",
    )?)
    .map_err(|e| e.to_string())?;
    let sig_val: serde_json::Value = serde_json::from_str(&read_bounded_string(
        &sig_path.ok_or("missing --sig")?,
        MAX_CLI_JSON_BYTES,
        "--sig",
    )?)
    .map_err(|e| e.to_string())?;
    let wasm = read_bounded(
        &wasm_path.ok_or("missing --wasm")?,
        MAX_CLI_WASM_BYTES,
        "--wasm",
    )?;

    let expected_sha = sig_val["wasm_sha512_hex"]
        .as_str()
        .ok_or("missing wasm_sha512_hex")?;
    if expected_sha.len() != 128 || !expected_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid wasm_sha512_hex".into());
    }
    let expected_sha_lower = expected_sha.to_ascii_lowercase();
    let actual_sha: [u8; 64] = Sha512::digest(&wasm).into();
    let actual_sha_hex = hex_encode(&actual_sha);
    if !daytool_crypto_common::secure::ct_eq(
        actual_sha_hex.as_bytes(),
        expected_sha_lower.as_bytes(),
    ) {
        return Err("WASM SHA-512 mismatch".into());
    }

    let pk = DualPqPublicKey {
        mldsa65_pk: hex_decode(
            pub_val["ROCINTIME_RELEASE_MLDSA65_PK_HEX"]
                .as_str()
                .ok_or("missing ROCINTIME_RELEASE_MLDSA65_PK_HEX")?,
        )
        .map_err(|e| e.to_string())?,
        slh_dsa_pk: hex_decode(
            pub_val["ROCINTIME_RELEASE_SLH_DSA_PK_HEX"]
                .as_str()
                .ok_or("missing ROCINTIME_RELEASE_SLH_DSA_PK_HEX")?,
        )
        .map_err(|e| e.to_string())?,
    };
    let sig = DualPqSignature {
        mldsa65_sig: hex_decode(
            sig_val["mldsa65_sig_hex"]
                .as_str()
                .ok_or("missing mldsa65_sig_hex")?,
        )
        .map_err(|e| e.to_string())?,
        slh_dsa_sig: hex_decode(
            sig_val["slh_dsa_sha2_128s_sig_hex"]
                .as_str()
                .ok_or("missing slh_dsa_sha2_128s_sig_hex")?,
        )
        .map_err(|e| e.to_string())?,
    };
    if !pk.verify(&wasm, CTX_WASM_V1, &sig) {
        return Err("Dual PQC (ML-DSA-65 + SLH-DSA-SHA2-128s) verification FAILED".into());
    }
    println!(r#"{{"status":"wasm_dual_pqc_verified"}}"#);
    Ok(())
}

fn cmd_kat() -> Result<(), String> {
    let v: serde_json::Value =
        serde_json::from_str(EMBEDDED_KAT_VECTORS_JSON).map_err(|e| e.to_string())?;
    let ibe = &v["drand_quicknet_round_1000_ibe"];
    let round = ibe["round"].as_u64().ok_or("missing round")?;
    let sig: [u8; 48] = hex_decode(
        ibe["signature_g1_hex"]
            .as_str()
            .ok_or("missing signature_g1_hex")?,
    )
    .map_err(|e| e.to_string())?
    .try_into()
    .map_err(|_| "bad sig len")?;
    let k_time: [u8; 32] = hex_decode(ibe["k_time_hex"].as_str().ok_or("missing k_time_hex")?)
        .map_err(|e| e.to_string())?
        .try_into()
        .map_err(|_| "bad k_time len")?;
    let sigma: [u8; 32] = hex_decode(ibe["sigma_hex"].as_str().ok_or("missing sigma_hex")?)
        .map_err(|e| e.to_string())?
        .try_into()
        .map_err(|_| "bad sigma len")?;
    let expected_u = ibe["expected_u_g2_hex"]
        .as_str()
        .ok_or("missing expected_u_g2_hex")?;
    let expected_v = ibe["expected_v_hex"]
        .as_str()
        .ok_or("missing expected_v_hex")?;
    let expected_w = ibe["expected_w_hex"]
        .as_str()
        .ok_or("missing expected_w_hex")?;
    let ct = BlsfulBackend::ibe_seal_deterministic(&DRAND_PUBLIC_KEY_G2, round, &k_time, &sigma)
        .map_err(|e| e.to_string())?;
    if hex_encode(&ct.u) != expected_u
        || hex_encode(&ct.v) != expected_v
        || hex_encode(&ct.w) != expected_w
    {
        return Err("KAT IBE ciphertext mismatch".into());
    }
    let dec = BlsfulBackend::ibe_unseal(&DRAND_PUBLIC_KEY_G2, round, &sig, &ct)
        .map_err(|e| e.to_string())?;
    if dec.as_slice() != k_time {
        return Err("KAT mismatch".into());
    }
    println!(r#"{{"kat":"ok","quicknet_round":1000}}"#);
    Ok(())
}
