//! Standalone 2036 native CLI (`rocintime-cli`) built from `rocintime_core`.
//!
//! Uses constant-RAM streaming file I/O (`streaming.rs`, Idea 13) for arbitrarily large
//! 10 GiB+ video capsules, supports Idea 12 budget-aware signed `decryptor.wasm` embedding,
//! and provides offline air-gapped Dual PQC key ceremony commands (`keygen-pqc`, `sign-wasm`,
//! `verify-wasm`, Q37 / Q39). Zero network dependencies.

use std::env;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use daytool_crypto_common::dual::{open_small, seal_small, DualKey};
use daytool_crypto_common::secure::ct_eq;
use rocintime_core::archive::EntryType;
use rocintime_core::capsule::{
    hex_decode, hex_encode, DualPqSigHex, SealSecret, UnlockSecret, EMBEDDED_KAT_VECTORS_JSON,
};
use rocintime_core::kdf::{
    derive_argon2id, format_recovery_sheet, parse_recovery_sheet, Argon2Config,
};
use rocintime_core::params::{checked_quicknet_round_to_unix, LockDuration, DRAND_PUBLIC_KEY_G2};
use rocintime_core::signing::{
    pinned_release_public_key_checked, verify_wasm_for_embed, DualPqKeypair, DualPqPublicKey,
    DualPqSignature, CTX_WASM_V1, DUAL_PQ_PACKED_SEED_LEN, MLDSA65_PK_LEN, MLDSA65_SIG_LEN,
    SLH_DSA_SHA2_128S_PK_LEN, SLH_DSA_SHA2_128S_SIG_LEN,
};
use rocintime_core::streaming::{
    inspect_file_summary_streaming, scrub_files_streaming, seal_files_streaming,
    unlock_files_streaming, StreamInputFile, StreamSealOptions,
};
use rocintime_core::tlock_ibe::{BlsfulBackend, PairingBackend};
use serde::Serialize;
use sha2::{Digest, Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

const MAX_CLI_WASM_BYTES: u64 = 32 * 1024 * 1024;
const MAX_CLI_JSON_BYTES: u64 = 1024 * 1024;
const MAX_CLI_RECOVERY_BYTES: u64 = 64 * 1024;
const MAX_CLI_COPY_INPUTS: usize = 32;

struct ZeroizingArgs(Vec<String>);

impl Drop for ZeroizingArgs {
    fn drop(&mut self) {
        for a in &mut self.0 {
            a.zeroize();
        }
    }
}

struct ZeroizingSheet([String; 4]);

impl Drop for ZeroizingSheet {
    fn drop(&mut self) {
        for s in &mut self.0 {
            s.zeroize();
        }
    }
}

#[derive(Serialize)]
struct SealCliOutput {
    status: &'static str,
    out: String,
    zip_bytes: u64,
    unlock_round: u64,
    unlock_utc_unix: u64,
    tier: String,
    embedded_wasm: bool,
    recovery_sheet: Option<[String; 4]>,
}

impl Drop for SealCliOutput {
    fn drop(&mut self) {
        if let Some(ref mut sheet) = self.recovery_sheet {
            for s in sheet.iter_mut() {
                s.zeroize();
            }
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

fn open_regular_verified(path: &Path, label: &str) -> Result<(fs::File, fs::Metadata), String> {
    let lmeta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !lmeta.file_type().is_file() {
        return Err(format!("{label} must be a regular file"));
    }
    let file = fs::File::open(path).map_err(|e| e.to_string())?;
    let fmeta = file.metadata().map_err(|e| e.to_string())?;
    if !fmeta.file_type().is_file() {
        return Err(format!("{label} must be a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if lmeta.dev() != fmeta.dev() || lmeta.ino() != fmeta.ino() {
            return Err(format!("{label} changed concurrently while opening"));
        }
    }
    Ok((file, fmeta))
}

fn read_bounded(path: &Path, max_bytes: u64, label: &str) -> Result<Vec<u8>, String> {
    let (file, meta) = open_regular_verified(path, label)?;
    if meta.len() > max_bytes {
        return Err(format!(
            "{label} exceeds maximum allowed size ({max_bytes} bytes)"
        ));
    }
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

fn read_bounded_secret_string(
    path: &Path,
    max_bytes: u64,
    label: &str,
) -> Result<Zeroizing<String>, String> {
    let (file, meta) = open_regular_verified(path, label)?;
    if meta.len() > max_bytes {
        return Err(format!(
            "{label} exceeds maximum allowed size ({max_bytes} bytes)"
        ));
    }
    let mut raw = Zeroizing::new(Vec::new());
    let mut limited = file.take(max_bytes.saturating_add(1));
    limited.read_to_end(&mut raw).map_err(|e| e.to_string())?;
    if (raw.len() as u64) > max_bytes {
        return Err(format!(
            "{label} exceeds maximum allowed size ({max_bytes} bytes)"
        ));
    }
    match String::from_utf8(std::mem::take(&mut *raw)) {
        Ok(s) => Ok(Zeroizing::new(s)),
        Err(e) => {
            let mut bad = e.into_bytes();
            bad.zeroize();
            Err(format!("{label} invalid UTF-8"))
        }
    }
}

fn sync_parent_dir(path: &Path) {
    #[cfg(unix)]
    {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn paths_collide(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    if let (Ok(ca), Ok(cb)) = (fs::canonicalize(a), fs::canonicalize(b)) {
        if ca == cb {
            return true;
        }
    }
    let parent_name = |p: &Path| -> Option<(PathBuf, std::ffi::OsString)> {
        let name = p.file_name()?.to_os_string();
        let parent = p
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        Some((fs::canonicalize(parent).ok()?, name))
    };
    if let (Some(pa), Some(pb)) = (parent_name(a), parent_name(b)) {
        if pa == pb {
            return true;
        }
    }
    false
}

fn decode_hex_exact(hex: &str, expected_bytes: usize, label: &str) -> Result<Vec<u8>, String> {
    if hex.len() != expected_bytes * 2 {
        return Err(format!(
            "{label} must be exactly {} hex chars ({expected_bytes} bytes)",
            expected_bytes * 2
        ));
    }
    hex_decode(hex).map_err(|e| format!("{label}: {e}"))
}

fn main() -> ExitCode {
    let mut args = ZeroizingArgs(env::args().skip(1).collect());
    if args.0.is_empty() {
        usage();
        return ExitCode::from(2);
    }
    let cmd = args.0[0].clone();
    let res = match cmd.as_str() {
        "seal" => cmd_seal(&mut args.0[1..]),
        "health" => cmd_health(&args.0[1..]),
        "scrub" => cmd_scrub(&args.0[1..]),
        "unlock" => cmd_unlock(&mut args.0[1..]),
        "keygen-pqc" => cmd_keygen_pqc(&args.0[1..]),
        "sign-wasm" => cmd_sign_wasm(&args.0[1..]),
        "verify-wasm" => cmd_verify_wasm(&args.0[1..]),
        "kat" => {
            if args.0.len() > 1 {
                Err("kat takes no arguments".into())
            } else {
                cmd_kat()
            }
        }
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

fn cmd_seal(args: &mut [String]) -> Result<(), String> {
    let mut in_path: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut kind_str: Option<String> = None;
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
                if in_path.is_some() {
                    return Err("duplicate --in flag".into());
                }
                i += 1;
                in_path = Some(PathBuf::from(args.get(i).ok_or("--in requires path")?));
            }
            "--out" => {
                if out_path.is_some() {
                    return Err("duplicate --out flag".into());
                }
                i += 1;
                out_path = Some(PathBuf::from(args.get(i).ok_or("--out requires path")?));
            }
            "--type" => {
                if kind_str.is_some() {
                    return Err("duplicate --type flag".into());
                }
                i += 1;
                kind_str = Some(args.get(i).ok_or("--type requires value")?.clone());
            }
            "--round" => {
                if current_round.is_some() {
                    return Err("duplicate --round flag".into());
                }
                i += 1;
                current_round = Some(
                    args.get(i)
                        .ok_or("--round requires u64")?
                        .parse::<u64>()
                        .map_err(|_| "invalid --round")?,
                );
            }
            "--passphrase" => {
                if passphrase.is_some() {
                    return Err("duplicate --passphrase flag".into());
                }
                i += 1;
                let slot = args.get_mut(i).ok_or("--passphrase requires value")?;
                let pw = std::mem::take(slot);
                passphrase = Some(Zeroizing::new(pw));
            }
            "--wasm" => {
                if wasm_path.is_some() {
                    return Err("duplicate --wasm flag".into());
                }
                i += 1;
                wasm_path = Some(PathBuf::from(args.get(i).ok_or("--wasm requires path")?));
            }
            "--wasm-sig-json" => {
                if wasm_sig_path.is_some() {
                    return Err("duplicate --wasm-sig-json flag".into());
                }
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
                if pk_override.is_some() {
                    return Err("duplicate --pk-hex flag".into());
                }
                i += 1;
                let hex = args.get(i).ok_or("--pk-hex requires 192 hex chars")?;
                let bytes = decode_hex_exact(hex, 96, "--pk-hex")?;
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
    let entry_type = match kind_str.as_deref().unwrap_or("text") {
        "text" => EntryType::TextUtf8,
        "jpeg" => EntryType::Jpeg,
        "video" => EntryType::Video,
        _ => return Err("type must be text|jpeg|video".into()),
    };
    let name = in_p
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or("input filename must be valid UTF-8")?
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

    let out_obj = SealCliOutput {
        status: "sealed",
        out: out_p.display().to_string(),
        zip_bytes: sealed.output_zip_bytes,
        unlock_round: sealed.manifest.core.unlock_round,
        unlock_utc_unix: sealed.manifest.core.unlock_utc_unix,
        tier: sealed.manifest.core.geometry_tier,
        embedded_wasm: sealed.manifest.core.embedded_wasm.is_some(),
        recovery_sheet: sealed.recovery_sheet,
    };
    let rendered = Zeroizing::new(serde_json::to_string(&out_obj).map_err(|e| e.to_string())?);
    println!("{}", *rendered);
    Ok(())
}

fn cmd_health(args: &[String]) -> Result<(), String> {
    let mut in_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--in" => {
                if in_path.is_some() {
                    return Err("duplicate --in flag".into());
                }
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
                if out_path.is_some() {
                    return Err("duplicate --out flag".into());
                }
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

fn cmd_unlock(args: &mut [String]) -> Result<(), String> {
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
                if sig_hex.is_some() {
                    return Err("duplicate --sig-hex flag".into());
                }
                i += 1;
                sig_hex = Some(args.get(i).ok_or("--sig-hex requires value")?.clone());
            }
            "--out-dir" => {
                if out_dir.is_some() {
                    return Err("duplicate --out-dir flag".into());
                }
                i += 1;
                out_dir = Some(PathBuf::from(args.get(i).ok_or("--out-dir requires path")?));
            }
            "--passphrase" => {
                if passphrase.is_some() {
                    return Err("duplicate --passphrase flag".into());
                }
                i += 1;
                let slot = args.get_mut(i).ok_or("--passphrase requires value")?;
                let pw = std::mem::take(slot);
                passphrase = Some(Zeroizing::new(pw));
            }
            "--recovery-file" => {
                if recovery_file.is_some() {
                    return Err("duplicate --recovery-file flag".into());
                }
                i += 1;
                recovery_file = Some(PathBuf::from(
                    args.get(i).ok_or("--recovery-file requires path")?,
                ));
            }
            "--pk-hex" => {
                if pk_override.is_some() {
                    return Err("duplicate --pk-hex flag".into());
                }
                i += 1;
                let hex = args.get(i).ok_or("--pk-hex requires 192 hex chars")?;
                let bytes = decode_hex_exact(hex, 96, "--pk-hex")?;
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
    let sig_str = sig_hex.ok_or("missing --sig-hex")?;
    let sig_bytes: [u8; 48] = decode_hex_exact(&sig_str, 48, "--sig-hex")?
        .try_into()
        .map_err(|_| "--sig-hex must decode to 48 bytes")?;
    let out_d = out_dir.ok_or("missing --out-dir")?;

    let sheet_lines: Option<ZeroizingSheet> = if let Some(rf) = recovery_file {
        let text = read_bounded_secret_string(&rf, MAX_CLI_RECOVERY_BYTES, "--recovery-file")?;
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
                if out_seed.is_some() {
                    return Err("duplicate --out-seed flag".into());
                }
                i += 1;
                out_seed = Some(PathBuf::from(
                    args.get(i).ok_or("--out-seed requires path")?,
                ));
            }
            "--out-pub" => {
                if out_pub.is_some() {
                    return Err("duplicate --out-pub flag".into());
                }
                i += 1;
                out_pub = Some(PathBuf::from(args.get(i).ok_or("--out-pub requires path")?));
            }
            other => return Err(format!("unknown flag: {other}")),
        }
        i += 1;
    }
    let seed_p = out_seed.ok_or("missing --out-seed")?;
    let pub_p = out_pub.ok_or("missing --out-pub")?;
    if paths_collide(&seed_p, &pub_p) {
        return Err("--out-seed and --out-pub must be distinct paths".into());
    }

    let (kp, raw_seed) = DualPqKeypair::generate_with_packed_seed().map_err(|e| e.to_string())?;
    let seed = Zeroizing::new(raw_seed);
    {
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
    sync_parent_dir(&seed_p);

    let pk = kp.public_key();
    let pub_json = serde_json::json!({
        "ROCINTIME_RELEASE_MLDSA65_PK_HEX": hex_encode(&pk.mldsa65_pk),
        "ROCINTIME_RELEASE_SLH_DSA_PK_HEX": hex_encode(&pk.slh_dsa_pk),
    });
    let pub_bytes = serde_json::to_vec_pretty(&pub_json).map_err(|e| e.to_string())?;
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        let mut f = opts.open(&pub_p).map_err(|e| e.to_string())?;
        f.write_all(&pub_bytes).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    sync_parent_dir(&pub_p);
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
                if seed_path.is_some() {
                    return Err("duplicate --seed flag".into());
                }
                i += 1;
                seed_path = Some(PathBuf::from(args.get(i).ok_or("--seed requires path")?));
            }
            "--wasm" => {
                if wasm_path.is_some() {
                    return Err("duplicate --wasm flag".into());
                }
                i += 1;
                wasm_path = Some(PathBuf::from(args.get(i).ok_or("--wasm requires path")?));
            }
            "--out-sig" => {
                if out_sig.is_some() {
                    return Err("duplicate --out-sig flag".into());
                }
                i += 1;
                out_sig = Some(PathBuf::from(args.get(i).ok_or("--out-sig requires path")?));
            }
            other => return Err(format!("unknown flag: {other}")),
        }
        i += 1;
    }
    let sp = seed_path.ok_or("missing --seed")?;
    let (mut seed_file, seed_meta) = open_regular_verified(&sp, "--seed")?;
    if seed_meta.len() != DUAL_PQ_PACKED_SEED_LEN as u64 {
        return Err("seed file must be exactly 80 bytes".into());
    }
    let mut seed_arr = Zeroizing::new([0u8; DUAL_PQ_PACKED_SEED_LEN]);
    seed_file
        .read_exact(seed_arr.as_mut_slice())
        .map_err(|e| format!("failed to read 80-byte seed: {e}"))?;
    let mut extra = [0u8; 1];
    if seed_file.read(&mut extra).map_err(|e| e.to_string())? != 0 {
        return Err("seed file must be exactly 80 bytes".into());
    }
    let kp = DualPqKeypair::from_packed_seed(&seed_arr);

    let wasm = read_bounded(
        &wasm_path.ok_or("missing --wasm")?,
        MAX_CLI_WASM_BYTES,
        "--wasm",
    )?;
    if wasm.len() < 8 || &wasm[0..4] != b"\x00asm" || wasm[4..8] != [1, 0, 0, 0] {
        return Err("WASM file missing valid WebAssembly v1 magic/version header".into());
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
    sync_parent_dir(&out_p);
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
                if pub_path.is_some() {
                    return Err("duplicate --pub flag".into());
                }
                i += 1;
                pub_path = Some(PathBuf::from(args.get(i).ok_or("--pub requires path")?));
            }
            "--wasm" => {
                if wasm_path.is_some() {
                    return Err("duplicate --wasm flag".into());
                }
                i += 1;
                wasm_path = Some(PathBuf::from(args.get(i).ok_or("--wasm requires path")?));
            }
            "--sig" => {
                if sig_path.is_some() {
                    return Err("duplicate --sig flag".into());
                }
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
    if wasm.len() < 8 || &wasm[0..4] != b"\x00asm" || wasm[4..8] != [1, 0, 0, 0] {
        return Err("WASM file missing valid WebAssembly v1 magic/version header".into());
    }
    if let Some(sz_val) = sig_val.get("wasm_size_bytes") {
        let sz = sz_val
            .as_u64()
            .ok_or("wasm_size_bytes must be an unsigned integer")?;
        if sz != wasm.len() as u64 {
            return Err("WASM byte size mismatch".into());
        }
    }

    let expected_sha = sig_val["wasm_sha512_hex"]
        .as_str()
        .ok_or("missing wasm_sha512_hex")?;
    if expected_sha.len() != 128 || !expected_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid wasm_sha512_hex".into());
    }
    let expected_sha_lower = expected_sha.to_ascii_lowercase();
    let actual_sha: [u8; 64] = Sha512::digest(&wasm).into();
    let actual_sha_hex = hex_encode(&actual_sha);
    if !ct_eq(actual_sha_hex.as_bytes(), expected_sha_lower.as_bytes()) {
        return Err("WASM SHA-512 mismatch".into());
    }

    let mldsa_pk_hex = pub_val["ROCINTIME_RELEASE_MLDSA65_PK_HEX"]
        .as_str()
        .ok_or("missing ROCINTIME_RELEASE_MLDSA65_PK_HEX")?;
    let slh_pk_hex = pub_val["ROCINTIME_RELEASE_SLH_DSA_PK_HEX"]
        .as_str()
        .ok_or("missing ROCINTIME_RELEASE_SLH_DSA_PK_HEX")?;
    let mldsa_sig_hex = sig_val["mldsa65_sig_hex"]
        .as_str()
        .ok_or("missing mldsa65_sig_hex")?;
    let slh_sig_hex = sig_val["slh_dsa_sha2_128s_sig_hex"]
        .as_str()
        .ok_or("missing slh_dsa_sha2_128s_sig_hex")?;

    let pk = DualPqPublicKey {
        mldsa65_pk: decode_hex_exact(mldsa_pk_hex, MLDSA65_PK_LEN, "mldsa65_pk")?,
        slh_dsa_pk: decode_hex_exact(slh_pk_hex, SLH_DSA_SHA2_128S_PK_LEN, "slh_dsa_pk")?,
    };
    let sig = DualPqSignature {
        mldsa65_sig: decode_hex_exact(mldsa_sig_hex, MLDSA65_SIG_LEN, "mldsa65_sig")?,
        slh_dsa_sig: decode_hex_exact(slh_sig_hex, SLH_DSA_SHA2_128S_SIG_LEN, "slh_dsa_sig")?,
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

    // 1. drand quicknet round 1000 tlock-IBE KAT
    let ibe = &v["drand_quicknet_round_1000_ibe"];
    let round = ibe["round"].as_u64().ok_or("missing round")?;
    let round_utc = ibe["round_utc_unix"]
        .as_u64()
        .ok_or("missing round_utc_unix")?;
    if checked_quicknet_round_to_unix(round) != Some(round_utc) {
        return Err("KAT round_utc_unix mismatch".into());
    }
    let sig: [u8; 48] = decode_hex_exact(
        ibe["signature_g1_hex"]
            .as_str()
            .ok_or("missing signature_g1_hex")?,
        48,
        "signature_g1_hex",
    )?
    .try_into()
    .map_err(|_| "bad sig len")?;
    let expected_rand = ibe["randomness_sha256_hex"]
        .as_str()
        .ok_or("missing randomness_sha256_hex")?;
    let actual_rand: [u8; 32] = Sha256::digest(sig).into();
    if !ct_eq(
        hex_encode(&actual_rand).as_bytes(),
        expected_rand.as_bytes(),
    ) {
        return Err("KAT drand randomness SHA-256 mismatch".into());
    }
    let k_time: [u8; 32] = decode_hex_exact(
        ibe["k_time_hex"].as_str().ok_or("missing k_time_hex")?,
        32,
        "k_time_hex",
    )?
    .try_into()
    .map_err(|_| "bad k_time len")?;
    let sigma: [u8; 32] = decode_hex_exact(
        ibe["sigma_hex"].as_str().ok_or("missing sigma_hex")?,
        32,
        "sigma_hex",
    )?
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
    if !ct_eq(hex_encode(&ct.u).as_bytes(), expected_u.as_bytes())
        || !ct_eq(hex_encode(&ct.v).as_bytes(), expected_v.as_bytes())
        || !ct_eq(hex_encode(&ct.w).as_bytes(), expected_w.as_bytes())
    {
        return Err("KAT IBE ciphertext mismatch".into());
    }
    let dec = BlsfulBackend::ibe_unseal(&DRAND_PUBLIC_KEY_G2, round, &sig, &ct)
        .map_err(|e| e.to_string())?;
    if !ct_eq(dec.as_slice(), &k_time) {
        return Err("KAT IBE unseal mismatch".into());
    }

    // 2. Recovery sheet Crockford Base32 + CRC-16 KAT
    let rc = &v["recovery_sheet_crc16"];
    let rc_secret: [u8; 32] = decode_hex_exact(
        rc["secret_hex"].as_str().ok_or("missing secret_hex")?,
        32,
        "secret_hex",
    )?
    .try_into()
    .map_err(|_| "bad secret_hex len")?;
    let expected_lines: Vec<&str> = rc["lines"]
        .as_array()
        .ok_or("missing recovery lines")?
        .iter()
        .map(|x| x.as_str().ok_or("non-string recovery line"))
        .collect::<Result<Vec<_>, _>>()?;
    if expected_lines.len() != 4 {
        return Err("KAT recovery_sheet_crc16 must have 4 lines".into());
    }
    let formatted = format_recovery_sheet(&rc_secret);
    for idx in 0..4 {
        if !ct_eq(formatted[idx].as_bytes(), expected_lines[idx].as_bytes()) {
            return Err("KAT recovery_sheet_crc16 format mismatch".into());
        }
    }
    let parsed_rc = parse_recovery_sheet(&formatted).map_err(|e| e.to_string())?;
    if !ct_eq(parsed_rc.as_slice(), &rc_secret) {
        return Err("KAT recovery_sheet_crc16 parse mismatch".into());
    }

    // 3. Argon2id + HKDF-SHA-512 + Dual-AEAD KAT
    let a2 = &v["argon2id_hkdf_dual_aead"];
    let pw = a2["passphrase_utf8"]
        .as_str()
        .ok_or("missing passphrase_utf8")?;
    let salt: [u8; 32] = decode_hex_exact(
        a2["salt_hex"].as_str().ok_or("missing salt_hex")?,
        32,
        "salt_hex",
    )?
    .try_into()
    .map_err(|_| "bad salt len")?;
    let cfg = Argon2Config {
        m_kib: u32::try_from(a2["m_kib"].as_u64().ok_or("missing m_kib")?)
            .map_err(|_| "bad m_kib")?,
        t_cost: u32::try_from(a2["t_cost"].as_u64().ok_or("missing t_cost")?)
            .map_err(|_| "bad t_cost")?,
        p_lanes: u32::try_from(a2["p_lanes"].as_u64().ok_or("missing p_lanes")?)
            .map_err(|_| "bad p_lanes")?,
    };
    let a2_out = derive_argon2id(pw.as_bytes(), &salt, cfg).map_err(|e| e.to_string())?;
    let expected_a2 = a2["expected_argon2id_hex"]
        .as_str()
        .ok_or("missing expected_argon2id_hex")?;
    if !ct_eq(
        hex_encode(a2_out.as_slice()).as_bytes(),
        expected_a2.as_bytes(),
    ) {
        return Err("KAT Argon2id digest mismatch".into());
    }
    let hkdf_info = a2["hkdf_info_utf8"]
        .as_str()
        .ok_or("missing hkdf_info_utf8")?;
    let aad = a2["aad_utf8"].as_str().ok_or("missing aad_utf8")?;
    let pt = a2["plaintext_utf8"]
        .as_str()
        .ok_or("missing plaintext_utf8")?;
    let expected_ct = a2["expected_dual_ct_hex"]
        .as_str()
        .ok_or("missing expected_dual_ct_hex")?;
    let dk = DualKey::derive(a2_out.as_slice(), &salt, hkdf_info.as_bytes());
    let ct_dual = seal_small(&dk, aad.as_bytes(), pt.as_bytes()).map_err(|e| e.to_string())?;
    if !ct_eq(hex_encode(&ct_dual).as_bytes(), expected_ct.as_bytes()) {
        return Err("KAT Dual-AEAD ciphertext mismatch".into());
    }
    let pt_back = open_small(&dk, aad.as_bytes(), &ct_dual).map_err(|e| e.to_string())?;
    if !ct_eq(pt_back.as_slice(), pt.as_bytes()) {
        return Err("KAT Dual-AEAD plaintext round-trip mismatch".into());
    }

    // 4. Dual PQC signatures KAT (ML-DSA-65 + SLH-DSA-SHA2-128s)
    let pqc = &v["dual_pqc_signatures"];
    let ctx = pqc["context_utf8"].as_str().ok_or("missing context_utf8")?;
    let msg = pqc["message_utf8"].as_str().ok_or("missing message_utf8")?;
    let mldsa_seed: [u8; 32] = decode_hex_exact(
        pqc["mldsa_seed_hex"]
            .as_str()
            .ok_or("missing mldsa_seed_hex")?,
        32,
        "mldsa_seed_hex",
    )?
    .try_into()
    .map_err(|_| "bad mldsa_seed len")?;
    let slh_sk_seed: [u8; 16] = decode_hex_exact(
        pqc["slh_sk_seed_hex"]
            .as_str()
            .ok_or("missing slh_sk_seed_hex")?,
        16,
        "slh_sk_seed_hex",
    )?
    .try_into()
    .map_err(|_| "bad slh_sk_seed len")?;
    let slh_sk_prf: [u8; 16] = decode_hex_exact(
        pqc["slh_sk_prf_hex"]
            .as_str()
            .ok_or("missing slh_sk_prf_hex")?,
        16,
        "slh_sk_prf_hex",
    )?
    .try_into()
    .map_err(|_| "bad slh_sk_prf len")?;
    let slh_pk_seed: [u8; 16] = decode_hex_exact(
        pqc["slh_pk_seed_hex"]
            .as_str()
            .ok_or("missing slh_pk_seed_hex")?,
        16,
        "slh_pk_seed_hex",
    )?
    .try_into()
    .map_err(|_| "bad slh_pk_seed len")?;
    let kp = DualPqKeypair::from_seeds(&mldsa_seed, &slh_sk_seed, &slh_sk_prf, &slh_pk_seed);
    let pk = kp.public_key();
    let mldsa_pk_sha: [u8; 32] = Sha256::digest(&pk.mldsa65_pk).into();
    if !ct_eq(
        hex_encode(&mldsa_pk_sha).as_bytes(),
        pqc["expected_mldsa_pk_sha256_hex"]
            .as_str()
            .ok_or("missing expected_mldsa_pk_sha256_hex")?
            .as_bytes(),
    ) || !ct_eq(
        hex_encode(&pk.slh_dsa_pk).as_bytes(),
        pqc["expected_slh_pk_hex"]
            .as_str()
            .ok_or("missing expected_slh_pk_hex")?
            .as_bytes(),
    ) {
        return Err("KAT Dual PQC public key mismatch".into());
    }
    let pqc_sig = kp
        .sign_deterministic(msg.as_bytes(), ctx.as_bytes())
        .map_err(|e| e.to_string())?;
    let mldsa_sig_sha: [u8; 32] = Sha256::digest(&pqc_sig.mldsa65_sig).into();
    let slh_sig_sha: [u8; 32] = Sha256::digest(&pqc_sig.slh_dsa_sig).into();
    if !ct_eq(
        hex_encode(&mldsa_sig_sha).as_bytes(),
        pqc["expected_mldsa_sig_sha256_hex"]
            .as_str()
            .ok_or("missing expected_mldsa_sig_sha256_hex")?
            .as_bytes(),
    ) || !ct_eq(
        hex_encode(&slh_sig_sha).as_bytes(),
        pqc["expected_slh_sig_sha256_hex"]
            .as_str()
            .ok_or("missing expected_slh_sig_sha256_hex")?
            .as_bytes(),
    ) || !pk.verify(msg.as_bytes(), ctx.as_bytes(), &pqc_sig)
    {
        return Err("KAT Dual PQC signature mismatch".into());
    }

    println!(r#"{{"kat":"ok","quicknet_round":1000,"sections_verified":4}}"#);
    Ok(())
}
