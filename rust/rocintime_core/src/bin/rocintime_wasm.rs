//! Idea 2 + Idea 13: Self-contained `wasm32-wasip2` constant-RAM streaming decryptor module
//! (`decryptor.wasm`).
//!
//! Built with `--target wasm32-wasip2 --no-default-features` (zero threads, zero network,
//! zero JNI). Streams one Super-Stripe at a time (`<= ~220 MiB` peak linear memory even for
//! 10 GiB+ video capsules under 32-bit WASI!), and supports:
//! - Normal + ZIP-bypass carving recovery
//! - Multi-copy merge rescue (pass `--in` multiple times)
//! - Passphrase (`--passphrase`), 4-line paper recovery sheet (`--recovery-file`), or Timelock-Only
//! - Non-decrypting parallel health scan (`--health`)
//! - Least-privilege WASI execution (`wasmtime --dir=/in --dir=/out rocintime_wasm.wasm ...`)

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use rocintime_core::capsule::{hex_decode, UnlockSecret};
use rocintime_core::params::LockDuration;
use rocintime_core::streaming::{inspect_file_summary_streaming, unlock_files_streaming};
use zeroize::{Zeroize, Zeroizing};

const MAX_RECOVERY_FILE_BYTES: u64 = 64 * 1024;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("rocintime_wasm error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn read_recovery_file(path: &Path) -> Result<[String; 4], String> {
    let meta = fs::metadata(path).map_err(|e| e.to_string())?;
    if meta.len() > MAX_RECOVERY_FILE_BYTES {
        return Err("recovery file exceeds 64 KiB safety limit".into());
    }
    let text = Zeroizing::new(fs::read_to_string(path).map_err(|e| e.to_string())?);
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
    let arr = [
        lines[0].clone(),
        lines[1].clone(),
        lines[2].clone(),
        lines[3].clone(),
    ];
    for l in &mut lines {
        l.zeroize();
    }
    Ok(arr)
}

fn run(args: &[String]) -> Result<(), String> {
    let mut inputs: Vec<PathBuf> = Vec::new();
    let mut out_dir: Option<PathBuf> = None;
    let mut sig_hex: Option<String> = None;
    let mut passphrase: Option<Zeroizing<String>> = None;
    let mut recovery_file: Option<PathBuf> = None;
    let mut pk_override: Option<[u8; 96]> = None;
    let mut health_only = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--in" => {
                i += 1;
                inputs.push(PathBuf::from(args.get(i).ok_or("--in requires path")?));
            }
            "--out-dir" => {
                i += 1;
                out_dir = Some(PathBuf::from(args.get(i).ok_or("--out-dir requires path")?));
            }
            "--sig-hex" => {
                i += 1;
                sig_hex = Some(args.get(i).ok_or("--sig-hex requires value")?.clone());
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
                let b = hex_decode(args.get(i).ok_or("--pk-hex requires 192 hex")?)
                    .map_err(|e| e.to_string())?;
                pk_override = Some(b.try_into().map_err(|_| "--pk-hex must be 96 bytes")?);
            }
            "--health" => health_only = true,
            other => return Err(format!("unknown arg: {other}")),
        }
        i += 1;
    }

    if inputs.is_empty() {
        return Err("missing --in".into());
    }

    if health_only {
        if sig_hex.is_some() || out_dir.is_some() || passphrase.is_some() || recovery_file.is_some()
        {
            return Err("--health cannot be combined with unlock flags".into());
        }
        let h = inspect_file_summary_streaming(&inputs[0]).map_err(|e| e.to_string())?;
        println!("{}", serde_json::to_string(&h).map_err(|e| e.to_string())?);
        return Ok(());
    }

    if passphrase.is_some() && recovery_file.is_some() {
        return Err("cannot specify both --passphrase and --recovery-file".into());
    }

    let sig: [u8; 48] = hex_decode(&sig_hex.ok_or("missing --sig-hex")?)
        .map_err(|e| e.to_string())?
        .try_into()
        .map_err(|_| "sig must be 48 bytes")?;
    let out_d = out_dir.ok_or("missing --out-dir")?;

    let mut sheet_lines = match recovery_file {
        Some(ref p) => Some(read_recovery_file(p)?),
        None => None,
    };
    let secret = if let Some(ref lines) = sheet_lines {
        UnlockSecret::RecoverySheet(lines)
    } else if let Some(ref pw) = passphrase {
        UnlockSecret::Passphrase(pw.as_bytes())
    } else {
        UnlockSecret::TimelockOnly
    };

    let path_refs: Vec<&Path> = inputs.iter().map(PathBuf::as_path).collect();
    let unlock_res = unlock_files_streaming(
        &path_refs,
        &sig,
        secret,
        LockDuration::FixedTenYears,
        pk_override,
        &out_d,
        None,
    );
    if let Some(ref mut arr) = sheet_lines {
        for s in arr.iter_mut() {
            s.zeroize();
        }
    }
    let unlocked = unlock_res.map_err(|e| e.to_string())?;

    println!(
        "{}",
        serde_json::json!({
            "status": "unlocked_by_wasm",
            "used_carving": unlocked.used_carving,
            "repaired_shards": unlocked.repaired_shards,
            "files": unlocked.extracted_files,
        })
    );
    Ok(())
}
