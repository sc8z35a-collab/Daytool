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
const MAX_WASM_COPY_INPUTS: usize = 32;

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

fn main() -> ExitCode {
    let mut args = ZeroizingArgs(env::args().skip(1).collect());
    match run(&mut args.0) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("rocintime_wasm error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn read_recovery_file(path: &Path) -> Result<ZeroizingSheet, String> {
    use std::io::Read as _;

    let lmeta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !lmeta.file_type().is_file() {
        return Err("recovery file must be a regular file".into());
    }
    if lmeta.len() > MAX_RECOVERY_FILE_BYTES {
        return Err("recovery file exceeds 64 KiB safety limit".into());
    }
    let file = fs::File::open(path).map_err(|e| e.to_string())?;
    let fmeta = file.metadata().map_err(|e| e.to_string())?;
    if !fmeta.file_type().is_file() {
        return Err("recovery file must be a regular file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if lmeta.dev() != fmeta.dev() || lmeta.ino() != fmeta.ino() {
            return Err("recovery file changed concurrently while opening".into());
        }
    }
    if fmeta.len() > MAX_RECOVERY_FILE_BYTES {
        return Err("recovery file exceeds 64 KiB safety limit".into());
    }
    let mut raw = Zeroizing::new(Vec::new());
    let mut limited = file.take(MAX_RECOVERY_FILE_BYTES.saturating_add(1));
    limited.read_to_end(&mut raw).map_err(|e| e.to_string())?;
    if (raw.len() as u64) > MAX_RECOVERY_FILE_BYTES {
        return Err("recovery file exceeds 64 KiB safety limit".into());
    }
    let text = match String::from_utf8(std::mem::take(&mut *raw)) {
        Ok(s) => Zeroizing::new(s),
        Err(e) => {
            let mut bad = e.into_bytes();
            bad.zeroize();
            return Err("recovery file invalid UTF-8".into());
        }
    };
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
    Ok(arr)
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

fn run(args: &mut [String]) -> Result<(), String> {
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
                if out_dir.is_some() {
                    return Err("duplicate --out-dir flag".into());
                }
                i += 1;
                out_dir = Some(PathBuf::from(args.get(i).ok_or("--out-dir requires path")?));
            }
            "--sig-hex" => {
                if sig_hex.is_some() {
                    return Err("duplicate --sig-hex flag".into());
                }
                i += 1;
                sig_hex = Some(args.get(i).ok_or("--sig-hex requires value")?.clone());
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
                let hex = args.get(i).ok_or("--pk-hex requires 192 hex")?;
                let b = decode_hex_exact(hex, 96, "--pk-hex")?;
                pk_override = Some(b.try_into().map_err(|_| "--pk-hex must be 96 bytes")?);
            }
            "--health" => health_only = true,
            other => return Err(format!("unknown arg: {other}")),
        }
        i += 1;
    }

    if inputs.is_empty() || inputs.len() > MAX_WASM_COPY_INPUTS {
        return Err("number of --in paths out of bounds (1..=32)".into());
    }

    if health_only {
        if inputs.len() != 1
            || sig_hex.is_some()
            || out_dir.is_some()
            || passphrase.is_some()
            || recovery_file.is_some()
            || pk_override.is_some()
        {
            return Err(
                "--health requires a single --in and cannot be combined with unlock flags".into(),
            );
        }
        let h = inspect_file_summary_streaming(&inputs[0]).map_err(|e| e.to_string())?;
        println!("{}", serde_json::to_string(&h).map_err(|e| e.to_string())?);
        return Ok(());
    }

    if passphrase.is_some() && recovery_file.is_some() {
        return Err("cannot specify both --passphrase and --recovery-file".into());
    }

    let sig_str = sig_hex.ok_or("missing --sig-hex")?;
    let sig: [u8; 48] = decode_hex_exact(&sig_str, 48, "--sig-hex")?
        .try_into()
        .map_err(|_| "sig must be 48 bytes")?;
    let out_d = out_dir.ok_or("missing --out-dir")?;

    let sheet_lines = match recovery_file {
        Some(ref p) => Some(read_recovery_file(p)?),
        None => None,
    };
    let secret = if let Some(ref lines) = sheet_lines {
        UnlockSecret::RecoverySheet(&lines.0)
    } else if let Some(ref pw) = passphrase {
        UnlockSecret::Passphrase(pw.as_bytes())
    } else {
        UnlockSecret::TimelockOnly
    };

    let path_refs: Vec<&Path> = inputs.iter().map(PathBuf::as_path).collect();
    let unlocked = unlock_files_streaming(
        &path_refs,
        &sig,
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
            "status": "unlocked_by_wasm",
            "used_carving": unlocked.used_carving,
            "repaired_shards": unlocked.repaired_shards,
            "files": unlocked.extracted_files,
        })
    );
    Ok(())
}
