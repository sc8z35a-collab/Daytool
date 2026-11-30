//! Symmetric layer: dual AEAD primitive and the chunked `.vp26` container.

pub mod container;
pub mod dual;

use std::time::Instant;

use crate::error::Result;

pub use dual::DualKey;

/// Measures the dual-AEAD container throughput on this device (MiB/s), encrypting
/// `mib` MiB in memory. Used to estimate how long a media import will take.
pub fn benchmark_throughput(mib: usize) -> Result<f64> {
    let mib = mib.clamp(1, 64);
    let dek = crate::secure::SecureBuf::random(64)?;
    let chunk = vec![0x5au8; container::CHUNK];
    let started = Instant::now();
    let mut w = container::ContainerWriter::create(std::io::sink(), dek.as_slice(), [0u8; 16])?;
    for _ in 0..(mib * 4) {
        w.write(&chunk)?;
    }
    w.finish()?;
    let secs = started.elapsed().as_secs_f64().max(1e-6);
    Ok(mib as f64 / secs)
}
