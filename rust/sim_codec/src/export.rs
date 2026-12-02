//! Pure-Rust metadata-free PNG & APNG exporter + CSV physical telemetry exporter (Q16:A, Idea C).

use std::fmt::Write as _;

use crate::error::{Result, SimCodecError};

pub const MAX_EXPORT_DIM: u32 = 4_096;
pub const MAX_APNG_FRAMES: usize = 600;
pub const MAX_APNG_TOTAL_RGBA_BYTES: usize = 256 * 1024 * 1024; // 256 MiB aggregate cap

#[derive(Clone, Debug, PartialEq)]
pub struct TelemetrySample {
    pub frame_index: u64,
    pub sim_time_s: f64,
    pub quality_tier: &'static str,
    pub active_bodies: u32,
    pub active_particles: u32,
    pub kinetic_energy_j: f64,
    pub potential_energy_j: f64,
    pub thermal_energy_j: f64,
    pub optical_flux_w: f64,
    pub max_temp_k: f64,
    pub frame_ms: f64,
    pub audio_peak_linear: f64,
}

/// Encodes a single RGBA8 frame as a metadata-free PNG (zero EXIF/tEXt/iTXt chunks).
pub fn encode_png_rgba(width: u32, height: u32, rgba: &[u8]) -> Result<Vec<u8>> {
    if width == 0 || height == 0 || width > MAX_EXPORT_DIM || height > MAX_EXPORT_DIM {
        return Err(SimCodecError::InvalidInput(format!(
            "invalid PNG dimensions {width}x{height}"
        )));
    }
    let expected = (width as usize)
        .checked_mul(height as usize)
        .and_then(|v| v.checked_mul(4))
        .ok_or_else(|| SimCodecError::QuotaExceeded("PNG buffer overflow".into()))?;
    if rgba.len() != expected {
        return Err(SimCodecError::InvalidInput(format!(
            "RGBA length {} != expected {}",
            rgba.len(),
            expected
        )));
    }

    let mut out = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut out, width, height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(png::Compression::Fast);
        let mut writer = encoder
            .write_header()
            .map_err(|e| SimCodecError::Encode(format!("PNG header error: {e}")))?;
        writer
            .write_image_data(rgba)
            .map_err(|e| SimCodecError::Encode(format!("PNG write error: {e}")))?;
    }
    Ok(out)
}

/// Encodes an RGBA8 frame sequence into a metadata-free APNG animation (`fps` in 1..=120).
pub fn encode_apng_rgba(width: u32, height: u32, fps: u16, frames: &[&[u8]]) -> Result<Vec<u8>> {
    if width == 0 || height == 0 || width > MAX_EXPORT_DIM || height > MAX_EXPORT_DIM {
        return Err(SimCodecError::InvalidInput(format!(
            "invalid APNG dimensions {width}x{height}"
        )));
    }
    if fps == 0 || fps > 120 {
        return Err(SimCodecError::InvalidInput(format!(
            "invalid APNG fps {fps}"
        )));
    }
    if frames.is_empty() || frames.len() > MAX_APNG_FRAMES {
        return Err(SimCodecError::QuotaExceeded(format!(
            "APNG frame count {} out of range 1..={MAX_APNG_FRAMES}",
            frames.len()
        )));
    }
    let expected = (width as usize)
        .checked_mul(height as usize)
        .and_then(|v| v.checked_mul(4))
        .ok_or_else(|| SimCodecError::QuotaExceeded("APNG buffer overflow".into()))?;
    let total_rgba = expected
        .checked_mul(frames.len())
        .ok_or_else(|| SimCodecError::QuotaExceeded("APNG total bytes overflow".into()))?;
    if total_rgba > MAX_APNG_TOTAL_RGBA_BYTES {
        return Err(SimCodecError::QuotaExceeded(format!(
            "APNG aggregate raw bytes {total_rgba} exceeds 256 MiB ceiling"
        )));
    }
    for (idx, frame) in frames.iter().enumerate() {
        if frame.len() != expected {
            return Err(SimCodecError::InvalidInput(format!(
                "APNG frame {idx} length {} != expected {expected}",
                frame.len()
            )));
        }
    }

    let mut out = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut out, width, height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(png::Compression::Fast);
        encoder
            .set_animated(frames.len() as u32, 0)
            .map_err(|e| SimCodecError::Encode(format!("APNG animation header error: {e}")))?;
        encoder
            .set_frame_delay(1, fps)
            .map_err(|e| SimCodecError::Encode(format!("APNG frame delay error: {e}")))?;
        let mut writer = encoder
            .write_header()
            .map_err(|e| SimCodecError::Encode(format!("APNG write header error: {e}")))?;
        for frame in frames {
            writer
                .write_image_data(frame)
                .map_err(|e| SimCodecError::Encode(format!("APNG frame write error: {e}")))?;
        }
        writer
            .finish()
            .map_err(|e| SimCodecError::Encode(format!("APNG finish error: {e}")))?;
    }
    Ok(out)
}

fn sanitize_csv_cell(s: &str) -> String {
    let filtered: String = s
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .take(64)
        .collect();
    // Strip leading '-' to prevent spreadsheet formula injection (e.g. "-1+1", "-cmd|...")
    let clean = filtered.trim_start_matches('-');
    if clean.is_empty() {
        "unknown".to_string()
    } else {
        clean.to_string()
    }
}

fn safe_f64(v: f64) -> f64 {
    if !v.is_finite() || v == 0.0 {
        0.0
    } else {
        v
    }
}

/// Encodes physical telemetry time-series as strict RFC-4180 CSV with formula-injection protection.
pub fn encode_telemetry_csv(preset_id: &str, samples: &[TelemetrySample]) -> String {
    let cap = 128usize.saturating_add(samples.len().saturating_mul(112));
    let mut out = String::with_capacity(cap.min(16 * 1024 * 1024));
    out.push_str(
        "preset_id,frame_index,sim_time_s,quality_tier,active_bodies,active_particles,kinetic_energy_j,potential_energy_j,thermal_energy_j,optical_flux_w,max_temp_k,frame_ms,audio_peak_linear\n",
    );
    let safe_preset = sanitize_csv_cell(preset_id);
    for s in samples {
        let safe_tier = sanitize_csv_cell(s.quality_tier);
        let _ = writeln!(
            &mut out,
            "{},{},{:.6},{},{},{},{:.4},{:.4},{:.4},{:.4},{:.2},{:.3},{:.5}",
            safe_preset,
            s.frame_index,
            safe_f64(s.sim_time_s),
            safe_tier,
            s.active_bodies,
            s.active_particles,
            safe_f64(s.kinetic_energy_j),
            safe_f64(s.potential_energy_j),
            safe_f64(s.thermal_energy_j),
            safe_f64(s.optical_flux_w),
            safe_f64(s.max_temp_k),
            safe_f64(s.frame_ms),
            safe_f64(s.audio_peak_linear),
        );
    }
    out
}
