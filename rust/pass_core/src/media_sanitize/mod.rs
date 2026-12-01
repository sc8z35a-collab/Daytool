//! Lossless metadata stripping at import time (delegated to `daytool_crypto_common::media_sanitize`).

use std::io::{Read, Seek};

use daytool_crypto_common::media_sanitize as common;
use daytool_crypto_common::CommonError;

pub use daytool_crypto_common::media_sanitize::{
    detect_kind, exif_orientation, report_for_patches, FreePatch, MediaKind, RemovedItem,
    SanitizeReport,
};

use crate::error::{PassError, Result};

/// Byte sink fed by the sanitizers (the encryptor).
pub trait Sink {
    fn put(&mut self, data: &[u8]) -> Result<()>;
}

impl<F: FnMut(&[u8]) -> Result<()>> Sink for F {
    fn put(&mut self, data: &[u8]) -> Result<()> {
        self(data)
    }
}

struct SinkAdapter<'a, S: Sink + ?Sized> {
    inner: &'a mut S,
    err: Option<PassError>,
}

impl<S: Sink + ?Sized> common::Sink for SinkAdapter<'_, S> {
    fn put(&mut self, data: &[u8]) -> daytool_crypto_common::Result<()> {
        match self.inner.put(data) {
            Ok(()) => Ok(()),
            Err(e) => {
                self.err = Some(e);
                Err(CommonError::Cancelled)
            }
        }
    }
}

fn finish<T>(res: daytool_crypto_common::Result<T>, err: Option<PassError>) -> Result<T> {
    if let Some(e) = err {
        return Err(e);
    }
    Ok(res?)
}

pub fn sanitize_jpeg<R: Read, S: Sink + ?Sized>(
    src: R,
    sink: &mut S,
    report: &mut SanitizeReport,
    keep_orientation: bool,
) -> Result<u64> {
    let mut adapter = SinkAdapter {
        inner: sink,
        err: None,
    };
    let res = common::sanitize_jpeg(src, &mut adapter, report, keep_orientation);
    finish(res, adapter.err)
}

pub fn sanitize_png<R: Read, S: Sink + ?Sized>(
    src: R,
    sink: &mut S,
    report: &mut SanitizeReport,
) -> Result<u64> {
    let mut adapter = SinkAdapter {
        inner: sink,
        err: None,
    };
    let res = common::sanitize_png(src, &mut adapter, report);
    finish(res, adapter.err)
}

pub fn plan_isobmff<R: Read + Seek>(r: &mut R) -> Result<Vec<FreePatch>> {
    Ok(common::plan_isobmff(r)?)
}

pub fn copy_with_patches<R: Read + Seek, S: Sink + ?Sized>(
    r: &mut R,
    from: u64,
    patches: &[FreePatch],
    sink: &mut S,
    cancel: &dyn Fn() -> bool,
) -> Result<u64> {
    let mut adapter = SinkAdapter {
        inner: sink,
        err: None,
    };
    let res = common::copy_with_patches(r, from, patches, &mut adapter, cancel);
    finish(res, adapter.err)
}

pub fn copy_text<R: Read, S: Sink + ?Sized>(src: R, sink: &mut S) -> Result<u64> {
    let mut adapter = SinkAdapter {
        inner: sink,
        err: None,
    };
    let res = common::copy_text(src, &mut adapter);
    finish(res, adapter.err)
}

#[cfg(test)]
pub(crate) mod tests;
