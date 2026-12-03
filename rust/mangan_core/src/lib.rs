//! **SS Mangan** (セキュリティー・シークレット・マンガン) native core (`libmangan_core.so`).
//!
//! Independent Rust core crate (Q17:A / Q23:A) completely decoupled from `rust/pass_core`
//! so Bucket PASS remains 100% offline with zero network/MPL-2.0 dependencies.

pub mod adblock_engine;
pub mod airlock_sanitizer;
pub mod dns_wire;
pub mod error;
pub mod jni_bridge;
pub mod local_proxy;
pub mod oblivious;
pub mod reranker;
pub mod threat_hash;
pub mod url_policy;
pub mod zeroize_mem;

use std::sync::{Arc, Mutex, OnceLock, RwLock};

use crate::adblock_engine::ManganAdblockEngine;
use crate::error::{ManganError, Result};
use crate::local_proxy::{LoopbackConnectProxy, UpstreamMode};
use crate::threat_hash::LocalThreatHashStore;

/// Process-scoped ephemeral runtime inside `:ss_mangan` (zero persistence to disk).
pub struct ManganRuntime {
    pub adblock: Arc<RwLock<ManganAdblockEngine>>,
    pub threats: Arc<RwLock<LocalThreatHashStore>>,
    pub proxy: Mutex<Option<LoopbackConnectProxy>>,
}

static RUNTIME: OnceLock<ManganRuntime> = OnceLock::new();

pub fn runtime() -> Result<&'static ManganRuntime> {
    if let Some(rt) = RUNTIME.get() {
        return Ok(rt);
    }
    let adblock = ManganAdblockEngine::new(None)?;
    let threats = LocalThreatHashStore::new();
    let rt = ManganRuntime {
        adblock: Arc::new(RwLock::new(adblock)),
        threats: Arc::new(RwLock::new(threats)),
        proxy: Mutex::new(None),
    };
    let _ = RUNTIME.set(rt);
    RUNTIME
        .get()
        .ok_or(ManganError::Internal("runtime_init_failed"))
}

impl ManganRuntime {
    pub fn start_proxy(&self, mode: UpstreamMode) -> Result<u16> {
        let mut guard = self
            .proxy
            .lock()
            .map_err(|_| ManganError::Internal("proxy_lock_poisoned"))?;
        if let Some(existing) = guard.as_ref() {
            existing.set_upstream_mode(mode);
            return Ok(existing.port());
        }
        let proxy = LoopbackConnectProxy::start(
            Arc::clone(&self.adblock),
            Arc::clone(&self.threats),
            mode,
        )?;
        let port = proxy.port();
        *guard = Some(proxy);
        Ok(port)
    }

    pub fn stop_proxy_and_wipe(&self) {
        let proxy = self.proxy.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(mut p) = proxy {
            p.stop();
        }
    }
}
