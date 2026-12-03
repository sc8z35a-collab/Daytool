//! JNI entry points for `io.github.sc8z35a.daytool.mangan.SsManganNativeBridge`.
//!
//! Mirrors `pass_core/src/jni_bridge.rs` invariants:
//! - Framed byte-array return `[status][payload]` (0 = OK JSON/bytes, 1 = zero-PII error JSON).
//! - Panics are caught via `catch_unwind` and never cross FFI.
//! - Sensitive byte arrays are zeroed in JVM heap immediately after copying to Rust.

use jni::objects::{JByteArray, JClass, JString};
use jni::sys::jbyteArray;
use jni::JNIEnv;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::adblock_engine::ManganAdblockEngine;
use crate::airlock_sanitizer::sanitize_for_airlock;
use crate::dns_wire::{build_dns_query, parse_dns_response_ips, DNS_TYPE_A, DNS_TYPE_AAAA};
use crate::error::{error_json, ManganError, Result};
use crate::local_proxy::UpstreamMode;
use crate::reranker::{rerank_results, RawSearchResult};
use crate::url_policy::{normalize_and_validate_url, validate_resolved_ip};
use crate::zeroize_mem::constant_time_sha256_eq;

fn frame(res: std::thread::Result<Result<Vec<u8>>>) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::new());
    match res {
        Ok(Ok(v)) => {
            let v = Zeroizing::new(v);
            if let Some(cap) = v.len().checked_add(1) {
                if out.try_reserve_exact(cap).is_ok() {
                    out.push(0);
                    out.extend_from_slice(&v);
                    return out;
                }
            }
            out.push(1);
            out.extend_from_slice(br#"{"code":"payload_too_large","reason":"frame_alloc_failed"}"#);
        }
        Ok(Err(e)) => {
            out.push(1);
            out.extend_from_slice(&error_json(&e));
        }
        Err(_) => {
            out.push(1);
            out.extend_from_slice(br#"{"code":"panic","reason":"internal_panic"}"#);
        }
    }
    out
}

const MAX_JNI_PAYLOAD_BYTES: usize = crate::adblock_engine::MAX_FILTER_LIST_BYTES;
const MAX_JNI_METHOD_BYTES: usize = 128;
const MAX_JNI_JSON_BYTES: usize = 4 * 1024 * 1024;
const WIPE_CHUNK_BYTES: usize = 4096;

fn clear_jni_exception(env: &mut JNIEnv) {
    if matches!(env.exception_check(), Ok(true)) {
        let _ = env.exception_clear();
    }
}

fn to_java(env: &mut JNIEnv, bytes: &[u8]) -> jbyteArray {
    clear_jni_exception(env);
    match env.byte_array_from_slice(bytes) {
        Ok(a) => a.into_raw(),
        Err(_) => {
            clear_jni_exception(env);
            std::ptr::null_mut()
        }
    }
}

fn jstr_bounded(env: &mut JNIEnv, s: &JString, max_bytes: usize) -> Result<Zeroizing<String>> {
    if s.is_null() {
        return Ok(Zeroizing::new(String::new()));
    }
    // Check Modified UTF-8 length before allocating/copying into native heap (anti-OOM).
    let raw_env = env.get_raw();
    let utf_len = unsafe {
        let vtable = *raw_env;
        match (*vtable).GetStringUTFLength {
            Some(f) => f(raw_env, s.as_raw()),
            None => -1,
        }
    };
    if env.exception_check().unwrap_or(true) || utf_len < 0 {
        clear_jni_exception(env);
        return Err(ManganError::InvalidInput("jni_string_read_failed"));
    }
    // Modified UTF-8 encodes 4-byte supplementary scalars as 6 bytes; allow 1.5x slack pre-check
    // and enforce exact UTF-8 byte length after CESU-8 -> UTF-8 conversion.
    let pre_limit = max_bytes.saturating_add(max_bytes / 2).saturating_add(6);
    if (utf_len as usize) > pre_limit {
        clear_jni_exception(env);
        return Err(ManganError::PayloadTooLarge("jni_string_too_long"));
    }
    let j = match env.get_string(s) {
        Ok(j) => j,
        Err(_) => {
            clear_jni_exception(env);
            return Err(ManganError::InvalidInput("jni_string_read_failed"));
        }
    };
    let decoded: std::borrow::Cow<'_, str> = (&j).into();
    if decoded.len() > max_bytes {
        clear_jni_exception(env);
        return Err(ManganError::PayloadTooLarge("jni_string_too_long"));
    }
    if decoded.as_bytes().contains(&0) {
        clear_jni_exception(env);
        return Err(ManganError::InvalidInput("jni_string_contains_nul"));
    }
    let out = Zeroizing::new(decoded.into_owned());
    clear_jni_exception(env);
    Ok(out)
}

fn wipe_java_byte_array(env: &mut JNIEnv, arr: &JByteArray, len: usize) {
    let zeros = [0i8; WIPE_CHUNK_BYTES];
    let mut offset = 0usize;
    while offset < len {
        let chunk = (len - offset).min(WIPE_CHUNK_BYTES);
        let Ok(start) = jni::sys::jsize::try_from(offset) else {
            break;
        };
        if env
            .set_byte_array_region(arr, start, &zeros[..chunk])
            .is_err()
        {
            clear_jni_exception(env);
            break;
        }
        offset += chunk;
    }
}

fn take_and_wipe_bytes(env: &mut JNIEnv, arr: &JByteArray) -> Result<Zeroizing<Vec<u8>>> {
    if arr.is_null() {
        return Ok(Zeroizing::new(Vec::new()));
    }
    let raw_len = match env.get_array_length(arr) {
        Ok(n) if n >= 0 => n as usize,
        _ => {
            clear_jni_exception(env);
            return Err(ManganError::InvalidInput("jni_payload_len_failed"));
        }
    };
    if raw_len > MAX_JNI_PAYLOAD_BYTES {
        wipe_java_byte_array(env, arr, raw_len.min(MAX_JNI_PAYLOAD_BYTES));
        return Err(ManganError::PayloadTooLarge("jni_payload_exceeds_16mib"));
    }
    let v = match env.convert_byte_array(arr) {
        Ok(bytes) => Zeroizing::new(bytes),
        Err(_) => {
            clear_jni_exception(env);
            wipe_java_byte_array(env, arr, raw_len);
            return Err(ManganError::InvalidInput("jni_payload_read_failed"));
        }
    };
    if !v.is_empty() {
        wipe_java_byte_array(env, arr, v.len());
    }
    Ok(v)
}

#[derive(Deserialize)]
struct NormalizeUrlReq {
    url: String,
    #[serde(default = "default_true")]
    allow_http_upgrade: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
struct CheckRequestReq {
    url: String,
    #[serde(default)]
    source_url: String,
    #[serde(default = "default_req_type")]
    request_type: String,
}

fn default_req_type() -> String {
    "document".to_string()
}

#[derive(Serialize)]
struct CombinedCheckResp {
    allowed: bool,
    reason: String,
    normalized_url: String,
    host: String,
    registrable_domain: String,
    stripped_tracking_params: usize,
    idn_warning: bool,
}

#[derive(Deserialize)]
struct AirlockReq {
    source_url: String,
}

#[derive(Deserialize)]
struct RerankReq {
    results: Vec<RawSearchResult>,
    #[serde(default)]
    ublacklist_rules: String,
    #[serde(default = "default_true")]
    hide_blocked: bool,
}

#[derive(Deserialize)]
struct ProxyStartReq {
    mode: String,
    #[serde(default)]
    proxy_host: String,
    #[serde(default)]
    proxy_port: u16,
}

#[derive(Deserialize)]
struct DnsBuildReq {
    host: String,
    #[serde(default)]
    aaaa: bool,
}

#[derive(Deserialize)]
struct PutDohIpsReq {
    host: String,
    ips: Vec<String>,
}

#[derive(Deserialize)]
struct ShaVerifyReq {
    expected: String,
    actual: String,
}

fn dispatch(method: &str, json: &str, payload: &[u8]) -> Result<Vec<u8>> {
    match method {
        "normalizeUrl" => {
            let req: NormalizeUrlReq =
                serde_json::from_str(json).map_err(|_| ManganError::InvalidInput("bad_json"))?;
            let verdict = normalize_and_validate_url(&req.url, req.allow_http_upgrade)?;
            serde_json::to_vec(&verdict).map_err(|_| ManganError::Internal("json_encode_failed"))
        }
        "checkRequest" => {
            let req: CheckRequestReq =
                serde_json::from_str(json).map_err(|_| ManganError::InvalidInput("bad_json"))?;
            let verdict = normalize_and_validate_url(&req.url, true)?;
            let rt = crate::runtime()?;
            let threat = rt
                .threats
                .read()
                .map_err(|_| ManganError::Internal("threat_lock_poisoned"))?
                .check(&verdict.host, Some(&verdict.normalized_url));
            if threat.blocked {
                return serde_json::to_vec(&CombinedCheckResp {
                    allowed: false,
                    reason: format!("threat:{}", threat.match_kind),
                    normalized_url: verdict.normalized_url,
                    host: verdict.host,
                    registrable_domain: verdict.registrable_domain,
                    stripped_tracking_params: verdict.stripped_tracking_params,
                    idn_warning: verdict.idn_homograph_warning,
                })
                .map_err(|_| ManganError::Internal("json_encode_failed"));
            }
            let validated_src = if req.source_url.is_empty() {
                None
            } else {
                normalize_and_validate_url(&req.source_url, true)
                    .ok()
                    .map(|v| v.normalized_url)
            };
            let is_top_document = req.request_type.trim().eq_ignore_ascii_case("document");
            let fallback_src = if is_top_document {
                verdict.normalized_url.as_str()
            } else {
                "https://mangan.origin.invalid/"
            };
            let src = validated_src.as_deref().unwrap_or(fallback_src);
            let filter = rt
                .adblock
                .read()
                .map_err(|_| ManganError::Internal("adblock_lock_poisoned"))?
                .check_network(&verdict.normalized_url, src, &req.request_type)?;
            serde_json::to_vec(&CombinedCheckResp {
                allowed: !filter.blocked,
                reason: if filter.blocked {
                    format!("adblock:{}", filter.category)
                } else {
                    "allow".to_string()
                },
                normalized_url: verdict.normalized_url,
                host: verdict.host,
                registrable_domain: verdict.registrable_domain,
                stripped_tracking_params: verdict.stripped_tracking_params,
                idn_warning: verdict.idn_homograph_warning,
            })
            .map_err(|_| ManganError::Internal("json_encode_failed"))
        }
        "sanitizeAirlock" => {
            let req: AirlockReq =
                serde_json::from_str(json).map_err(|_| ManganError::InvalidInput("bad_json"))?;
            let html = std::str::from_utf8(payload)
                .map_err(|_| ManganError::InvalidInput("airlock_invalid_utf8"))?;
            let doc = sanitize_for_airlock(&req.source_url, html)?;
            serde_json::to_vec(&doc).map_err(|_| ManganError::Internal("json_encode_failed"))
        }
        "rerankResults" => {
            let req: RerankReq =
                serde_json::from_str(json).map_err(|_| ManganError::InvalidInput("bad_json"))?;
            if req.results.len() > 2000 {
                return Err(ManganError::PayloadTooLarge("rerank_too_many_results"));
            }
            if req.ublacklist_rules.len() > 256 * 1024 {
                return Err(ManganError::PayloadTooLarge("ublacklist_rules_too_large"));
            }
            let summary = rerank_results(&req.results, &req.ublacklist_rules, req.hide_blocked);
            serde_json::to_vec(&summary).map_err(|_| ManganError::Internal("json_encode_failed"))
        }
        "loadExtraFilters" => {
            let rules = std::str::from_utf8(payload)
                .map_err(|_| ManganError::InvalidInput("filter_invalid_utf8"))?;
            let engine = ManganAdblockEngine::new(Some(rules))?;
            let count = engine.rule_count();
            let rt = crate::runtime()?;
            let mut guard = rt
                .adblock
                .write()
                .map_err(|_| ManganError::Internal("adblock_lock_poisoned"))?;
            *guard = engine;
            serde_json::to_vec(&serde_json::json!({ "ruleCount": count }))
                .map_err(|_| ManganError::Internal("json_encode_failed"))
        }
        "loadThreatFeed" => {
            if payload.len() > MAX_JNI_PAYLOAD_BYTES {
                return Err(ManganError::PayloadTooLarge("threat_feed_exceeds_16mib"));
            }
            let feed = std::str::from_utf8(payload)
                .map_err(|_| ManganError::InvalidInput("threat_feed_invalid_utf8"))?;
            let rt = crate::runtime()?;
            let mut guard = rt
                .threats
                .write()
                .map_err(|_| ManganError::Internal("threat_lock_poisoned"))?;
            let added = guard.load_feed_lines(feed)?;
            serde_json::to_vec(&serde_json::json!({ "added": added, "total": guard.len() }))
                .map_err(|_| ManganError::Internal("json_encode_failed"))
        }
        "startLoopbackProxy" => {
            let req: ProxyStartReq =
                serde_json::from_str(json).map_err(|_| ManganError::InvalidInput("bad_json"))?;
            let mode = match req.mode.as_str() {
                "vpn" => UpstreamMode::VerifiedVpnOnly,
                "fail_closed" => UpstreamMode::FailClosed,
                "http_proxy" => {
                    if !crate::local_proxy::is_valid_proxy_host(&req.proxy_host)
                        || req.proxy_port == 0
                    {
                        return Err(ManganError::InvalidInput("invalid_upstream_proxy"));
                    }
                    UpstreamMode::HttpConnectProxy {
                        host: req.proxy_host,
                        port: req.proxy_port,
                    }
                }
                "socks5_proxy" => {
                    if !crate::local_proxy::is_valid_proxy_host(&req.proxy_host)
                        || req.proxy_port == 0
                    {
                        return Err(ManganError::InvalidInput("invalid_upstream_proxy"));
                    }
                    UpstreamMode::Socks5Proxy {
                        host: req.proxy_host,
                        port: req.proxy_port,
                    }
                }
                _ => return Err(ManganError::InvalidInput("unknown_proxy_mode")),
            };
            let rt = crate::runtime()?;
            let port = rt.start_proxy(mode)?;
            serde_json::to_vec(&serde_json::json!({ "port": port }))
                .map_err(|_| ManganError::Internal("json_encode_failed"))
        }
        "stopProxyAndWipe" => {
            let rt = crate::runtime()?;
            rt.stop_proxy_and_wipe();
            serde_json::to_vec(&serde_json::json!({ "stopped": true }))
                .map_err(|_| ManganError::Internal("json_encode_failed"))
        }
        "proxyStats" => {
            let rt = crate::runtime()?;
            let guard = rt
                .proxy
                .lock()
                .map_err(|_| ManganError::Internal("proxy_lock_poisoned"))?;
            let (allowed, adblock, threat, policy, ssrf, active) = guard
                .as_ref()
                .map(|p| p.snapshot_counters())
                .unwrap_or((0, 0, 0, 0, 0, 0));
            serde_json::to_vec(&serde_json::json!({
                "running": guard.is_some(),
                "allowed": allowed,
                "blockedAdblock": adblock,
                "blockedThreat": threat,
                "blockedPolicy": policy,
                "blockedSsrf": ssrf,
                "active": active,
            }))
            .map_err(|_| ManganError::Internal("json_encode_failed"))
        }
        "buildDnsQuery" => {
            let req: DnsBuildReq =
                serde_json::from_str(json).map_err(|_| ManganError::InvalidInput("bad_json"))?;
            build_dns_query(&req.host, if req.aaaa { DNS_TYPE_AAAA } else { DNS_TYPE_A })
        }
        "parseDnsResponse" => {
            let ips = parse_dns_response_ips(payload)?;
            let mut public_ips = Vec::new();
            for ip in ips {
                if validate_resolved_ip(ip).is_ok() {
                    let s = ip.to_string();
                    if !public_ips.contains(&s) {
                        public_ips.push(s);
                    }
                }
            }
            serde_json::to_vec(&serde_json::json!({ "ips": public_ips }))
                .map_err(|_| ManganError::Internal("json_encode_failed"))
        }
        "putDohIps" => {
            let req: PutDohIpsReq =
                serde_json::from_str(json).map_err(|_| ManganError::InvalidInput("bad_json"))?;
            if req.ips.is_empty() || req.ips.len() > 16 {
                return Err(ManganError::InvalidInput("invalid_doh_ip_count"));
            }
            let mut ips = Vec::with_capacity(req.ips.len());
            for s in &req.ips {
                let ip: std::net::IpAddr = s
                    .parse()
                    .map_err(|_| ManganError::InvalidInput("invalid_ip_string"))?;
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            }
            let rt = crate::runtime()?;
            let guard = rt
                .proxy
                .lock()
                .map_err(|_| ManganError::Internal("proxy_lock_poisoned"))?;
            let Some(proxy) = guard.as_ref() else {
                return Err(ManganError::ProxyError("proxy_not_running"));
            };
            proxy.put_doh_resolution(&req.host, ips)?;
            serde_json::to_vec(&serde_json::json!({ "ok": true }))
                .map_err(|_| ManganError::Internal("json_encode_failed"))
        }
        "verifySha256ConstantTime" => {
            let req: ShaVerifyReq =
                serde_json::from_str(json).map_err(|_| ManganError::InvalidInput("bad_json"))?;
            if req.expected.chars().any(|c| c.is_control())
                || req.actual.chars().any(|c| c.is_control())
            {
                return Err(ManganError::InvalidInput("invalid_sha256_input"));
            }
            let ok = constant_time_sha256_eq(&req.expected, &req.actual);
            serde_json::to_vec(&serde_json::json!({ "match": ok }))
                .map_err(|_| ManganError::Internal("json_encode_failed"))
        }
        _ => Err(ManganError::InvalidInput("unknown_jni_method")),
    }
}

#[no_mangle]
pub extern "system" fn Java_io_github_sc8z35a_daytool_mangan_SsManganNativeBridge_nativeInvoke<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    method: JString<'local>,
    json: JString<'local>,
    payload: JByteArray<'local>,
) -> jbyteArray {
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let p = take_and_wipe_bytes(&mut env, &payload)?;
        let m = jstr_bounded(&mut env, &method, MAX_JNI_METHOD_BYTES)?;
        let j = jstr_bounded(&mut env, &json, MAX_JNI_JSON_BYTES)?;
        dispatch(&m, &j, &p)
    }));
    let framed = frame(res);
    to_java(&mut env, &framed)
}
