//! Short-lived loopback HTTP `CONNECT`-only proxy (`127.0.0.1:0`) for `:ss_mangan` WebView.
//!
//! Security invariants:
//! - Strictly binds `127.0.0.1:0` (IPv4 loopback ephemeral port) and closes immediately on `stop()`.
//! - Refuses ALL cleartext HTTP requests (`GET`/`POST`/`PUT` etc.) with `403 Forbidden`.
//! - Permits ONLY `CONNECT <host>:443 HTTP/1.1` (non-443 ports rejected with `403`).
//! - Evaluates `url_policy`, `adblock-rust`, and offline `LocalThreatHashStore` BEFORE dialing.
//! - Rejects any private/loopback/CGNAT/link-local/multicast IP before and after DNS resolution.
//! - Enforces a strict concurrency cap (`MAX_CONCURRENT_TUNNELS`) to mitigate same-profile
//!   loopback abuse/DoS while WebView runs without proxy auth headers.
//! - Zero PII logging: records only numeric counters (allowed/blocked/rejected).

use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::adblock_engine::ManganAdblockEngine;
use crate::error::{ManganError, Result};
use crate::threat_hash::LocalThreatHashStore;
use crate::url_policy::{validate_public_hostname, validate_resolved_ip};

pub const MAX_CONCURRENT_TUNNELS: usize = 48;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const IO_TIMEOUT: Duration = Duration::from_secs(20);
const RELAY_POLL_TIMEOUT: Duration = Duration::from_secs(1);
const HEADER_POLL_SLICE: Duration = Duration::from_millis(250);
const MAX_HEADER_LINE_BYTES: usize = 2048;
const MAX_DOH_IPS_PER_HOST: usize = 16;
const MAX_VPN_DIAL_ATTEMPTS: usize = 4;
const DOH_CACHE_TTL: Duration = Duration::from_secs(300);

type DohCacheEntry = (Vec<IpAddr>, Instant);
type DohCacheMap = std::collections::HashMap<String, DohCacheEntry>;

fn is_loopback_or_unspecified_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified(),
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() {
                return true;
            }
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.is_loopback() || v4.is_unspecified();
            }
            if let Some(v4) = v6.to_ipv4() {
                return v4.is_loopback() || v4.is_unspecified();
            }
            false
        }
    }
}

pub(crate) fn is_valid_proxy_host(host: &str) -> bool {
    if host.is_empty()
        || host.len() > 255
        || !host.is_ascii()
        || host
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#'))
    {
        return false;
    }
    if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return inner.parse::<Ipv6Addr>().is_ok();
    }
    if host.contains('[') || host.contains(']') {
        return false;
    }
    if host.contains(':') {
        return host.parse::<Ipv6Addr>().is_ok();
    }
    if host.parse::<Ipv4Addr>().is_ok() {
        return true;
    }
    let clean = host.strip_suffix('.').unwrap_or(host);
    if clean.is_empty() || clean.contains("..") {
        return false;
    }
    clean.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn is_self_loopback_target(host: &str, port: u16, self_port: u16) -> bool {
    if port != self_port || self_port == 0 {
        return false;
    }
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let clean = unbracketed.trim_end_matches('.');
    if clean.eq_ignore_ascii_case("localhost") || clean.to_ascii_lowercase().ends_with(".localhost")
    {
        return true;
    }
    clean
        .parse::<IpAddr>()
        .map(is_loopback_or_unspecified_ip)
        .unwrap_or(false)
}

fn sanitize_upstream_mode(mode: UpstreamMode, self_port: u16) -> UpstreamMode {
    match &mode {
        UpstreamMode::HttpConnectProxy { host, port }
        | UpstreamMode::Socks5Proxy { host, port } => {
            if !is_valid_proxy_host(host)
                || *port == 0
                || is_self_loopback_target(host, *port, self_port)
            {
                return UpstreamMode::FailClosed;
            }
            mode
        }
        UpstreamMode::VerifiedVpnOnly | UpstreamMode::FailClosed => mode,
    }
}

#[derive(Debug, Clone)]
pub enum UpstreamMode {
    /// Connects via a user-configured upstream HTTP CONNECT proxy (`host:port`).
    HttpConnectProxy { host: String, port: u16 },
    /// Connects via a user-configured upstream SOCKS5 proxy (`host:port`, domain passed to proxy).
    Socks5Proxy { host: String, port: u16 },
    /// Connects over the OS-verified active Android VPN tunnel after strict resolved-IP filtering.
    /// An optional pre-resolved IP map (populated via ODoH/DoH) takes priority over OS DNS.
    VerifiedVpnOnly,
    /// Fail-closed mode (Q21:A): rejects every outbound dial when neither VPN nor proxy is verified.
    FailClosed,
}

#[derive(Debug, Default)]
pub struct ProxyCounters {
    pub allowed_tunnels: AtomicUsize,
    pub blocked_adblock: AtomicUsize,
    pub blocked_threat: AtomicUsize,
    pub blocked_policy: AtomicUsize,
    pub blocked_ssrf: AtomicUsize,
    pub active_tunnels: AtomicUsize,
}

struct ActiveTunnelGuard(Arc<ProxyCounters>);

impl Drop for ActiveTunnelGuard {
    fn drop(&mut self) {
        self.0.active_tunnels.fetch_sub(1, Ordering::AcqRel);
    }
}

pub struct LoopbackConnectProxy {
    port: u16,
    stop_flag: Arc<AtomicBool>,
    counters: Arc<ProxyCounters>,
    upstream: Arc<RwLock<UpstreamMode>>,
    doh_cache: Arc<RwLock<DohCacheMap>>,
    accept_thread: Option<JoinHandle<()>>,
}

impl LoopbackConnectProxy {
    pub fn start(
        adblock: Arc<RwLock<ManganAdblockEngine>>,
        threats: Arc<RwLock<LocalThreatHashStore>>,
        initial_mode: UpstreamMode,
    ) -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|_| ManganError::ProxyError("loopback_bind_failed"))?;
        listener
            .set_nonblocking(true)
            .map_err(|_| ManganError::ProxyError("loopback_nonblocking_failed"))?;
        let port = listener
            .local_addr()
            .map_err(|_| ManganError::ProxyError("loopback_addr_failed"))?
            .port();

        let stop_flag = Arc::new(AtomicBool::new(false));
        let counters = Arc::new(ProxyCounters::default());
        let upstream = Arc::new(RwLock::new(sanitize_upstream_mode(initial_mode, port)));
        let doh_cache = Arc::new(RwLock::new(DohCacheMap::new()));

        let sf = Arc::clone(&stop_flag);
        let cnt = Arc::clone(&counters);
        let up = Arc::clone(&upstream);
        let cache = Arc::clone(&doh_cache);

        let handle = thread::Builder::new()
            .name("mangan-loopback-proxy".to_string())
            .spawn(move || {
                while !sf.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, peer)) => {
                            if !peer.ip().is_loopback() {
                                cnt.blocked_policy.fetch_add(1, Ordering::Relaxed);
                                drop(stream);
                                continue;
                            }
                            let reserved = loop {
                                let cur = cnt.active_tunnels.load(Ordering::Acquire);
                                if cur >= MAX_CONCURRENT_TUNNELS {
                                    break false;
                                }
                                if cnt
                                    .active_tunnels
                                    .compare_exchange_weak(
                                        cur,
                                        cur + 1,
                                        Ordering::AcqRel,
                                        Ordering::Acquire,
                                    )
                                    .is_ok()
                                {
                                    break true;
                                }
                            };
                            if !reserved {
                                cnt.blocked_policy.fetch_add(1, Ordering::Relaxed);
                                let mut s = stream;
                                let _ = s.set_nonblocking(false);
                                let _ = s.set_write_timeout(Some(Duration::from_millis(50)));
                                let _ = s.write_all(
                                    b"HTTP/1.1 429 Too Many Requests\r\nConnection: close\r\n\r\n",
                                );
                                continue;
                            }
                            let ab = Arc::clone(&adblock);
                            let th = Arc::clone(&threats);
                            let ct = Arc::clone(&cnt);
                            let guard = ActiveTunnelGuard(Arc::clone(&cnt));
                            let mode = up
                                .read()
                                .map(|m| m.clone())
                                .unwrap_or(UpstreamMode::FailClosed);
                            let dc = Arc::clone(&cache);
                            let sf_conn = Arc::clone(&sf);
                            if thread::Builder::new()
                                .name("mangan-tunnel".to_string())
                                .spawn(move || {
                                    let _guard = guard;
                                    handle_client(
                                        stream,
                                        ab,
                                        th,
                                        ct.as_ref(),
                                        mode,
                                        dc,
                                        sf_conn,
                                        port,
                                    );
                                })
                                .is_err()
                            {
                                // `guard` was not moved into a running thread on spawn failure; it drops here.
                                cnt.blocked_policy.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(8));
                        }
                        Err(_) => {
                            thread::sleep(Duration::from_millis(15));
                        }
                    }
                }
            })
            .map_err(|_| ManganError::ProxyError("proxy_thread_spawn_failed"))?;

        Ok(Self {
            port,
            stop_flag,
            counters,
            upstream,
            doh_cache,
            accept_thread: Some(handle),
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn set_upstream_mode(&self, mode: UpstreamMode) {
        let mut guard = self.upstream.write().unwrap_or_else(|e| e.into_inner());
        *guard = sanitize_upstream_mode(mode, self.port);
    }

    /// Injects ODoH/DoH-resolved IPs for a hostname after validating every IP against SSRF rules.
    pub fn put_doh_resolution(&self, host: &str, ips: Vec<IpAddr>) -> Result<()> {
        if host.is_empty() || host.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err(ManganError::InvalidInput("invalid_doh_hostname"));
        }
        if host.contains("..") {
            return Err(ManganError::InvalidInput("invalid_doh_hostname"));
        }
        let lower = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
        let unbracketed = lower
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(&lower);
        if unbracketed.parse::<IpAddr>().is_ok() {
            return Err(ManganError::InvalidInput("invalid_doh_hostname"));
        }
        validate_public_hostname(&lower)?;
        if ips.is_empty() || ips.len() > MAX_DOH_IPS_PER_HOST {
            return Err(ManganError::DnsWireError("invalid_resolved_ip_count"));
        }
        let mut deduped = Vec::with_capacity(ips.len());
        for ip in ips {
            validate_resolved_ip(ip)?;
            if !deduped.contains(&ip) {
                deduped.push(ip);
            }
        }
        let mut guard = self
            .doh_cache
            .write()
            .map_err(|_| ManganError::Internal("doh_cache_poisoned"))?;
        let now = Instant::now();
        guard.retain(|_, (_, inserted_at)| now.duration_since(*inserted_at) < DOH_CACHE_TTL);
        if !guard.contains_key(&lower) && guard.len() >= 256 {
            if let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, (_, ts))| *ts)
                .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_key);
            }
        }
        guard.insert(lower, (deduped, now));
        Ok(())
    }

    pub fn snapshot_counters(&self) -> (usize, usize, usize, usize, usize, usize) {
        (
            self.counters.allowed_tunnels.load(Ordering::Relaxed),
            self.counters.blocked_adblock.load(Ordering::Relaxed),
            self.counters.blocked_threat.load(Ordering::Relaxed),
            self.counters.blocked_policy.load(Ordering::Relaxed),
            self.counters.blocked_ssrf.load(Ordering::Relaxed),
            self.counters.active_tunnels.load(Ordering::Relaxed),
        )
    }

    pub fn stop(&mut self) {
        if self.stop_flag.swap(true, Ordering::SeqCst) && self.accept_thread.is_none() {
            return;
        }
        // Clear any volatile DNS cache entries immediately on stop (even if poisoned).
        let mut guard = self.doh_cache.write().unwrap_or_else(|e| e.into_inner());
        guard.clear();
        drop(guard);
        if let Some(h) = self.accept_thread.take() {
            let _ = TcpStream::connect_timeout(
                &SocketAddr::from(([127, 0, 0, 1], self.port)),
                Duration::from_millis(50),
            );
            let _ = h.join();
        }
    }
}

impl Drop for LoopbackConnectProxy {
    fn drop(&mut self) {
        self.stop();
    }
}

fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn parse_http_header_line(raw: &str) -> Option<(&str, &str)> {
    let line = raw
        .strip_suffix("\r\n")
        .or_else(|| raw.strip_suffix('\n'))?;
    if line.is_empty()
        || line.starts_with(' ')
        || line.starts_with('\t')
        || line.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
    {
        return None;
    }
    let (name, val) = line.split_once(':')?;
    if name.is_empty() || !name.bytes().all(is_http_tchar) {
        return None;
    }
    let val = val.trim_matches(|c| c == ' ' || c == '\t');
    Some((name, val))
}

fn host_header_matches_authority(host_val: &str, target_host: &str, target_port: u16) -> bool {
    if let Some((h, p)) = parse_authority(host_val) {
        return h == target_host && p == target_port;
    }
    if target_port != 443 || host_val.is_empty() || host_val.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return false;
    }
    if let Some(inner) = host_val.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return inner
            .parse::<Ipv6Addr>()
            .map(|v6| v6.to_string() == target_host)
            .unwrap_or(false);
    }
    if host_val.contains(':') || host_val.contains('[') || host_val.contains(']') {
        return false;
    }
    let normalized = host_val
        .strip_suffix('.')
        .unwrap_or(host_val)
        .to_ascii_lowercase();
    normalized == target_host
}

enum LineReadResult {
    Line(String),
    TooLong,
    InvalidEncoding,
    EofOrError,
}

/// Reads a single LF-terminated HTTP header line directly from `stream` with a strict
/// byte cap, overall deadline (anti-slowloris), and zero read-ahead buffering so
/// pipelined tunnel payload bytes are never lost.
fn read_header_line_bounded(
    stream: &mut TcpStream,
    max_bytes: usize,
    deadline: Instant,
    stop_flag: Option<&AtomicBool>,
) -> LineReadResult {
    let mut bytes = Vec::with_capacity(128);
    let mut b = [0u8; 1];
    let now = Instant::now();
    if now >= deadline {
        return LineReadResult::EofOrError;
    }
    let mut current_timeout = deadline
        .saturating_duration_since(now)
        .min(HEADER_POLL_SLICE);
    let _ = stream.set_read_timeout(Some(current_timeout));
    let mut last_timeout_set = now;
    loop {
        if stop_flag.is_some_and(|sf| sf.load(Ordering::Relaxed)) {
            return LineReadResult::EofOrError;
        }
        let now = Instant::now();
        if now >= deadline {
            return LineReadResult::EofOrError;
        }
        let remaining = deadline.saturating_duration_since(now);
        let desired = remaining.min(HEADER_POLL_SLICE);
        if desired < current_timeout || last_timeout_set.elapsed() >= HEADER_POLL_SLICE {
            let _ = stream.set_read_timeout(Some(desired));
            current_timeout = desired;
            last_timeout_set = now;
        }
        match stream.read(&mut b) {
            Ok(0) => return LineReadResult::EofOrError,
            Ok(_) => {
                bytes.push(b[0]);
                if bytes.len() > max_bytes {
                    return LineReadResult::TooLong;
                }
                if b[0] == b'\n' {
                    break;
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if Instant::now() >= deadline {
                    return LineReadResult::EofOrError;
                }
                continue;
            }
            Err(_) => return LineReadResult::EofOrError,
        }
    }
    match String::from_utf8(bytes) {
        Ok(s) => LineReadResult::Line(s),
        Err(_) => LineReadResult::InvalidEncoding,
    }
}

fn read_exact_deadline(stream: &mut TcpStream, mut buf: &mut [u8], deadline: Instant) -> bool {
    while !buf.is_empty() {
        let now = Instant::now();
        if now >= deadline {
            return false;
        }
        let remaining = deadline.saturating_duration_since(now);
        let _ = stream.set_read_timeout(Some(remaining));
        match stream.read(buf) {
            Ok(0) => return false,
            Ok(n) => buf = &mut buf[n..],
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return false,
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn handle_client(
    mut client: TcpStream,
    adblock: Arc<RwLock<ManganAdblockEngine>>,
    threats: Arc<RwLock<LocalThreatHashStore>>,
    counters: &ProxyCounters,
    mode: UpstreamMode,
    doh_cache: Arc<RwLock<DohCacheMap>>,
    stop_flag: Arc<AtomicBool>,
    self_port: u16,
) {
    if stop_flag.load(Ordering::Relaxed) {
        return;
    }
    let _ = client.set_nonblocking(false);
    let handshake_deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    let _ = client.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
    let _ = client.set_write_timeout(Some(HANDSHAKE_TIMEOUT));

    let request_line = match read_header_line_bounded(
        &mut client,
        MAX_HEADER_LINE_BYTES,
        handshake_deadline,
        Some(stop_flag.as_ref()),
    ) {
        LineReadResult::Line(l) => l,
        LineReadResult::TooLong => {
            counters.blocked_policy.fetch_add(1, Ordering::Relaxed);
            let _ = client.write_all(b"HTTP/1.1 414 URI Too Long\r\nConnection: close\r\n\r\n");
            return;
        }
        LineReadResult::InvalidEncoding => {
            counters.blocked_policy.fetch_add(1, Ordering::Relaxed);
            let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
            return;
        }
        LineReadResult::EofOrError => return,
    };

    // Drain and validate remaining request headers (anti-smuggling & anti-header-flood).
    let mut header_count = 0usize;
    let mut host_headers: Vec<String> = Vec::with_capacity(1);
    let mut malformed_or_smuggled = false;
    loop {
        match read_header_line_bounded(
            &mut client,
            MAX_HEADER_LINE_BYTES,
            handshake_deadline,
            Some(stop_flag.as_ref()),
        ) {
            LineReadResult::EofOrError => return,
            LineReadResult::TooLong => {
                counters.blocked_policy.fetch_add(1, Ordering::Relaxed);
                let _ = client.write_all(
                    b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n",
                );
                return;
            }
            LineReadResult::InvalidEncoding => {
                counters.blocked_policy.fetch_add(1, Ordering::Relaxed);
                let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
                return;
            }
            LineReadResult::Line(line) => {
                if line == "\r\n" || line == "\n" {
                    break;
                }
                header_count += 1;
                if header_count > 64 {
                    counters.blocked_policy.fetch_add(1, Ordering::Relaxed);
                    let _ = client.write_all(
                        b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n",
                    );
                    return;
                }
                let Some((name, val)) = parse_http_header_line(&line) else {
                    malformed_or_smuggled = true;
                    continue;
                };
                if name.eq_ignore_ascii_case("transfer-encoding")
                    || name.eq_ignore_ascii_case("content-length")
                {
                    malformed_or_smuggled = true;
                    continue;
                }
                if name.eq_ignore_ascii_case("host") {
                    host_headers.push(val.to_string());
                }
            }
        }
    }

    let req_trimmed = request_line
        .strip_suffix("\r\n")
        .or_else(|| request_line.strip_suffix('\n'))
        .unwrap_or(&request_line);
    if req_trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        counters.blocked_policy.fetch_add(1, Ordering::Relaxed);
        let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
        return;
    }
    let parts: Vec<&str> = req_trimmed.split(' ').collect();
    if parts.len() != 3 || (parts[2] != "HTTP/1.1" && parts[2] != "HTTP/1.0") {
        counters.blocked_policy.fetch_add(1, Ordering::Relaxed);
        let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
        return;
    }

    // Strictly enforce HTTPS CONNECT tunneling only — refuse ALL cleartext HTTP methods.
    if parts[0] != "CONNECT" {
        counters.blocked_policy.fetch_add(1, Ordering::Relaxed);
        let _ = client.write_all(
            b"HTTP/1.1 403 Forbidden\r\nX-Mangan-Block: cleartext_prohibited\r\nConnection: close\r\n\r\n",
        );
        return;
    }

    if malformed_or_smuggled {
        counters.blocked_policy.fetch_add(1, Ordering::Relaxed);
        let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
        return;
    }

    let Some((host, port)) = parse_authority(parts[1]) else {
        counters.blocked_policy.fetch_add(1, Ordering::Relaxed);
        let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
        return;
    };

    if (parts[2] == "HTTP/1.1" && host_headers.len() != 1)
        || (parts[2] == "HTTP/1.0" && host_headers.len() > 1)
        || host_headers
            .first()
            .is_some_and(|hv| !host_header_matches_authority(hv, &host, port))
    {
        counters.blocked_policy.fetch_add(1, Ordering::Relaxed);
        let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
        return;
    }

    if port != 443 {
        counters.blocked_policy.fetch_add(1, Ordering::Relaxed);
        let _ = client.write_all(
            b"HTTP/1.1 403 Forbidden\r\nX-Mangan-Block: non_443_prohibited\r\nConnection: close\r\n\r\n",
        );
        return;
    }

    if validate_public_hostname(&host).is_err() {
        counters.blocked_ssrf.fetch_add(1, Ordering::Relaxed);
        let _ = client.write_all(
            b"HTTP/1.1 403 Forbidden\r\nX-Mangan-Block: ssrf_local_blocked\r\nConnection: close\r\n\r\n",
        );
        return;
    }

    // Evaluate offline threat hash blocklist (Q8:A), failing closed if poisoned.
    match threats.read() {
        Ok(th) => {
            if th.check(&host, None).blocked {
                counters.blocked_threat.fetch_add(1, Ordering::Relaxed);
                let _ = client.write_all(
                    b"HTTP/1.1 403 Forbidden\r\nX-Mangan-Block: local_threat_hash\r\nConnection: close\r\n\r\n",
                );
                return;
            }
        }
        Err(_) => {
            counters.blocked_policy.fetch_add(1, Ordering::Relaxed);
            let _ = client.write_all(
                b"HTTP/1.1 503 Service Unavailable\r\nX-Mangan-Block: threat_lock_poisoned\r\nConnection: close\r\n\r\n",
            );
            return;
        }
    }

    // Evaluate adblock-rust tracker/ad rules, failing closed if poisoned.
    match adblock.read() {
        Ok(ab) => {
            if ab.check_host(&host).map(|d| d.blocked).unwrap_or(true) {
                counters.blocked_adblock.fetch_add(1, Ordering::Relaxed);
                let _ = client.write_all(
                    b"HTTP/1.1 403 Forbidden\r\nX-Mangan-Block: adblock_tracker\r\nConnection: close\r\n\r\n",
                );
                return;
            }
        }
        Err(_) => {
            counters.blocked_policy.fetch_add(1, Ordering::Relaxed);
            let _ = client.write_all(
                b"HTTP/1.1 503 Service Unavailable\r\nX-Mangan-Block: adblock_lock_poisoned\r\nConnection: close\r\n\r\n",
            );
            return;
        }
    }

    if stop_flag.load(Ordering::Relaxed) {
        return;
    }

    // Dial upstream strictly under Fail-Closed policy (Q21:A).
    let upstream_stream = match mode {
        UpstreamMode::FailClosed => {
            counters.blocked_policy.fetch_add(1, Ordering::Relaxed);
            let _ = client.write_all(
                b"HTTP/1.1 503 Service Unavailable\r\nX-Mangan-Block: fail_closed_no_egress\r\nConnection: close\r\n\r\n",
            );
            return;
        }
        UpstreamMode::HttpConnectProxy {
            host: p_host,
            port: p_port,
        } => match dial_via_http_connect(&p_host, p_port, &host, port, self_port, &stop_flag) {
            Ok(s) => s,
            Err(_) => {
                let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n");
                return;
            }
        },
        UpstreamMode::Socks5Proxy {
            host: p_host,
            port: p_port,
        } => match dial_via_socks5(&p_host, p_port, &host, port, self_port, &stop_flag) {
            Ok(s) => s,
            Err(_) => {
                let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n");
                return;
            }
        },
        UpstreamMode::VerifiedVpnOnly => {
            let now = Instant::now();
            let resolved_ips = doh_cache
                .read()
                .ok()
                .and_then(|c| {
                    c.get(&host).and_then(|(ips, inserted_at)| {
                        if now.duration_since(*inserted_at) < DOH_CACHE_TTL {
                            Some(ips.clone())
                        } else {
                            None
                        }
                    })
                })
                .unwrap_or_else(|| resolve_and_filter_ips(&host, port));
            let public_ips: Vec<IpAddr> = resolved_ips
                .into_iter()
                .filter(|ip| validate_resolved_ip(*ip).is_ok())
                .take(MAX_VPN_DIAL_ATTEMPTS)
                .collect();
            if public_ips.is_empty() {
                counters.blocked_ssrf.fetch_add(1, Ordering::Relaxed);
                let _ = client.write_all(
                    b"HTTP/1.1 403 Forbidden\r\nX-Mangan-Block: resolved_ip_blocked\r\nConnection: close\r\n\r\n",
                );
                return;
            }
            let mut connected = None;
            for ip in public_ips {
                if stop_flag.load(Ordering::Relaxed) {
                    return;
                }
                if let Ok(s) =
                    TcpStream::connect_timeout(&SocketAddr::new(ip, port), HANDSHAKE_TIMEOUT)
                {
                    connected = Some(s);
                    break;
                }
            }
            match connected {
                Some(s) => s,
                None => {
                    let _ =
                        client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n");
                    return;
                }
            }
        }
    };

    if stop_flag.load(Ordering::Relaxed) {
        return;
    }

    counters.allowed_tunnels.fetch_add(1, Ordering::Relaxed);
    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .is_err()
    {
        return;
    }

    let _ = client.set_read_timeout(Some(RELAY_POLL_TIMEOUT));
    let _ = client.set_write_timeout(Some(IO_TIMEOUT));
    let _ = upstream_stream.set_read_timeout(Some(RELAY_POLL_TIMEOUT));
    let _ = upstream_stream.set_write_timeout(Some(IO_TIMEOUT));

    relay_bidirectional(client, upstream_stream, stop_flag);
}

fn parse_authority(authority: &str) -> Option<(String, u16)> {
    if authority.is_empty()
        || authority
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'@')
    {
        return None;
    }
    let (host, port_str) = if let Some(rest) = authority.strip_prefix('[') {
        let close = rest.find("]:")?;
        let ipv6_str = &rest[..close];
        let v6 = ipv6_str.parse::<Ipv6Addr>().ok()?;
        (v6.to_string(), &rest[close + 2..])
    } else {
        let idx = authority.rfind(':')?;
        let h = &authority[..idx];
        if h.contains('[') || h.contains(']') || h.contains(':') || h.ends_with("..") {
            return None;
        }
        let canon = h.strip_suffix('.').unwrap_or(h).to_ascii_lowercase();
        (canon, &authority[idx + 1..])
    };
    if port_str.is_empty()
        || port_str.starts_with('0')
        || !port_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let port = port_str.parse::<u16>().ok()?;
    if host.is_empty() || port == 0 {
        return None;
    }
    Some((host, port))
}

fn resolve_and_filter_ips(host: &str, port: u16) -> Vec<IpAddr> {
    let Ok(addrs) = (host, port).to_socket_addrs() else {
        return Vec::new();
    };
    addrs
        .map(|sa| sa.ip())
        .filter(|ip| validate_resolved_ip(*ip).is_ok())
        .collect()
}

fn format_authority_host(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

fn connect_upstream_proxy(
    proxy_host: &str,
    proxy_port: u16,
    self_port: u16,
    stop_flag: &AtomicBool,
    resolve_err: &'static str,
    no_addr_err: &'static str,
    connect_err: &'static str,
) -> Result<TcpStream> {
    if is_self_loopback_target(proxy_host, proxy_port, self_port) {
        return Err(ManganError::ProxyError("upstream_self_proxy_loop"));
    }
    let lookup_host = proxy_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(proxy_host);
    let addrs: Vec<SocketAddr> = (lookup_host, proxy_port)
        .to_socket_addrs()
        .map_err(|_| ManganError::ProxyError(resolve_err))?
        .filter(|sa| !(sa.port() == self_port && is_loopback_or_unspecified_ip(sa.ip())))
        .take(MAX_VPN_DIAL_ATTEMPTS)
        .collect();
    if addrs.is_empty() {
        return Err(ManganError::ProxyError(no_addr_err));
    }
    for addr in addrs {
        if stop_flag.load(Ordering::Relaxed) {
            return Err(ManganError::ProxyError(connect_err));
        }
        if let Ok(stream) = TcpStream::connect_timeout(&addr, HANDSHAKE_TIMEOUT) {
            return Ok(stream);
        }
    }
    Err(ManganError::ProxyError(connect_err))
}

fn dial_via_http_connect(
    proxy_host: &str,
    proxy_port: u16,
    target_host: &str,
    target_port: u16,
    self_port: u16,
    stop_flag: &AtomicBool,
) -> Result<TcpStream> {
    if !is_valid_proxy_host(proxy_host) || proxy_port == 0 {
        return Err(ManganError::InvalidInput("invalid_upstream_proxy"));
    }
    if target_host.is_empty()
        || target_port == 0
        || target_host.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(ManganError::InvalidInput("invalid_connect_target"));
    }
    let mut stream = connect_upstream_proxy(
        proxy_host,
        proxy_port,
        self_port,
        stop_flag,
        "upstream_proxy_resolve_failed",
        "upstream_proxy_no_addr",
        "upstream_proxy_connect_failed",
    )?;
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    let _ = stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT));

    let formatted_host = format_authority_host(target_host);
    let req = format!(
        "CONNECT {formatted_host}:{target_port} HTTP/1.1\r\nHost: {formatted_host}:{target_port}\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|_| ManganError::ProxyError("upstream_connect_write_failed"))?;

    let resp_line = match read_header_line_bounded(
        &mut stream,
        MAX_HEADER_LINE_BYTES,
        deadline,
        Some(stop_flag),
    ) {
        LineReadResult::Line(l) => l,
        _ => return Err(ManganError::ProxyError("upstream_connect_read_failed")),
    };
    let status_trimmed = resp_line
        .strip_suffix("\r\n")
        .or_else(|| resp_line.strip_suffix('\n'))
        .ok_or(ManganError::ProxyError("upstream_connect_rejected"))?;
    if status_trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(ManganError::ProxyError("upstream_connect_rejected"));
    }
    let rest = status_trimmed
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| status_trimmed.strip_prefix("HTTP/1.0 "))
        .ok_or(ManganError::ProxyError("upstream_connect_rejected"))?;
    let after_code = rest
        .strip_prefix("200")
        .ok_or(ManganError::ProxyError("upstream_connect_rejected"))?;
    if !after_code.is_empty() && !after_code.starts_with(' ') {
        return Err(ManganError::ProxyError("upstream_connect_rejected"));
    }
    let mut hdr_count = 0usize;
    loop {
        match read_header_line_bounded(
            &mut stream,
            MAX_HEADER_LINE_BYTES,
            deadline,
            Some(stop_flag),
        ) {
            LineReadResult::Line(h) if h == "\r\n" || h == "\n" => break,
            LineReadResult::Line(h) => {
                hdr_count += 1;
                if hdr_count > 64 {
                    return Err(ManganError::ProxyError("upstream_too_many_headers"));
                }
                let Some((name, _)) = parse_http_header_line(&h) else {
                    return Err(ManganError::ProxyError("upstream_connect_rejected"));
                };
                if name.eq_ignore_ascii_case("transfer-encoding")
                    || name.eq_ignore_ascii_case("content-length")
                {
                    return Err(ManganError::ProxyError("upstream_connect_rejected"));
                }
            }
            _ => return Err(ManganError::ProxyError("upstream_connect_read_failed")),
        }
    }
    Ok(stream)
}

fn dial_via_socks5(
    proxy_host: &str,
    proxy_port: u16,
    target_host: &str,
    target_port: u16,
    self_port: u16,
    stop_flag: &AtomicBool,
) -> Result<TcpStream> {
    if !is_valid_proxy_host(proxy_host) || proxy_port == 0 {
        return Err(ManganError::InvalidInput("invalid_socks5_proxy"));
    }
    if target_host.is_empty()
        || target_host.len() > 255
        || target_port == 0
        || target_host.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(ManganError::InvalidInput("socks5_host_invalid"));
    }
    let mut stream = connect_upstream_proxy(
        proxy_host,
        proxy_port,
        self_port,
        stop_flag,
        "socks5_resolve_failed",
        "socks5_no_addr",
        "socks5_connect_failed",
    )?;
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    let _ = stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT));

    // Greeting: SOCKS5, 1 method = NO AUTH (0x00)
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .map_err(|_| ManganError::ProxyError("socks5_greeting_write_failed"))?;
    let mut greet = [0u8; 2];
    if !read_exact_deadline(&mut stream, &mut greet, deadline) {
        return Err(ManganError::ProxyError("socks5_greeting_read_failed"));
    }
    if greet != [0x05, 0x00] {
        return Err(ManganError::ProxyError("socks5_auth_rejected"));
    }

    // RFC 1928 §5: encode IP literals with ATYP 0x01/0x04; domains with ATYP 0x03 for remote DNS.
    let mut req = Vec::with_capacity(7 + target_host.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    match target_host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            req.push(0x01);
            req.extend_from_slice(&v4.octets());
        }
        Ok(IpAddr::V6(v6)) => {
            req.push(0x04);
            req.extend_from_slice(&v6.octets());
        }
        Err(_) => {
            req.push(0x03);
            req.push(target_host.len() as u8);
            req.extend_from_slice(target_host.as_bytes());
        }
    }
    req.extend_from_slice(&target_port.to_be_bytes());
    let now = Instant::now();
    if now >= deadline {
        return Err(ManganError::ProxyError("socks5_req_write_failed"));
    }
    let _ = stream.set_write_timeout(Some(deadline.saturating_duration_since(now)));
    stream
        .write_all(&req)
        .map_err(|_| ManganError::ProxyError("socks5_req_write_failed"))?;

    let mut hdr = [0u8; 4];
    if !read_exact_deadline(&mut stream, &mut hdr, deadline) {
        return Err(ManganError::ProxyError("socks5_resp_read_failed"));
    }
    if hdr[0] != 0x05 || hdr[1] != 0x00 || hdr[2] != 0x00 {
        return Err(ManganError::ProxyError("socks5_connect_failed"));
    }
    let skip_len = match hdr[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut l = [0u8; 1];
            if !read_exact_deadline(&mut stream, &mut l, deadline) {
                return Err(ManganError::ProxyError("socks5_atyp_read_failed"));
            }
            if l[0] == 0 {
                return Err(ManganError::ProxyError("socks5_invalid_atyp"));
            }
            l[0] as usize + 2
        }
        _ => return Err(ManganError::ProxyError("socks5_invalid_atyp")),
    };
    let mut discard = vec![0u8; skip_len];
    if !read_exact_deadline(&mut stream, &mut discard, deadline) {
        return Err(ManganError::ProxyError("socks5_resp_tail_failed"));
    }
    Ok(stream)
}

fn relay_one_way(
    reader: &mut TcpStream,
    writer: &mut TcpStream,
    stop_flag: &AtomicBool,
    abort_flag: &AtomicBool,
    relay_start: Instant,
    last_activity_ms: &AtomicU64,
) {
    let mut buf = Zeroizing::new([0u8; 16_384]);
    let idle_limit_ms = IO_TIMEOUT.as_millis() as u64;
    while !stop_flag.load(Ordering::Relaxed) && !abort_flag.load(Ordering::Acquire) {
        match reader.read(buf.as_mut()) {
            Ok(0) => {
                // Clean TCP half-close: propagate FIN to writer without aborting peer direction.
                let _ = writer.shutdown(std::net::Shutdown::Write);
                return;
            }
            Ok(n) => {
                let now_ms = relay_start.elapsed().as_millis().min(u64::MAX as u128) as u64;
                last_activity_ms.store(now_ms, Ordering::Relaxed);
                if writer.write_all(&buf[..n]).is_err() {
                    abort_flag.store(true, Ordering::Release);
                    break;
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                let now_ms = relay_start.elapsed().as_millis().min(u64::MAX as u128) as u64;
                let prev_ms = last_activity_ms.load(Ordering::Relaxed);
                if now_ms.saturating_sub(prev_ms) >= idle_limit_ms {
                    abort_flag.store(true, Ordering::Release);
                    break;
                }
            }
            Err(_) => {
                abort_flag.store(true, Ordering::Release);
                break;
            }
        }
    }
    let _ = writer.shutdown(std::net::Shutdown::Write);
}

fn relay_bidirectional(client: TcpStream, upstream: TcpStream, stop_flag: Arc<AtomicBool>) {
    let Ok(mut c_read) = client.try_clone() else {
        return;
    };
    let mut u_write = match upstream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut u_read = upstream;
    let mut c_write = client;
    let abort_flag = Arc::new(AtomicBool::new(false));
    let relay_start = Instant::now();
    let last_activity_ms = Arc::new(AtomicU64::new(0));

    let sf1 = Arc::clone(&stop_flag);
    let af1 = Arc::clone(&abort_flag);
    let la1 = Arc::clone(&last_activity_ms);
    let Ok(t1) = thread::Builder::new()
        .name("mangan-relay".to_string())
        .spawn(move || {
            relay_one_way(&mut c_read, &mut u_write, &sf1, &af1, relay_start, &la1);
        })
    else {
        return;
    };

    relay_one_way(
        &mut u_read,
        &mut c_write,
        &stop_flag,
        &abort_flag,
        relay_start,
        &last_activity_ms,
    );
    let _ = t1.join();
}
