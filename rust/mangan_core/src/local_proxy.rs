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
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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
const MAX_HEADER_LINE_BYTES: usize = 2048;
const MAX_DOH_IPS_PER_HOST: usize = 16;
const MAX_VPN_DIAL_ATTEMPTS: usize = 4;

pub(crate) fn is_valid_proxy_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 255
        && !host
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#'))
}

fn sanitize_upstream_mode(mode: UpstreamMode) -> UpstreamMode {
    match &mode {
        UpstreamMode::HttpConnectProxy { host, port }
        | UpstreamMode::Socks5Proxy { host, port } => {
            if !is_valid_proxy_host(host) || *port == 0 {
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
    doh_cache: Arc<RwLock<std::collections::HashMap<String, Vec<IpAddr>>>>,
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
        let upstream = Arc::new(RwLock::new(sanitize_upstream_mode(initial_mode)));
        let doh_cache = Arc::new(RwLock::new(std::collections::HashMap::new()));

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
                                    handle_client(stream, ab, th, ct.as_ref(), mode, dc, sf_conn);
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
        if let Ok(mut guard) = self.upstream.write() {
            *guard = sanitize_upstream_mode(mode);
        }
    }

    /// Injects ODoH/DoH-resolved IPs for a hostname after validating every IP against SSRF rules.
    pub fn put_doh_resolution(&self, host: &str, ips: Vec<IpAddr>) -> Result<()> {
        let trimmed = host.trim();
        if trimmed.contains("..") {
            return Err(ManganError::InvalidInput("invalid_doh_hostname"));
        }
        let lower = trimmed
            .strip_suffix('.')
            .unwrap_or(trimmed)
            .to_ascii_lowercase();
        validate_public_hostname(&lower)?;
        if ips.is_empty() || ips.len() > MAX_DOH_IPS_PER_HOST {
            return Err(ManganError::DnsWireError("invalid_resolved_ip_count"));
        }
        for ip in &ips {
            validate_resolved_ip(*ip)?;
        }
        if let Ok(mut guard) = self.doh_cache.write() {
            if guard.len() > 256 {
                guard.clear();
            }
            guard.insert(lower, ips);
        }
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
        // Clear any volatile DNS cache entries immediately on stop.
        if let Ok(mut guard) = self.doh_cache.write() {
            guard.clear();
        }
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

enum LineReadResult {
    Line(String),
    TooLong,
    EofOrError,
}

/// Reads a single LF-terminated HTTP header line directly from `stream` with a strict
/// byte cap and zero read-ahead buffering so pipelined tunnel payload bytes are never lost.
fn read_header_line_bounded(stream: &mut TcpStream, max_bytes: usize) -> LineReadResult {
    let mut bytes = Vec::with_capacity(128);
    let mut b = [0u8; 1];
    loop {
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
            Err(_) => return LineReadResult::EofOrError,
        }
    }
    match String::from_utf8(bytes) {
        Ok(s) => LineReadResult::Line(s),
        Err(_) => LineReadResult::EofOrError,
    }
}

fn handle_client(
    mut client: TcpStream,
    adblock: Arc<RwLock<ManganAdblockEngine>>,
    threats: Arc<RwLock<LocalThreatHashStore>>,
    counters: &ProxyCounters,
    mode: UpstreamMode,
    doh_cache: Arc<RwLock<std::collections::HashMap<String, Vec<IpAddr>>>>,
    stop_flag: Arc<AtomicBool>,
) {
    let _ = client.set_nonblocking(false);
    let _ = client.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
    let _ = client.set_write_timeout(Some(HANDSHAKE_TIMEOUT));

    let request_line = match read_header_line_bounded(&mut client, MAX_HEADER_LINE_BYTES) {
        LineReadResult::Line(l) => l,
        LineReadResult::TooLong => {
            counters.blocked_policy.fetch_add(1, Ordering::Relaxed);
            let _ = client.write_all(b"HTTP/1.1 414 URI Too Long\r\nConnection: close\r\n\r\n");
            return;
        }
        LineReadResult::EofOrError => return,
    };

    // Drain remaining request headers (bounded to prevent header-flood DoS).
    let mut header_count = 0usize;
    loop {
        match read_header_line_bounded(&mut client, MAX_HEADER_LINE_BYTES) {
            LineReadResult::EofOrError => return,
            LineReadResult::TooLong => {
                counters.blocked_policy.fetch_add(1, Ordering::Relaxed);
                let _ = client.write_all(
                    b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n",
                );
                return;
            }
            LineReadResult::Line(line) => {
                if line == "\r\n" || line == "\n" {
                    break;
                }
                header_count += 1;
                if header_count > 64 {
                    counters.blocked_policy.fetch_add(1, Ordering::Relaxed);
                    let _ =
                        client.write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\n\r\n");
                    return;
                }
            }
        }
    }

    let parts: Vec<&str> = request_line.split_whitespace().collect();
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

    let Some((host, port)) = parse_authority(parts[1]) else {
        counters.blocked_policy.fetch_add(1, Ordering::Relaxed);
        let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
        return;
    };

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
        } => match dial_via_http_connect(&p_host, p_port, &host, port) {
            Ok(s) => s,
            Err(_) => {
                let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n");
                return;
            }
        },
        UpstreamMode::Socks5Proxy {
            host: p_host,
            port: p_port,
        } => match dial_via_socks5(&p_host, p_port, &host, port) {
            Ok(s) => s,
            Err(_) => {
                let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n");
                return;
            }
        },
        UpstreamMode::VerifiedVpnOnly => {
            let resolved_ips = doh_cache
                .read()
                .ok()
                .and_then(|c| c.get(&host).cloned())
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
    let (host_raw, port_str) = if let Some(rest) = authority.strip_prefix('[') {
        let close = rest.find("]:")?;
        let ipv6_str = &rest[..close];
        if ipv6_str.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        (ipv6_str, &rest[close + 2..])
    } else {
        let idx = authority.rfind(':')?;
        let h = &authority[..idx];
        if h.contains('[') || h.contains(']') || h.contains(':') || h.ends_with("..") {
            return None;
        }
        (h, &authority[idx + 1..])
    };
    let host = host_raw
        .strip_suffix('.')
        .unwrap_or(host_raw)
        .to_ascii_lowercase();
    let port = port_str.parse::<u16>().ok()?;
    if host.is_empty() {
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

fn dial_via_http_connect(
    proxy_host: &str,
    proxy_port: u16,
    target_host: &str,
    target_port: u16,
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
    let addr = (proxy_host, proxy_port)
        .to_socket_addrs()
        .map_err(|_| ManganError::ProxyError("upstream_proxy_resolve_failed"))?
        .next()
        .ok_or(ManganError::ProxyError("upstream_proxy_no_addr"))?;
    let mut stream = TcpStream::connect_timeout(&addr, HANDSHAKE_TIMEOUT)
        .map_err(|_| ManganError::ProxyError("upstream_proxy_connect_failed"))?;
    let _ = stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT));

    let formatted_host = format_authority_host(target_host);
    let req = format!(
        "CONNECT {formatted_host}:{target_port} HTTP/1.1\r\nHost: {formatted_host}:{target_port}\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|_| ManganError::ProxyError("upstream_connect_write_failed"))?;

    let resp_line = match read_header_line_bounded(&mut stream, MAX_HEADER_LINE_BYTES) {
        LineReadResult::Line(l) => l,
        _ => return Err(ManganError::ProxyError("upstream_connect_read_failed")),
    };
    let mut status_parts = resp_line.split_whitespace();
    let http_ver = status_parts.next().unwrap_or("");
    let status_code = status_parts.next().unwrap_or("");
    if (http_ver != "HTTP/1.1" && http_ver != "HTTP/1.0") || status_code != "200" {
        return Err(ManganError::ProxyError("upstream_connect_rejected"));
    }
    let mut hdr_count = 0usize;
    loop {
        match read_header_line_bounded(&mut stream, MAX_HEADER_LINE_BYTES) {
            LineReadResult::Line(h) if h == "\r\n" || h == "\n" => break,
            LineReadResult::Line(_) => {
                hdr_count += 1;
                if hdr_count > 64 {
                    return Err(ManganError::ProxyError("upstream_too_many_headers"));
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
) -> Result<TcpStream> {
    if !is_valid_proxy_host(proxy_host) || proxy_port == 0 {
        return Err(ManganError::InvalidInput("invalid_socks5_proxy"));
    }
    if target_host.is_empty() || target_host.len() > 255 || target_port == 0 {
        return Err(ManganError::InvalidInput("socks5_host_invalid"));
    }
    let addr = (proxy_host, proxy_port)
        .to_socket_addrs()
        .map_err(|_| ManganError::ProxyError("socks5_resolve_failed"))?
        .next()
        .ok_or(ManganError::ProxyError("socks5_no_addr"))?;
    let mut stream = TcpStream::connect_timeout(&addr, HANDSHAKE_TIMEOUT)
        .map_err(|_| ManganError::ProxyError("socks5_connect_failed"))?;
    let _ = stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT));

    // Greeting: SOCKS5, 1 method = NO AUTH (0x00)
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .map_err(|_| ManganError::ProxyError("socks5_greeting_write_failed"))?;
    let mut greet = [0u8; 2];
    stream
        .read_exact(&mut greet)
        .map_err(|_| ManganError::ProxyError("socks5_greeting_read_failed"))?;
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
    stream
        .write_all(&req)
        .map_err(|_| ManganError::ProxyError("socks5_req_write_failed"))?;

    let mut hdr = [0u8; 4];
    stream
        .read_exact(&mut hdr)
        .map_err(|_| ManganError::ProxyError("socks5_resp_read_failed"))?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 || hdr[2] != 0x00 {
        return Err(ManganError::ProxyError("socks5_connect_failed"));
    }
    let skip_len = match hdr[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut l = [0u8; 1];
            stream
                .read_exact(&mut l)
                .map_err(|_| ManganError::ProxyError("socks5_atyp_read_failed"))?;
            l[0] as usize + 2
        }
        _ => return Err(ManganError::ProxyError("socks5_invalid_atyp")),
    };
    let mut discard = vec![0u8; skip_len];
    stream
        .read_exact(&mut discard)
        .map_err(|_| ManganError::ProxyError("socks5_resp_tail_failed"))?;
    Ok(stream)
}

fn relay_one_way(reader: &mut TcpStream, writer: &mut TcpStream, stop_flag: &AtomicBool) {
    let mut buf = Zeroizing::new([0u8; 16_384]);
    let mut last_active = Instant::now();
    while !stop_flag.load(Ordering::Relaxed) {
        match reader.read(buf.as_mut()) {
            Ok(0) => break,
            Ok(n) => {
                last_active = Instant::now();
                if writer.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if last_active.elapsed() >= IO_TIMEOUT {
                    break;
                }
            }
            Err(_) => break,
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

    let sf1 = Arc::clone(&stop_flag);
    let Ok(t1) = thread::Builder::new()
        .name("mangan-relay".to_string())
        .spawn(move || {
            relay_one_way(&mut c_read, &mut u_write, &sf1);
        })
    else {
        return;
    };

    relay_one_way(&mut u_read, &mut c_write, &stop_flag);
    let _ = t1.join();
}
