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

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::adblock_engine::ManganAdblockEngine;
use crate::error::{ManganError, Result};
use crate::threat_hash::LocalThreatHashStore;
use crate::url_policy::{validate_public_hostname, validate_resolved_ip};

pub const MAX_CONCURRENT_TUNNELS: usize = 48;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const IO_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_HEADER_LINE_BYTES: usize = 2048;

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
        let upstream = Arc::new(RwLock::new(initial_mode));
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
                            if cnt.active_tunnels.load(Ordering::Relaxed) >= MAX_CONCURRENT_TUNNELS
                            {
                                cnt.blocked_policy.fetch_add(1, Ordering::Relaxed);
                                let mut s = stream;
                                let _ = s.write_all(
                                    b"HTTP/1.1 429 Too Many Requests\r\nConnection: close\r\n\r\n",
                                );
                                continue;
                            }
                            let ab = Arc::clone(&adblock);
                            let th = Arc::clone(&threats);
                            let ct = Arc::clone(&cnt);
                            let mode = up
                                .read()
                                .map(|m| m.clone())
                                .unwrap_or(UpstreamMode::FailClosed);
                            let dc = Arc::clone(&cache);
                            let sf_conn = Arc::clone(&sf);
                            let _ = thread::Builder::new()
                                .name("mangan-tunnel".to_string())
                                .spawn(move || {
                                    ct.active_tunnels.fetch_add(1, Ordering::Relaxed);
                                    handle_client(stream, ab, th, ct.as_ref(), mode, dc, sf_conn);
                                    ct.active_tunnels.fetch_sub(1, Ordering::Relaxed);
                                });
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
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
            *guard = mode;
        }
    }

    /// Injects ODoH/DoH-resolved IPs for a hostname after validating every IP against SSRF rules.
    pub fn put_doh_resolution(&self, host: &str, ips: Vec<IpAddr>) -> Result<()> {
        let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
        validate_public_hostname(&lower)?;
        if ips.is_empty() {
            return Err(ManganError::DnsWireError("empty_resolved_ips"));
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
        self.stop_flag.store(true, Ordering::SeqCst);
        // Clear any volatile DNS cache entries immediately on stop.
        if let Ok(mut guard) = self.doh_cache.write() {
            guard.clear();
        }
        let _ = TcpStream::connect_timeout(
            &SocketAddr::from(([127, 0, 0, 1], self.port)),
            Duration::from_millis(50),
        );
        if let Some(h) = self.accept_thread.take() {
            let _ = h.join();
        }
    }
}

impl Drop for LoopbackConnectProxy {
    fn drop(&mut self) {
        self.stop();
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

    let Ok(cloned) = client.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(cloned);
    let mut request_line = String::new();
    match reader.read_line(&mut request_line) {
        Ok(0) | Err(_) => return,
        Ok(n) if n > MAX_HEADER_LINE_BYTES => {
            counters.blocked_policy.fetch_add(1, Ordering::Relaxed);
            let _ = client.write_all(b"HTTP/1.1 414 URI Too Long\r\nConnection: close\r\n\r\n");
            return;
        }
        Ok(_) => {}
    }

    // Drain remaining request headers (bounded to prevent header-flood DoS).
    let mut header_count = 0usize;
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => return,
            Ok(n) if n > MAX_HEADER_LINE_BYTES => {
                counters.blocked_policy.fetch_add(1, Ordering::Relaxed);
                return;
            }
            Ok(_) => {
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
    if parts.len() < 2 {
        counters.blocked_policy.fetch_add(1, Ordering::Relaxed);
        let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
        return;
    }

    // Strictly enforce HTTPS CONNECT tunneling only — refuse ALL cleartext HTTP methods.
    if !parts[0].eq_ignore_ascii_case("CONNECT") {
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

    // Evaluate offline threat hash blocklist (Q8:A).
    if let Ok(th) = threats.read() {
        if th.check(&host, None).blocked {
            counters.blocked_threat.fetch_add(1, Ordering::Relaxed);
            let _ = client.write_all(
                b"HTTP/1.1 403 Forbidden\r\nX-Mangan-Block: local_threat_hash\r\nConnection: close\r\n\r\n",
            );
            return;
        }
    }

    // Evaluate adblock-rust tracker/ad rules.
    if let Ok(ab) = adblock.read() {
        if ab.check_host(&host).map(|d| d.blocked).unwrap_or(true) {
            counters.blocked_adblock.fetch_add(1, Ordering::Relaxed);
            let _ = client.write_all(
                b"HTTP/1.1 403 Forbidden\r\nX-Mangan-Block: adblock_tracker\r\nConnection: close\r\n\r\n",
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
            let Some(first_public) = resolved_ips
                .into_iter()
                .find(|ip| validate_resolved_ip(*ip).is_ok())
            else {
                counters.blocked_ssrf.fetch_add(1, Ordering::Relaxed);
                let _ = client.write_all(
                    b"HTTP/1.1 403 Forbidden\r\nX-Mangan-Block: resolved_ip_blocked\r\nConnection: close\r\n\r\n",
                );
                return;
            };
            match TcpStream::connect_timeout(
                &SocketAddr::new(first_public, port),
                HANDSHAKE_TIMEOUT,
            ) {
                Ok(s) => s,
                Err(_) => {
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

    let _ = client.set_read_timeout(Some(IO_TIMEOUT));
    let _ = client.set_write_timeout(Some(IO_TIMEOUT));
    let _ = upstream_stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = upstream_stream.set_write_timeout(Some(IO_TIMEOUT));

    relay_bidirectional(client, upstream_stream, stop_flag);
}

fn parse_authority(authority: &str) -> Option<(String, u16)> {
    let idx = authority.rfind(':')?;
    let host = authority[..idx]
        .trim_matches(|c| c == '[' || c == ']')
        .to_ascii_lowercase();
    let port = authority[idx + 1..].parse::<u16>().ok()?;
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

fn dial_via_http_connect(
    proxy_host: &str,
    proxy_port: u16,
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream> {
    let addr = (proxy_host, proxy_port)
        .to_socket_addrs()
        .map_err(|_| ManganError::ProxyError("upstream_proxy_resolve_failed"))?
        .next()
        .ok_or(ManganError::ProxyError("upstream_proxy_no_addr"))?;
    let mut stream = TcpStream::connect_timeout(&addr, HANDSHAKE_TIMEOUT)
        .map_err(|_| ManganError::ProxyError("upstream_proxy_connect_failed"))?;
    let _ = stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT));

    let req = format!(
        "CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|_| ManganError::ProxyError("upstream_connect_write_failed"))?;

    let mut resp_line = String::new();
    let cloned = stream
        .try_clone()
        .map_err(|_| ManganError::ProxyError("upstream_clone_failed"))?;
    let mut rdr = BufReader::new(cloned);
    rdr.read_line(&mut resp_line)
        .map_err(|_| ManganError::ProxyError("upstream_connect_read_failed"))?;
    if !resp_line.contains(" 200 ") {
        return Err(ManganError::ProxyError("upstream_connect_rejected"));
    }
    loop {
        let mut h = String::new();
        if rdr.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" || h == "\n" {
            break;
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
    if target_host.len() > 255 {
        return Err(ManganError::InvalidInput("socks5_host_too_long"));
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

    // CONNECT with ATYP=0x03 (DOMAINNAME) so DNS resolves at the remote proxy, never locally.
    let mut req = Vec::with_capacity(7 + target_host.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, target_host.len() as u8]);
    req.extend_from_slice(target_host.as_bytes());
    req.extend_from_slice(&target_port.to_be_bytes());
    stream
        .write_all(&req)
        .map_err(|_| ManganError::ProxyError("socks5_req_write_failed"))?;

    let mut hdr = [0u8; 4];
    stream
        .read_exact(&mut hdr)
        .map_err(|_| ManganError::ProxyError("socks5_resp_read_failed"))?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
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
    let t1 = thread::spawn(move || {
        let mut buf = [0u8; 16_384];
        while !sf1.load(Ordering::Relaxed) {
            match c_read.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if u_write.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            }
        }
        let _ = u_write.shutdown(std::net::Shutdown::Write);
    });

    let mut buf = [0u8; 16_384];
    while !stop_flag.load(Ordering::Relaxed) {
        match u_read.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if c_write.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
        }
    }
    let _ = c_write.shutdown(std::net::Shutdown::Write);
    let _ = t1.join();
}
