//! Strict URL normalization, HTTPS-Only policy, tracking-parameter stripping,
//! IDN/Punycode homograph inspection, and SSRF / local-network IP blocking.

use serde::Serialize;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use url::{Host, Url};

use crate::error::{ManganError, Result};

/// Maximum URL length accepted across SS Mangan boundaries.
pub const MAX_URL_LEN: usize = 4096;

/// Known cross-site tracking query parameters stripped unconditionally.
const TRACKING_PARAMS: &[&str] = &[
    "fbclid",
    "gclid",
    "dclid",
    "gbraid",
    "wbraid",
    "msclkid",
    "yclid",
    "mc_cid",
    "mc_eid",
    "igshid",
    "igsh",
    "si",
    "s",
    "ref_src",
    "ref_url",
    "spm",
    "ved",
    "ei",
    "oq",
    "gs_lcrp",
    "sca_esv",
    "sourceid",
    "aqs",
    "srsltid",
    "_hsenc",
    "_hsmi",
    "hsctatracking",
    "mkt_tok",
    "vero_id",
    "oly_anon_id",
    "oly_enc_id",
    "rb_clickid",
    "twclid",
    "ttclid",
    "li_fat_id",
    "wickedid",
    "epik",
    "pk_campaign",
    "pk_kwd",
    "pk_source",
    "pk_medium",
    "pk_content",
    "mtm_campaign",
    "mtm_kwd",
    "mtm_source",
    "mtm_medium",
    "mtm_content",
];

#[derive(Debug, Clone, Serialize)]
pub struct SanitizedUrlVerdict {
    pub normalized_url: String,
    pub host: String,
    pub registrable_domain: String,
    pub upgraded_from_http: bool,
    pub stripped_tracking_params: usize,
    pub idn_homograph_warning: bool,
}

/// Validates and normalizes an outbound URL under SS Mangan strict policy:
/// - Rejects non-HTTP(S) schemes (`file://`, `intent://`, `javascript:`, `content://`, `data:`, etc.).
/// - Rejects embedded credentials (`user:pass@host`).
/// - Upgrades `http://` to `https://` when `allow_http_upgrade` is true; otherwise rejects `http://`.
/// - Rejects local/private/loopback/CGNAT/link-local/multicast IP literals and `.local`/`.internal`/`localhost` hosts.
/// - Strips known tracking parameters (`utm_*`, `fbclid`, `gclid`, etc.).
/// - Flags Punycode (`xn--`) hosts for IDN homograph caution.
pub fn normalize_and_validate_url(
    raw: &str,
    allow_http_upgrade: bool,
) -> Result<SanitizedUrlVerdict> {
    if raw
        .chars()
        .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
    {
        return Err(ManganError::InvalidInput("url_contains_control_chars"));
    }
    let trimmed = raw.trim_matches(' ');
    if trimmed.is_empty() || trimmed.len() > MAX_URL_LEN {
        return Err(ManganError::InvalidInput("url_empty_or_too_long"));
    }
    if trimmed.contains('\\') {
        return Err(ManganError::InvalidInput("url_contains_backslash"));
    }

    // Require explicit `https://` or `http://` prefix and forbid triple-slash authority bypasses
    // (`https:///@example.com`) as well as schemeless-slash forms (`https:example.com`).
    let after_scheme = if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("https://") {
        &trimmed[8..]
    } else if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://") {
        &trimmed[7..]
    } else {
        return Err(ManganError::BlockedPolicy("disallowed_url_scheme"));
    };
    if after_scheme.starts_with('/') {
        return Err(ManganError::InvalidInput("url_malformed_authority"));
    }

    let mut parsed =
        Url::parse(trimmed).map_err(|_| ManganError::InvalidInput("url_parse_failed"))?;

    let mut upgraded = false;
    match parsed.scheme() {
        "https" => {}
        "http" if allow_http_upgrade => {
            parsed
                .set_scheme("https")
                .map_err(|_| ManganError::BlockedPolicy("https_upgrade_failed"))?;
            if parsed.port() == Some(80) {
                let _ = parsed.set_port(None);
            }
            upgraded = true;
        }
        "http" => return Err(ManganError::BlockedPolicy("cleartext_http_prohibited")),
        _ => return Err(ManganError::BlockedPolicy("disallowed_url_scheme")),
    }

    // Reject any userinfo including empty userinfo (`https://@example.com`), which `url` parses
    // with empty username and `password() == None` while still containing `@` in the authority.
    let authority_raw = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(after_scheme);
    if !parsed.username().is_empty() || parsed.password().is_some() || authority_raw.contains('@') {
        return Err(ManganError::BlockedPolicy(
            "embedded_credentials_prohibited",
        ));
    }

    // Only standard HTTPS port 443 is permitted for browsing/search targets.
    if let Some(port) = parsed.port() {
        if port != 443 {
            return Err(ManganError::BlockedPolicy("non_443_port_prohibited"));
        }
    }

    let host = parsed
        .host()
        .ok_or(ManganError::InvalidInput("missing_host"))?;
    let host_str = match host {
        Host::Domain(d) => {
            if d.ends_with("..") {
                return Err(ManganError::InvalidInput("invalid_dns_label"));
            }
            let lower = d.strip_suffix('.').unwrap_or(d).to_ascii_lowercase();
            validate_public_hostname(&lower)?;
            if d != lower {
                parsed
                    .set_host(Some(&lower))
                    .map_err(|_| ManganError::InvalidInput("host_canonicalize_failed"))?;
            }
            lower
        }
        Host::Ipv4(v4) => {
            if is_forbidden_ip(IpAddr::V4(v4)) {
                return Err(ManganError::SsrfBlocked("private_or_local_ipv4_literal"));
            }
            v4.to_string()
        }
        Host::Ipv6(v6) => {
            if is_forbidden_ip(IpAddr::V6(v6)) {
                return Err(ManganError::SsrfBlocked("private_or_local_ipv6_literal"));
            }
            format!("[{v6}]")
        }
    };

    // Strip tracking query parameters while preserving original encoding when none are removed.
    let mut stripped_count = 0usize;
    if parsed.query().is_some() {
        let kept: Vec<(String, String)> = parsed
            .query_pairs()
            .filter_map(|(k, v)| {
                let kl = k.to_ascii_lowercase();
                if is_tracking_param(&kl) {
                    stripped_count += 1;
                    None
                } else {
                    Some((k.into_owned(), v.into_owned()))
                }
            })
            .collect();
        if stripped_count > 0 {
            if kept.is_empty() {
                parsed.set_query(None);
            } else {
                let mut pairs = parsed.query_pairs_mut();
                pairs.clear();
                for (k, v) in kept {
                    pairs.append_pair(&k, &v);
                }
            }
        }
    }

    let normalized_url: String = parsed.into();
    if normalized_url.len() > MAX_URL_LEN {
        return Err(ManganError::InvalidInput("url_empty_or_too_long"));
    }

    let idn_warning = has_punycode_label(&host_str);
    let registrable = approximate_registrable_domain(&host_str);

    Ok(SanitizedUrlVerdict {
        normalized_url,
        host: host_str,
        registrable_domain: registrable,
        upgraded_from_http: upgraded,
        stripped_tracking_params: stripped_count,
        idn_homograph_warning: idn_warning,
    })
}

/// Validates a hostname (pre-DNS) to block localhost, mDNS `.local`, `.internal`, `.lan`,
/// non-canonical IP literals (octal/hex/short-form IPv4), bracketed forbidden IPv6, and
/// invalid/control/whitespace characters.
pub fn validate_public_hostname(host: &str) -> Result<()> {
    if host
        .chars()
        .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
    {
        return Err(ManganError::InvalidInput("hostname_contains_invalid_chars"));
    }
    let trimmed = host.trim_matches(' ');
    if trimmed.is_empty() || trimmed.len() > 254 {
        return Err(ManganError::InvalidInput("invalid_hostname_length"));
    }
    if trimmed
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(ManganError::InvalidInput("hostname_contains_invalid_chars"));
    }

    // Handle bracketed IPv6 and bare IP literals first so `[::ffff:127.0.0.1]` cannot slip past
    // and malformed bracketed IPv4 literals like `[1.1.1.1]` are rejected.
    if trimmed.starts_with('[') || trimmed.ends_with(']') {
        if !(trimmed.starts_with('[') && trimmed.ends_with(']')) {
            return Err(ManganError::InvalidInput("mismatched_ipv6_brackets"));
        }
        let inner = &trimmed[1..trimmed.len() - 1];
        let v6 = inner
            .parse::<Ipv6Addr>()
            .map_err(|_| ManganError::InvalidInput("invalid_ipv6_literal"))?;
        if is_forbidden_ip(IpAddr::V6(v6)) {
            return Err(ManganError::SsrfBlocked("forbidden_ip_address"));
        }
        return Ok(());
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        if is_forbidden_ip(ip) {
            return Err(ManganError::SsrfBlocked("forbidden_ip_address"));
        }
        return Ok(());
    }
    if trimmed.contains(':') {
        return Err(ManganError::InvalidInput("invalid_ipv6_literal"));
    }

    if trimmed.ends_with("..") {
        return Err(ManganError::InvalidInput("invalid_dns_label"));
    }
    let lower = trimmed
        .strip_suffix('.')
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    if lower.is_empty() || lower.len() > 253 {
        return Err(ManganError::InvalidInput("invalid_hostname_length"));
    }
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower == "ip6-localhost"
        || lower == "ip6-loopback"
        || lower == "home.arpa"
        || lower == "arpa"
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower.ends_with(".intranet")
        || lower.ends_with(".corp")
        || lower.ends_with(".home")
        || lower.ends_with(".localdomain")
        || lower.ends_with(".lan")
        || lower.ends_with(".arpa")
        || lower.ends_with(".onion")
    {
        return Err(ManganError::SsrfBlocked("local_or_special_hostname"));
    }
    if !lower.contains('.') {
        return Err(ManganError::SsrfBlocked("single_label_hostname_blocked"));
    }

    // Reject non-canonical IPv4 encodings (e.g., 0177.0.0.1, 0x7f.0.0.1, 127.1) accepted by OS resolvers.
    if looks_like_noncanonical_ipv4(&lower) {
        return Err(ManganError::SsrfBlocked("noncanonical_ipv4_literal"));
    }

    // Validate RFC 1035 / 1123 DNS hostname labels strictly (blocks CRLF/header/authority injection).
    let mut last_label = "";
    for label in lower.split('.') {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
            return Err(ManganError::InvalidInput("invalid_dns_label"));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(ManganError::InvalidInput("invalid_dns_label_chars"));
        }
        last_label = label;
    }
    if last_label.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ManganError::SsrfBlocked("numeric_tld_blocked"));
    }
    Ok(())
}

fn looks_like_noncanonical_ipv4(lower: &str) -> bool {
    let parts: Vec<&str> = lower.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return false;
    }
    parts.iter().all(|p| {
        !p.is_empty()
            && (p.bytes().all(|b| b.is_ascii_digit())
                || (p.starts_with("0x")
                    && p.len() > 2
                    && p[2..].bytes().all(|b| b.is_ascii_hexdigit())))
    })
}

/// Validates a DNS-resolved IP address to stop SSRF and DNS rebinding attacks.
pub fn validate_resolved_ip(ip: IpAddr) -> Result<()> {
    if is_forbidden_ip(ip) {
        Err(ManganError::SsrfBlocked("resolved_ip_in_forbidden_range"))
    } else {
        Ok(())
    }
}

/// Returns `true` for any non-globally-routable IPv4 or IPv6 address (RFC1918, loopback,
/// CGNAT 100.64.0.0/10, link-local, multicast, broadcast, documentation, ULA, IPv4-mapped).
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => is_forbidden_ipv6(v6),
    }
}

fn is_forbidden_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_private() // 10/8, 172.16/12, 192.168/16
        || v4.is_loopback() // 127/8
        || v4.is_link_local() // 169.254/16
        || v4.is_broadcast() // 255.255.255.255
        || v4.is_documentation() // 192.0.2/24, 198.51.100/24, 203.0.113/24
        || v4.is_unspecified() // 0.0.0.0
        || v4.is_multicast() // 224/4
        || o[0] == 0 // 0.0.0.0/8 "this host"
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // 100.64.0.0/10 CGNAT (RFC 6598)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 IETF protocol assignments
        || (o[0] == 192 && o[1] == 31 && o[2] == 196) // 192.31.196.0/24 AS112-v4 (RFC 7535)
        || (o[0] == 192 && o[1] == 52 && o[2] == 193) // 192.52.193.0/24 AMT (RFC 7450)
        || (o[0] == 192 && o[1] == 88 && o[2] == 99) // 192.88.99.0/24 deprecated 6to4 relay (RFC 7526)
        || (o[0] == 192 && o[1] == 175 && o[2] == 48) // 192.175.48.0/24 Direct Delegation AS112 (RFC 7534)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // 198.18.0.0/15 benchmarking
        || o[0] >= 240 // 240.0.0.0/4 reserved
}

fn is_forbidden_ipv6(v6: Ipv6Addr) -> bool {
    let segs = v6.segments();
    // Allowlist IANA Global Unicast (2000::/3). Everything outside 2000::/3 (loopback ::1,
    // unspecified ::, IPv4-compat ::/96, IPv4-mapped ::ffff:0:0/96 per RFC 6890, NAT64 64:ff9b::/96,
    // discard 100::/64, ULA fc00::/7, link-local fe80::/10, site-local fec0::/10, multicast
    // ff00::/8, and all IANA-reserved space) is rejected by default.
    if (segs[0] & 0xe000) != 0x2000 {
        return true;
    }
    let is_teredo = segs[0] == 0x2001 && segs[1] == 0x0000; // 2001::/32 Teredo tunneling
    let is_ietf_anycast = segs[0] == 0x2001 && segs[1] == 0x0001; // 2001:1::/32 IETF protocol anycast (RFC 7723)
    let is_benchmarking = segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0x0000; // 2001:2::/48
    let is_amt = segs[0] == 0x2001 && segs[1] == 0x0003; // 2001:3::/32 AMT (RFC 7450)
    let is_as112_v6 = segs[0] == 0x2001 && segs[1] == 0x0004 && segs[2] == 0x0112; // 2001:4:112::/48 AS112-v6
    let is_eid = segs[0] == 0x2001 && segs[1] == 0x0005; // 2001:5::/32 EID Space
    let is_orchid =
        segs[0] == 0x2001 && ((segs[1] & 0xfff0) == 0x0010 || (segs[1] & 0xfff0) == 0x0020); // 2001:10::/28 & 2001:20::/28
    let is_drone_rid = segs[0] == 0x2001 && (segs[1] & 0xfff0) == 0x0030; // 2001:30::/28 Drone Remote ID (RFC 9374)
    let is_documentation = (segs[0] == 0x2001 && segs[1] == 0x0db8) // 2001:db8::/32
        || (segs[0] == 0x3fff && (segs[1] & 0xf000) == 0x0000); // 3fff::/20 (RFC 9637)
    let is_6to4 = segs[0] == 0x2002; // 2002::/16 deprecated 6to4 relay

    is_teredo
        || is_ietf_anycast
        || is_benchmarking
        || is_amt
        || is_as112_v6
        || is_eid
        || is_orchid
        || is_drone_rid
        || is_documentation
        || is_6to4
}

fn is_tracking_param(lower_key: &str) -> bool {
    lower_key.starts_with("utm_") || TRACKING_PARAMS.contains(&lower_key)
}

fn has_punycode_label(host: &str) -> bool {
    host.split('.')
        .any(|label| label.len() >= 4 && label[..4].eq_ignore_ascii_case("xn--"))
}

/// Computes a conservative root/registrable domain key for cross-domain profile rotation (Idea #2).
pub fn approximate_registrable_domain(host: &str) -> String {
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.starts_with('[') || clean.parse::<IpAddr>().is_ok() {
        return clean;
    }
    let parts: Vec<&str> = clean.split('.').filter(|p| !p.is_empty()).collect();
    if parts.len() <= 2 {
        return parts.join(".");
    }
    // Common Japanese, international, and multi-tenant hosting public suffixes.
    let last2 = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
    const MULTI_PART_SUFFIXES: &[&str] = &[
        "co.jp",
        "ne.jp",
        "or.jp",
        "go.jp",
        "ac.jp",
        "ad.jp",
        "ed.jp",
        "gr.jp",
        "lg.jp",
        "co.uk",
        "org.uk",
        "gov.uk",
        "ac.uk",
        "net.uk",
        "me.uk",
        "com.au",
        "net.au",
        "org.au",
        "co.nz",
        "com.br",
        "com.cn",
        "co.kr",
        "com.tw",
        "com.hk",
        "com.sg",
        "co.in",
        "co.za",
        "com.mx",
        "com.id",
        "com.tr",
        "com.ar",
        "github.io",
        "pages.dev",
        "appspot.com",
        "blogspot.com",
        "herokuapp.com",
        "workers.dev",
    ];
    if MULTI_PART_SUFFIXES.contains(&last2.as_str()) && parts.len() >= 3 {
        format!(
            "{}.{}.{}",
            parts[parts.len() - 3],
            parts[parts.len() - 2],
            parts[parts.len() - 1]
        )
    } else {
        last2
    }
}
