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
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_URL_LEN {
        return Err(ManganError::InvalidInput("url_empty_or_too_long"));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(ManganError::InvalidInput("url_contains_control_chars"));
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

    if !parsed.username().is_empty() || parsed.password().is_some() {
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
            let lower = d.trim_end_matches('.').to_ascii_lowercase();
            validate_public_hostname(&lower)?;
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

    // Strip tracking query parameters while preserving functional parameters.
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

    let idn_warning = has_punycode_label(&host_str);
    let registrable = approximate_registrable_domain(&host_str);

    Ok(SanitizedUrlVerdict {
        normalized_url: parsed.into(),
        host: host_str,
        registrable_domain: registrable,
        upgraded_from_http: upgraded,
        stripped_tracking_params: stripped_count,
        idn_homograph_warning: idn_warning,
    })
}

/// Validates a hostname (pre-DNS) to block localhost, mDNS `.local`, `.internal`, `.lan`, etc.
pub fn validate_public_hostname(host: &str) -> Result<()> {
    let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty() || lower.len() > 253 {
        return Err(ManganError::InvalidInput("invalid_hostname_length"));
    }
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower == "ip6-localhost"
        || lower == "ip6-loopback"
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower.ends_with(".localdomain")
        || lower.ends_with(".lan")
        || lower.ends_with(".home.arpa")
        || lower.ends_with(".onion")
    {
        return Err(ManganError::SsrfBlocked("local_or_special_hostname"));
    }
    if !lower.contains('.') {
        return Err(ManganError::SsrfBlocked("single_label_hostname_blocked"));
    }
    if let Ok(ip) = lower.parse::<IpAddr>() {
        if is_forbidden_ip(ip) {
            return Err(ManganError::SsrfBlocked("forbidden_ip_address"));
        }
    }
    Ok(())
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
/// CGNAT 100.64.0.0/10, link-local, multicast, broadcast, documentation, ULA, IPv4-mapped private).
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
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // 198.18.0.0/15 benchmarking
        || o[0] >= 240 // 240.0.0.0/4 reserved
}

fn is_forbidden_ipv6(v6: Ipv6Addr) -> bool {
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_forbidden_ipv4(mapped);
    }
    let segs = v6.segments();
    let is_unique_local = (segs[0] & 0xfe00) == 0xfc00; // fc00::/7
    let is_link_local = (segs[0] & 0xffc0) == 0xfe80; // fe80::/10
    let is_site_local = (segs[0] & 0xffc0) == 0xfec0; // fec0::/10 deprecated
    let is_documentation = segs[0] == 0x2001 && segs[1] == 0x0db8; // 2001:db8::/32
    let is_nat64_local = segs[0] == 0x0064 && segs[1] == 0xff9b; // 64:ff9b::/96

    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        || is_unique_local
        || is_link_local
        || is_site_local
        || is_documentation
        || is_nat64_local
}

fn is_tracking_param(lower_key: &str) -> bool {
    lower_key.starts_with("utm_") || TRACKING_PARAMS.contains(&lower_key)
}

fn has_punycode_label(host: &str) -> bool {
    host.split('.').any(|label| label.starts_with("xn--"))
}

/// Computes a conservative root/registrable domain key for cross-domain profile rotation (Idea #2).
pub fn approximate_registrable_domain(host: &str) -> String {
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.starts_with('[') || clean.parse::<IpAddr>().is_ok() {
        return clean;
    }
    let parts: Vec<&str> = clean.split('.').collect();
    if parts.len() <= 2 {
        return clean;
    }
    // Common Japanese and international two-level public suffixes.
    let last2 = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
    const MULTI_PART_SUFFIXES: &[&str] = &[
        "co.jp", "ne.jp", "or.jp", "go.jp", "ac.jp", "ed.jp", "gr.jp", "lg.jp", "co.uk", "org.uk",
        "gov.uk", "ac.uk", "com.au", "net.au", "org.au", "com.br", "com.cn", "co.kr", "com.tw",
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
