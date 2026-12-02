//! Pure-Rust RFC 8484 DNS wire-format query builder and compression-loop-safe response parser.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::error::{ManganError, Result};
use crate::url_policy::validate_public_hostname;

pub const DNS_TYPE_A: u16 = 1;
pub const DNS_TYPE_AAAA: u16 = 28;
const DNS_CLASS_IN: u16 = 1;
const MAX_DNS_RESPONSE_BYTES: usize = 4096;
const MAX_DNS_WIRE_NAME_BYTES: usize = 255;
const MAX_COMPRESSION_JUMPS: usize = 16;

/// Builds an RFC 8484 DNS query packet with QID=0 (RFC 8484 §4.1) and RD=1.
pub fn build_dns_query(hostname: &str, qtype: u16) -> Result<Vec<u8>> {
    let trimmed = hostname.trim();
    if trimmed.ends_with("..") {
        return Err(ManganError::DnsWireError("invalid_dns_label"));
    }
    let lower = trimmed
        .strip_suffix('.')
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    validate_public_hostname(&lower)?;
    if lower
        .trim_matches(|c| c == '[' || c == ']')
        .parse::<IpAddr>()
        .is_ok()
    {
        return Err(ManganError::DnsWireError("ip_literal_not_dns_name"));
    }
    if qtype != DNS_TYPE_A && qtype != DNS_TYPE_AAAA {
        return Err(ManganError::DnsWireError("unsupported_qtype"));
    }

    let mut packet = Vec::with_capacity(64);
    // Header (12 bytes): ID=0x0000, Flags=0x0100 (RD=1), QDCOUNT=1, AN=0, NS=0, AR=0
    packet.extend_from_slice(&[
        0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]);

    let mut wire_name_len = 1usize; // root zero label
    for label in lower.split('.') {
        if label.is_empty() || label.len() > 63 || !label.is_ascii() {
            return Err(ManganError::DnsWireError("invalid_dns_label"));
        }
        wire_name_len = wire_name_len
            .checked_add(1 + label.len())
            .filter(|&n| n <= MAX_DNS_WIRE_NAME_BYTES)
            .ok_or(ManganError::DnsWireError("dns_name_too_long"))?;
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0x00); // root terminator
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    Ok(packet)
}

/// Parses A and AAAA answer records from an RFC 1035 / RFC 8484 DNS wire response.
/// Guards strictly against truncated frames and pointer compression loops.
pub fn parse_dns_response_ips(resp: &[u8]) -> Result<Vec<IpAddr>> {
    if resp.len() < 12 || resp.len() > MAX_DNS_RESPONSE_BYTES {
        return Err(ManganError::DnsWireError("invalid_dns_response_size"));
    }
    let flags = u16::from_be_bytes([resp[2], resp[3]]);
    let is_response = (flags & 0x8000) != 0;
    let opcode = (flags >> 11) & 0x000f;
    let is_truncated = (flags & 0x0200) != 0;
    let rcode = flags & 0x000f;
    if !is_response || opcode != 0 || is_truncated || rcode != 0 {
        return Err(ManganError::DnsWireError("dns_error_rcode_or_not_response"));
    }

    let qdcount = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    if qdcount != 1 || ancount > 64 {
        return Err(ManganError::DnsWireError("excessive_dns_record_count"));
    }

    let mut offset = 12usize;
    for _ in 0..qdcount {
        offset = skip_dns_name(resp, offset)?;
        offset = offset
            .checked_add(4)
            .filter(|&end| end <= resp.len())
            .ok_or(ManganError::DnsWireError("truncated_dns_question"))?;
    }

    let mut ips = Vec::new();
    for _ in 0..ancount {
        offset = skip_dns_name(resp, offset)?;
        let header_end = offset
            .checked_add(10)
            .filter(|&end| end <= resp.len())
            .ok_or(ManganError::DnsWireError("truncated_dns_answer_header"))?;
        let rtype = u16::from_be_bytes([resp[offset], resp[offset + 1]]);
        let rclass = u16::from_be_bytes([resp[offset + 2], resp[offset + 3]]);
        let rdlength = u16::from_be_bytes([resp[offset + 8], resp[offset + 9]]) as usize;
        offset = header_end;
        let rdata_end = offset
            .checked_add(rdlength)
            .filter(|&end| end <= resp.len())
            .ok_or(ManganError::DnsWireError("truncated_dns_rdata"))?;
        if rclass == DNS_CLASS_IN {
            if rtype == DNS_TYPE_A {
                if rdlength != 4 {
                    return Err(ManganError::DnsWireError("invalid_dns_a_rdlength"));
                }
                let ip = IpAddr::V4(Ipv4Addr::new(
                    resp[offset],
                    resp[offset + 1],
                    resp[offset + 2],
                    resp[offset + 3],
                ));
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            } else if rtype == DNS_TYPE_AAAA {
                if rdlength != 16 {
                    return Err(ManganError::DnsWireError("invalid_dns_aaaa_rdlength"));
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&resp[offset..offset + 16]);
                let ip = IpAddr::V6(Ipv6Addr::from(octets));
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            }
        }
        offset = rdata_end;
    }

    Ok(ips)
}

fn skip_dns_name(buf: &[u8], start: usize) -> Result<usize> {
    let mut pos = start;
    let mut jumped = false;
    let mut after_jump_pos = 0usize;
    let mut jumps = 0usize;
    let mut expanded_len = 0usize;
    let mut max_target = start;

    loop {
        if pos >= buf.len() {
            return Err(ManganError::DnsWireError("dns_name_out_of_bounds"));
        }
        let len = buf[pos];
        if len == 0 {
            expanded_len = expanded_len
                .checked_add(1)
                .filter(|&n| n <= MAX_DNS_WIRE_NAME_BYTES)
                .ok_or(ManganError::DnsWireError("dns_name_too_long"))?;
            let _ = expanded_len;
            return Ok(if jumped { after_jump_pos } else { pos + 1 });
        }
        if (len & 0xc0) == 0xc0 {
            if pos + 1 >= buf.len() {
                return Err(ManganError::DnsWireError("truncated_dns_pointer"));
            }
            jumps += 1;
            if jumps > MAX_COMPRESSION_JUMPS {
                return Err(ManganError::DnsWireError("dns_compression_pointer_loop"));
            }
            let ptr = (((len & 0x3f) as usize) << 8) | (buf[pos + 1] as usize);
            // RFC 1035 §4.1.4: compression pointers must strictly decrease toward header
            // and never jump forward past an earlier pointer target.
            let upper_bound = pos.min(max_target);
            if ptr < 12 || ptr >= upper_bound || ptr >= buf.len() {
                return Err(ManganError::DnsWireError("dns_pointer_out_of_bounds"));
            }
            if !jumped {
                after_jump_pos = pos + 2;
                jumped = true;
            }
            max_target = ptr;
            pos = ptr;
        } else if (len & 0xc0) != 0 {
            return Err(ManganError::DnsWireError("invalid_dns_label_bits"));
        } else {
            let step = 1 + len as usize;
            expanded_len = expanded_len
                .checked_add(step)
                .filter(|&n| n < MAX_DNS_WIRE_NAME_BYTES)
                .ok_or(ManganError::DnsWireError("dns_name_too_long"))?;
            pos = pos
                .checked_add(step)
                .filter(|&p| p <= buf.len())
                .ok_or(ManganError::DnsWireError("dns_name_overflow"))?;
        }
    }
}
