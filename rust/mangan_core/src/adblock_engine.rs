//! Tracker, ad, telemetry, and cryptominer blocking powered by `adblock-rust` (MPL-2.0).

use adblock::lists::{FilterSet, ParseOptions};
use adblock::request::Request;
use adblock::Engine;
use serde::Serialize;

use crate::error::{ManganError, Result};

/// Maximum filter list update size accepted (16 MiB, aligned with Idea #4 quarantine cap).
pub const MAX_FILTER_LIST_BYTES: usize = 16 * 1024 * 1024;
/// Maximum number of non-comment filter rules accepted in one update.
pub const MAX_FILTER_RULE_LINES: usize = 300_000;
const MAX_CHECK_URL_LEN: usize = 8192;
const MAX_REQUEST_TYPE_LEN: usize = 64;

/// Baseline built-in EasyList/EasyPrivacy-compatible rules (high-signal trackers & telemetry).
/// Additional full community lists (EasyList / EasyPrivacy / HaGeZi) can be loaded dynamically
/// after passing `SsManganQuarantineService` (`isolatedProcess="true"`).
pub const BUILTIN_PRIVACY_RULES: &str = r#"
! SS Mangan baseline tracker/telemetry/ad/cryptominer blocklist (ABP/uBO syntax)
||doubleclick.net^
||googlesyndication.com^
||googleadservices.com^
||google-analytics.com^
||googletagmanager.com^
||googletagservices.com^
||adservice.google.com^
||adservice.google.co.jp^
||pagead2.googlesyndication.com^
||tpc.googlesyndication.com^
||connect.facebook.net^
||pixel.facebook.com^
||analytics.tiktok.com^
||ads-twitter.com^
||analytics.twitter.com^
||static.ads-twitter.com^
||bat.bing.com^
||clarity.ms^
||hotjar.com^
||mixpanel.com^
||segment.io^
||cdn.segment.com^
||amplitude.com^
||sentry.io^
||fullstory.com^
||criteo.com^
||criteo.net^
||outbrain.com^
||taboola.com^
||scorecardresearch.com^
||quantserve.com^
||amazon-adsystem.com^
||adnxs.com^
||pubmatic.com^
||rubiconproject.com^
||openx.net^
||casalemedia.com^
||popads.net^
||coinhive.com^
||coin-hive.com^
||cryptoloot.pro^
||yads.c.yimg.jp^
||b92.yahoo.co.jp^
||b97.yahoo.co.jp^
||logql.yahoo.co.jp^
||tr.line.me^
||scdn.line-apps.com/n/line_tag^
||microad.jp^
||microad.net^
||im-apps.net^
||ladsp.com^
||i-mobile.co.jp^
||nend.net^
||fluct.jp^
||geniee.jp^
||ad-stir.com^
||logly.co.jp^
||popin.cc^
||uzou.jp^
"#;

#[derive(Debug, Clone, Serialize)]
pub struct FilterDecision {
    pub blocked: bool,
    pub category: String,
    pub exception: bool,
}

pub struct ManganAdblockEngine {
    engine: Engine,
    rule_lines: usize,
}

fn is_comment_line(trimmed: &str) -> bool {
    if trimmed.is_empty() || trimmed.starts_with('!') {
        return true;
    }
    // Single '#' (e.g. hosts-style comment) is a comment, whereas ABP/uBO cosmetic
    // rules ('##', '#@#', '#?#', '#$#') are active filter lines.
    trimmed.starts_with('#')
        && !trimmed.starts_with("##")
        && !trimmed.starts_with("#@#")
        && !trimmed.starts_with("#?#")
        && !trimmed.starts_with("#$#")
}

impl ManganAdblockEngine {
    /// Builds the engine using built-in baseline rules plus optional extra filter rules.
    pub fn new(extra_rules: Option<&str>) -> Result<Self> {
        let mut filter_set = FilterSet::new(false);
        let mut count = BUILTIN_PRIVACY_RULES
            .lines()
            .map(str::trim)
            .filter(|l| !is_comment_line(l))
            .count();
        filter_set.add_filter_list(BUILTIN_PRIVACY_RULES.to_string(), ParseOptions::default());

        if let Some(extra) = extra_rules {
            if extra.len() > MAX_FILTER_LIST_BYTES {
                return Err(ManganError::PayloadTooLarge("filter_list_exceeds_16mib"));
            }
            if extra.as_bytes().contains(&0) {
                return Err(ManganError::InvalidInput("filter_list_contains_nul"));
            }
            const MAX_FILTER_LINE_LEN: usize = 16_384;
            let mut extra_count = 0usize;
            for line in extra.lines() {
                if line.len() > MAX_FILTER_LINE_LEN {
                    return Err(ManganError::PayloadTooLarge("filter_line_too_long"));
                }
                if line
                    .bytes()
                    .any(|b| (b < 0x20 && b != b'\t' && b != b'\r') || b == 0x7f)
                {
                    return Err(ManganError::InvalidInput("filter_list_control_chars"));
                }
                if !is_comment_line(line.trim()) {
                    extra_count += 1;
                    if extra_count > MAX_FILTER_RULE_LINES {
                        return Err(ManganError::PayloadTooLarge("filter_list_too_many_rules"));
                    }
                }
            }
            count = count.saturating_add(extra_count);
            filter_set.add_filter_list(extra.to_string(), ParseOptions::default());
        }

        let engine = Engine::new_with_filter_set(filter_set);
        Ok(Self {
            engine,
            rule_lines: count,
        })
    }

    pub fn rule_count(&self) -> usize {
        self.rule_lines
    }

    /// Evaluates whether a network request (`url`, `source_url`, `request_type`) should be blocked.
    pub fn check_network(
        &self,
        url: &str,
        source_url: &str,
        request_type: &str,
    ) -> Result<FilterDecision> {
        if url.is_empty()
            || url.len() > MAX_CHECK_URL_LEN
            || source_url.len() > MAX_CHECK_URL_LEN
            || request_type.len() > MAX_REQUEST_TYPE_LEN
        {
            return Err(ManganError::InvalidInput("adblock_request_too_long"));
        }
        if url.chars().any(|c| c.is_control())
            || source_url.chars().any(|c| c.is_control())
            || request_type.chars().any(|c| c.is_control())
        {
            return Err(ManganError::InvalidInput("adblock_request_control_chars"));
        }
        let norm_type = request_type.trim().to_ascii_lowercase();
        let req = Request::new(url, source_url, &norm_type, "GET")
            .map_err(|_| ManganError::InvalidInput("adblock_invalid_request"))?;
        let res = self.engine.check_network_request(&req);
        let blocked = res.should_block();
        let category = if blocked {
            classify_request_type(&norm_type).to_string()
        } else {
            "allow".to_string()
        };
        Ok(FilterDecision {
            blocked,
            category,
            exception: res.exception.is_some(),
        })
    }

    /// Evaluates a host-only connection (used by the HTTPS CONNECT loopback proxy).
    pub fn check_host(&self, host: &str) -> Result<FilterDecision> {
        if host.bytes().any(|b| b.is_ascii_control()) {
            return Err(ManganError::InvalidInput("adblock_invalid_host"));
        }
        let trimmed = host.trim();
        if trimmed.ends_with("..") {
            return Err(ManganError::InvalidInput("adblock_invalid_host"));
        }
        let clean = trimmed
            .strip_suffix('.')
            .unwrap_or(trimmed)
            .to_ascii_lowercase();
        if clean.is_empty()
            || clean.len() > 253
            || clean.bytes().any(|b| {
                b.is_ascii_control()
                    || b.is_ascii_whitespace()
                    || matches!(b, b'/' | b'\\' | b'?' | b'#' | b'@')
            })
        {
            return Err(ManganError::InvalidInput("adblock_invalid_host"));
        }
        let formatted = if clean.contains(':') && !clean.starts_with('[') {
            format!("[{clean}]")
        } else {
            clean
        };
        let target_url = format!("https://{formatted}/");
        // Use a neutral synthetic origin so third-party tracker rules evaluate accurately.
        self.check_network(&target_url, "https://mangan.origin.invalid/", "script")
    }
}

fn classify_request_type(req_type: &str) -> &'static str {
    match req_type {
        "script" => "tracker_script",
        "xmlhttprequest" | "fetch" | "beacon" | "ping" => "telemetry_beacon",
        "image" => "tracking_pixel_or_ad_image",
        "subdocument" => "ad_subframe",
        "websocket" => "blocked_websocket",
        _ => "tracker_network",
    }
}
