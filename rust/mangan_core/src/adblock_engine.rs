//! Tracker, ad, telemetry, and cryptominer blocking powered by `adblock-rust` (MPL-2.0).

use adblock::lists::{FilterSet, ParseOptions};
use adblock::request::Request;
use adblock::Engine;
use serde::Serialize;

use crate::error::{ManganError, Result};

/// Maximum filter list update size accepted (16 MiB, aligned with Idea #4 quarantine cap).
pub const MAX_FILTER_LIST_BYTES: usize = 16 * 1024 * 1024;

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

impl ManganAdblockEngine {
    /// Builds the engine using built-in baseline rules plus optional extra filter rules.
    pub fn new(extra_rules: Option<&str>) -> Result<Self> {
        let mut filter_set = FilterSet::new(false);
        let mut count = BUILTIN_PRIVACY_RULES
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('!'))
            .count();
        filter_set.add_filter_list(BUILTIN_PRIVACY_RULES.to_string(), ParseOptions::default());

        if let Some(extra) = extra_rules {
            if extra.len() > MAX_FILTER_LIST_BYTES {
                return Err(ManganError::PayloadTooLarge("filter_list_exceeds_16mib"));
            }
            let extra_count = extra
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('!') && !l.starts_with('#'))
                .count();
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
        let req = Request::new(url, source_url, request_type, "GET")
            .map_err(|_| ManganError::InvalidInput("adblock_invalid_request"))?;
        let res = self.engine.check_network_request(&req);
        let blocked = res.should_block();
        let category = if blocked {
            classify_request_type(request_type).to_string()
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
        let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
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
