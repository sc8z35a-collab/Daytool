//! Idea #3: On-device noise-reduction search reranker (local Goggles / uBlacklist-compatible).
//!
//! Runs strictly on-device with zero telemetry:
//! - Deduplicates canonicalized URLs across Brave Search API & self-hosted SearXNG.
//! - Applies user-editable uBlacklist-compatible rules (`*://*.spam.example/*` to hide/demote,
//!   `@*://docs.rs/*` to boost).
//! - Downranks known content-farm / SEO-noise heuristics and boosts primary official domains.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

use crate::url_policy::normalize_and_validate_url;

#[derive(Debug, Clone, Deserialize)]
pub struct RawSearchResult {
    pub title: String,
    pub url: String,
    #[serde(default)]
    pub snippet: String,
    #[serde(default)]
    pub engine: String,
    #[serde(default)]
    pub rank_index: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct RankedSearchResult {
    pub title: String,
    pub url: String,
    pub host: String,
    pub snippet: String,
    pub sources: Vec<String>,
    pub score: i32,
    pub boosted: bool,
    pub demoted: bool,
    pub idn_warning: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RerankSummary {
    pub results: Vec<RankedSearchResult>,
    pub hidden_count: usize,
    pub deduplicated_count: usize,
    pub invalid_dropped_count: usize,
}

#[derive(Debug, Clone)]
enum RuleKind {
    Block,
    Boost,
}

#[derive(Debug, Clone)]
struct ParsedRule {
    kind: RuleKind,
    host_suffix: String,
    path_prefix: Option<(String, bool)>, // (prefix, wildcard_suffix)
}

const PRIMARY_DOC_SUFFIXES: &[&str] = &[
    ".go.jp",
    ".ac.jp",
    ".gov",
    ".edu",
    ".ietf.org",
    "developer.android.com",
    "docs.rs",
    "doc.rust-lang.org",
    "developer.mozilla.org",
    "github.com",
    "wikipedia.org",
    "rfc-editor.org",
    "owasp.org",
];

pub const MAX_RERANK_RESULTS: usize = 2000;
pub const MAX_UBLACKLIST_RULES: usize = 4096;
const MAX_SOURCES_PER_RESULT: usize = 16;

fn sanitize_display_text(raw: &str, max_chars: usize) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(max_chars)
        .collect();
    cleaned.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Reranks raw multi-engine search results on-device using uBlacklist-compatible rules.
pub fn rerank_results(
    raw: &[RawSearchResult],
    ublacklist_rules: &str,
    hide_blocked: bool,
) -> RerankSummary {
    let rules = parse_ublacklist_rules(ublacklist_rules);
    let mut merged: HashMap<String, RankedSearchResult> = HashMap::new();
    let mut hidden_count = 0usize;
    let mut deduplicated_count = 0usize;
    let mut invalid_dropped_count = 0usize;

    for (idx, item) in raw.iter().take(MAX_RERANK_RESULTS).enumerate() {
        let Ok(verdict) = normalize_and_validate_url(&item.url, true) else {
            invalid_dropped_count += 1;
            continue;
        };

        let path = extract_path(&verdict.normalized_url);
        let mut blocked = false;
        let mut boosted = false;
        for rule in &rules {
            if rule_matches(rule, &verdict.host, path) {
                match rule.kind {
                    RuleKind::Block => blocked = true,
                    RuleKind::Boost => boosted = true,
                }
            }
        }
        // Explicit boost (`@`) overrides block rule for allowlisted exceptions.
        if boosted {
            blocked = false;
        }
        if blocked && hide_blocked {
            hidden_count += 1;
            continue;
        }

        let pos = if item.rank_index > 0 {
            item.rank_index
        } else {
            idx + 1
        };
        let penalty = i32::try_from(pos).unwrap_or(i32::MAX).saturating_mul(22);
        let mut base_score = 1000i32.saturating_sub(penalty).max(100);
        let mut demoted = false;

        if boosted {
            base_score = base_score.saturating_add(240);
        }
        if blocked {
            base_score = base_score.saturating_sub(400);
            demoted = true;
        }
        if is_primary_reference_host(&verdict.host) {
            base_score = base_score.saturating_add(90);
        }
        if looks_like_seo_noise(&item.title, &verdict.normalized_url) {
            base_score = base_score.saturating_sub(120);
            demoted = true;
        }

        let clean_engine = sanitize_display_text(&item.engine, 48);
        let engine_label = if clean_engine.is_empty() {
            "search".to_string()
        } else {
            clean_engine
        };
        let clean_title = sanitize_display_text(&item.title, 200);
        let clean_snippet = sanitize_display_text(&item.snippet, 360);

        if let Some(existing) = merged.get_mut(&verdict.normalized_url) {
            deduplicated_count += 1;
            if base_score > existing.score {
                existing.score = base_score;
            }
            if existing.sources.len() < MAX_SOURCES_PER_RESULT
                && !existing.sources.contains(&engine_label)
            {
                existing.sources.push(engine_label);
                // Multi-engine consensus bonus (independent indices agreeing).
                existing.score = existing.score.saturating_add(75);
            }
            existing.boosted |= boosted;
            existing.demoted = (existing.demoted || demoted) && !existing.boosted;
            if existing.title.is_empty() && !clean_title.is_empty() {
                existing.title = clean_title;
            }
            if existing.snippet.chars().count() < clean_snippet.chars().count() {
                existing.snippet = clean_snippet;
            }
        } else {
            merged.insert(
                verdict.normalized_url.clone(),
                RankedSearchResult {
                    title: clean_title,
                    url: verdict.normalized_url,
                    host: verdict.host,
                    snippet: clean_snippet,
                    sources: vec![engine_label],
                    score: base_score,
                    boosted,
                    demoted,
                    idn_warning: verdict.idn_homograph_warning,
                },
            );
        }
    }

    let mut results: Vec<RankedSearchResult> = merged.into_values().collect();
    results.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.url.cmp(&b.url)));

    RerankSummary {
        results,
        hidden_count,
        deduplicated_count,
        invalid_dropped_count,
    }
}

fn strip_scheme_ci(body: &str) -> &str {
    for prefix in ["*://", "https://", "http://"] {
        if body.len() >= prefix.len()
            && body.is_char_boundary(prefix.len())
            && body[..prefix.len()].eq_ignore_ascii_case(prefix)
        {
            return &body[prefix.len()..];
        }
    }
    body
}

fn parse_ublacklist_rules(raw: &str) -> Vec<ParsedRule> {
    let mut rules = Vec::new();
    for line in raw.lines() {
        if rules.len() >= MAX_UBLACKLIST_RULES {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with('!')
            || trimmed.chars().any(|c| c.is_control())
        {
            continue;
        }
        let (kind, body) = if let Some(rest) = trimmed.strip_prefix('@') {
            (RuleKind::Boost, rest.trim())
        } else {
            (RuleKind::Block, trimmed)
        };

        // Supports uBlacklist match patterns (`*://*.example.com/*`, `https://foo.jp/blog/*`)
        // as well as bare domain lines (`spam.example.jp`), case-insensitively on scheme.
        let without_scheme = strip_scheme_ci(body);

        let (host_raw, path_part) = match without_scheme.find('/') {
            Some(i) => (&without_scheme[..i], Some(&without_scheme[i..])),
            None => (without_scheme, None),
        };

        // Strip optional userinfo, `:port`, `?query`, or `#fragment` attached to the host segment.
        let host_no_qf = host_raw.split(['?', '#']).next().unwrap_or(host_raw).trim();
        let host_no_user = host_no_qf
            .rsplit_once('@')
            .map(|(_, h)| h)
            .unwrap_or(host_no_qf);
        let host_no_port = if host_no_user.starts_with('[') {
            host_no_user
                .find(']')
                .map(|i| &host_no_user[..=i])
                .unwrap_or(host_no_user)
        } else {
            host_no_user.split(':').next().unwrap_or(host_no_user)
        };

        let mut stripped_host = host_no_port;
        while let Some(rest) = stripped_host.strip_prefix("*.") {
            stripped_host = rest;
        }
        let host_clean = stripped_host.trim_end_matches('.').to_ascii_lowercase();
        if host_clean.is_empty() || host_clean == "*" || host_clean.contains('*') {
            continue;
        }

        let path_prefix = path_part.and_then(|p| {
            let path_only = p.split(['?', '#']).next().unwrap_or(p);
            let had_wildcard = path_only.ends_with('*');
            let stripped = path_only.trim_end_matches('*');
            if stripped.is_empty() || stripped == "/" {
                None
            } else {
                Some((stripped.to_string(), had_wildcard))
            }
        });

        rules.push(ParsedRule {
            kind,
            host_suffix: host_clean,
            path_prefix,
        });
    }
    rules
}

fn rule_matches(rule: &ParsedRule, host: &str, path: &str) -> bool {
    let host_match = host == rule.host_suffix
        || (host.len() > rule.host_suffix.len()
            && host.ends_with(&rule.host_suffix)
            && host.as_bytes()[host.len() - rule.host_suffix.len() - 1] == b'.');
    if !host_match {
        return false;
    }
    match &rule.path_prefix {
        Some((prefix, had_wildcard)) => {
            if !path.starts_with(prefix) {
                return false;
            }
            if *had_wildcard || prefix.ends_with('/') || path.len() == prefix.len() {
                true
            } else {
                path.as_bytes().get(prefix.len()) == Some(&b'/')
            }
        }
        None => true,
    }
}

fn extract_path(url: &str) -> &str {
    if let Some(after_scheme) = url.find("://").map(|i| i + 3) {
        let rest = &url[after_scheme..];
        let path_end = rest.find(['?', '#']).unwrap_or(rest.len());
        let authority_and_path = &rest[..path_end];
        if let Some(slash) = authority_and_path.find('/') {
            return &authority_and_path[slash..];
        }
    }
    "/"
}

fn is_primary_reference_host(host: &str) -> bool {
    PRIMARY_DOC_SUFFIXES.iter().any(|suffix| {
        if let Some(dot_suf) = suffix.strip_prefix('.') {
            host == dot_suf || host.ends_with(suffix)
        } else {
            host == *suffix
                || (host.len() > suffix.len()
                    && host.ends_with(suffix)
                    && host.as_bytes()[host.len() - suffix.len() - 1] == b'.')
        }
    })
}

fn looks_like_seo_noise(title: &str, url: &str) -> bool {
    let tl = title.to_ascii_lowercase();
    let ul = url.to_ascii_lowercase();
    (tl.contains("いかがでしたか") || tl.contains("調べてみました"))
        || ul.contains("/matome/")
        || ul.contains("/amp/")
}
