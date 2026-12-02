//! Idea #1 (Airlock Reader): Zero-JS, zero-remote-subresource HTML sanitizer powered by `ammonia`.
//!
//! Strips `<script>`, `<style>`, `<iframe>`, `<object>`, `<embed>`, `<svg>`, `<form>`, `<img>`
//! (preventing remote tracking pixels and external subresource leaks), event handlers, and
//! non-HTTPS links. Extracts title, clean sanitized HTML, plain readable text, validated outbound
//! links, and an SPA-shell heuristic indicating whether explicit WebView elevation is likely needed.

use ammonia::Builder;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use url::Url;

use crate::error::{ManganError, Result};
use crate::url_policy::normalize_and_validate_url;

/// Maximum untrusted HTML input size accepted by Airlock (4 MiB, aligned with Idea #4 quarantine).
pub const MAX_AIRLOCK_HTML_BYTES: usize = 4 * 1024 * 1024;
const MAX_EXTRACTED_LINKS: usize = 200;

#[derive(Debug, Clone, Serialize)]
pub struct AirlockLink {
    pub label: String,
    pub url: String,
    pub host: String,
    pub idn_warning: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AirlockDocument {
    pub source_url: String,
    pub title: String,
    pub sanitized_html: String,
    pub plain_text: String,
    pub links: Vec<AirlockLink>,
    pub stripped_img_or_script_hint: bool,
    pub likely_requires_webview_elevation: bool,
}

/// Sanitizes untrusted HTML for Zero-JS Airlock display.
pub fn sanitize_for_airlock(source_url: &str, raw_html: &str) -> Result<AirlockDocument> {
    if raw_html.len() > MAX_AIRLOCK_HTML_BYTES {
        return Err(ManganError::PayloadTooLarge("airlock_html_exceeds_4mib"));
    }
    if raw_html.as_bytes().contains(&0) {
        return Err(ManganError::InvalidInput("airlock_html_contains_nul"));
    }
    let validated_base = normalize_and_validate_url(source_url, true)?;
    let base_url = Url::parse(&validated_base.normalized_url)
        .map_err(|_| ManganError::InvalidInput("airlock_invalid_base_url"))?;

    let title = extract_html_title(raw_html).unwrap_or_else(|| validated_base.host.clone());
    let lower_raw = raw_html.to_ascii_lowercase();
    let had_script_or_img = lower_raw.contains("<script") || lower_raw.contains("<img");

    // Whitelist ONLY inert structural/typographic tags — NO script, style, iframe, img, svg, form, meta, link.
    let allowed_tags: HashSet<&str> = [
        "article",
        "section",
        "main",
        "header",
        "footer",
        "nav",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "p",
        "br",
        "hr",
        "ul",
        "ol",
        "li",
        "dl",
        "dt",
        "dd",
        "blockquote",
        "pre",
        "code",
        "strong",
        "em",
        "b",
        "i",
        "u",
        "s",
        "small",
        "mark",
        "table",
        "thead",
        "tbody",
        "tr",
        "th",
        "td",
        "a",
        "span",
        "div",
    ]
    .into_iter()
    .collect();

    let mut tag_attributes: HashMap<&str, HashSet<&str>> = HashMap::new();
    let mut a_attrs = HashSet::new();
    a_attrs.insert("href");
    tag_attributes.insert("a", a_attrs);

    let allowed_schemes: HashSet<&str> = ["https", "http"].into_iter().collect();

    let base_for_filter = base_url.clone();
    let mut builder = Builder::empty();
    builder
        .tags(allowed_tags)
        .tag_attributes(tag_attributes)
        .url_schemes(allowed_schemes)
        .url_relative(ammonia::UrlRelative::PassThrough)
        .attribute_filter(move |element, attribute, value| {
            if element == "a" && attribute == "href" {
                let resolved = base_for_filter.join(value.trim()).ok()?;
                let verdict = normalize_and_validate_url(resolved.as_str(), true).ok()?;
                return Some(std::borrow::Cow::Owned(verdict.normalized_url));
            }
            Some(std::borrow::Cow::Borrowed(value))
        })
        .link_rel(Some("noopener noreferrer nofollow"))
        .strip_comments(true)
        .add_clean_content_tags([
            "head", "title", "script", "style", "noscript", "template", "svg", "math", "iframe",
            "object", "embed", "noembed", "noframes", "textarea",
        ]);

    let sanitized_html = builder.clean(raw_html).to_string();
    let plain_text = html_to_readable_text(&sanitized_html);
    let links = extract_validated_links(&sanitized_html, &base_url);

    let spa_hint = plain_text.chars().count() < 120
        && (lower_raw.contains("enable javascript")
            || lower_raw.contains("javascript を有効")
            || lower_raw.contains("javascriptを有効")
            || lower_raw.contains("id=\"__next\"")
            || lower_raw.contains("id=\"root\"")
            || lower_raw.contains("id=\"app\""));

    Ok(AirlockDocument {
        source_url: validated_base.normalized_url,
        title,
        sanitized_html,
        plain_text,
        links,
        stripped_img_or_script_hint: had_script_or_img,
        likely_requires_webview_elevation: spa_hint,
    })
}

fn strip_non_title_containers(html: &str) -> String {
    let mut out = String::with_capacity(html.len().min(65_536));
    let lower = html.to_ascii_lowercase();
    let mut pos = 0usize;
    while pos < html.len() {
        let rest_lower = &lower[pos..];
        let Some(lt) = rest_lower.find('<') else {
            out.push_str(&html[pos..]);
            break;
        };
        out.push_str(&html[pos..pos + lt]);
        let tag_start = pos + lt;
        let after_lt = &lower[tag_start..];
        if let Some(after_comment) = after_lt.strip_prefix("<!--") {
            if let Some(end) = after_comment.find("-->") {
                pos = tag_start + 4 + end + 3;
                continue;
            }
            break;
        }
        let mut skipped = false;
        for block in ["script", "style", "svg", "template", "noscript"] {
            let open_pat = format!("<{block}");
            if let Some(rest_after_open) = after_lt.strip_prefix(&open_pat) {
                let next = rest_after_open.as_bytes().first().copied();
                if matches!(
                    next,
                    Some(b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n' | 0x0c)
                ) {
                    let close_pat = format!("</{block}");
                    if let Some(rel_close) = rest_after_open.find(&close_pat) {
                        let close_start = tag_start + open_pat.len() + rel_close + close_pat.len();
                        if let Some(gt) = lower[close_start..].find('>') {
                            pos = close_start + gt + 1;
                            skipped = true;
                            break;
                        }
                    }
                    pos = html.len();
                    skipped = true;
                    break;
                }
            }
        }
        if skipped {
            continue;
        }
        out.push('<');
        pos = tag_start + 1;
    }
    out
}

fn find_html_tag_open(lower: &str, tag: &str) -> Option<usize> {
    let needle = format!("<{tag}");
    let mut search_from = 0usize;
    while let Some(rel) = lower[search_from..].find(&needle) {
        let start = search_from + rel;
        let after = start + needle.len();
        let next = lower.as_bytes().get(after).copied();
        if matches!(
            next,
            Some(b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n' | 0x0c)
        ) {
            return Some(start);
        }
        search_from = after;
    }
    None
}

fn find_html_tag_close(lower: &str, tag: &str) -> Option<usize> {
    let needle = format!("</{tag}");
    let mut search_from = 0usize;
    while let Some(rel) = lower[search_from..].find(&needle) {
        let start = search_from + rel;
        let after = start + needle.len();
        let tail = lower[after..].trim_start_matches([' ', '\t', '\r', '\n', '\x0c']);
        if tail.starts_with('>') {
            return Some(start);
        }
        search_from = after;
    }
    None
}

fn find_tag_close_gt(slice: &str) -> Option<usize> {
    let mut quote: Option<u8> = None;
    for (idx, b) in slice.bytes().enumerate() {
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'>' => return Some(idx),
            None => {}
        }
    }
    None
}

fn extract_html_title(html: &str) -> Option<String> {
    let cleaned = strip_non_title_containers(html);
    let lower = cleaned.to_ascii_lowercase();
    let mut search_from = 0usize;
    while let Some(rel) = find_html_tag_open(&lower[search_from..], "title") {
        let start_tag = search_from + rel;
        let gt_rel = find_tag_close_gt(&cleaned[start_tag..])?;
        let open_tag = &cleaned[start_tag..start_tag + gt_rel + 1];
        let after_open = start_tag + gt_rel + 1;
        // Skip self-closing `<title/>` tags instead of consuming the rest of the document.
        if open_tag.trim_end_matches('>').trim_end().ends_with('/') {
            search_from = after_open;
            continue;
        }
        let end_rel = find_html_tag_close(&lower[after_open..], "title")?;
        let raw_title = &cleaned[after_open..after_open + end_rel];
        let decoded = decode_basic_entities(raw_title);
        let filtered: String = decoded
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        let collapsed: String = filtered.split_whitespace().collect::<Vec<_>>().join(" ");
        if collapsed.is_empty() {
            search_from = after_open + end_rel + 1;
            continue;
        }
        return Some(collapsed.chars().take(180).collect());
    }
    None
}

fn html_to_readable_text(sanitized_html: &str) -> String {
    let mut out = String::with_capacity(sanitized_html.len() / 2);
    let mut in_tag = false;
    let mut tag_buf = String::new();
    for ch in sanitized_html.chars() {
        match ch {
            '<' => {
                in_tag = true;
                tag_buf.clear();
            }
            '>' if in_tag => {
                in_tag = false;
                let tag = tag_buf
                    .trim_start_matches('/')
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if matches!(
                    tag.as_str(),
                    "p" | "br"
                        | "div"
                        | "li"
                        | "tr"
                        | "h1"
                        | "h2"
                        | "h3"
                        | "h4"
                        | "h5"
                        | "h6"
                        | "blockquote"
                        | "pre"
                        | "hr"
                ) && !out.ends_with('\n')
                {
                    out.push('\n');
                }
            }
            _ if in_tag => {
                if tag_buf.len() < 32 {
                    tag_buf.push(ch);
                }
            }
            _ => out.push(ch),
        }
    }
    let decoded = decode_basic_entities(&out);
    let mut lines = Vec::new();
    for line in decoded.lines() {
        let compact: String = line.split_whitespace().collect::<Vec<_>>().join(" ");
        if !compact.is_empty() {
            lines.push(compact);
        }
    }
    lines.join("\n")
}

fn extract_validated_links(sanitized_html: &str, base_url: &Url) -> Vec<AirlockLink> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let lower = sanitized_html.to_ascii_lowercase();
    let mut pos = 0usize;

    while let Some(rel) = find_html_tag_open(&lower[pos..], "a") {
        let tag_start = pos + rel;
        let Some(gt_rel) = find_tag_close_gt(&sanitized_html[tag_start..]) else {
            break;
        };
        let attrs = &sanitized_html[tag_start + 2..tag_start + gt_rel];
        let after_open = tag_start + gt_rel + 1;
        let (label_raw, next_pos) =
            if let Some(close_rel) = find_html_tag_close(&lower[after_open..], "a") {
                let close_start = after_open + close_rel;
                let close_end = lower[close_start..]
                    .find('>')
                    .map(|g| close_start + g + 1)
                    .unwrap_or(sanitized_html.len());
                (&sanitized_html[after_open..close_start], close_end)
            } else {
                ("", after_open)
            };
        pos = next_pos;

        if let Some(href) = extract_href_attr(attrs) {
            let resolved = match base_url.join(decode_basic_entities(href).trim()) {
                Ok(u) => u.to_string(),
                Err(_) => continue,
            };
            if let Ok(verdict) = normalize_and_validate_url(&resolved, true) {
                if seen.insert(verdict.normalized_url.clone()) {
                    let clean_label = html_to_readable_text(label_raw);
                    let label = if clean_label.is_empty() {
                        verdict.host.clone()
                    } else {
                        clean_label.chars().take(120).collect()
                    };
                    out.push(AirlockLink {
                        label,
                        url: verdict.normalized_url,
                        host: verdict.host,
                        idn_warning: verdict.idn_homograph_warning,
                    });
                    if out.len() >= MAX_EXTRACTED_LINKS {
                        break;
                    }
                }
            }
        }
    }
    out
}

fn extract_href_attr(attrs: &str) -> Option<&str> {
    let lower = attrs.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut search_from = 0usize;
    while let Some(rel) = lower[search_from..].find("href") {
        let idx = search_from + rel;
        let boundary_ok = idx == 0 || bytes[idx - 1].is_ascii_whitespace();
        search_from = idx + 4;
        if !boundary_ok {
            continue;
        }
        let mut cur = idx + 4;
        while cur < bytes.len() && bytes[cur].is_ascii_whitespace() {
            cur += 1;
        }
        if bytes.get(cur) != Some(&b'=') {
            continue;
        }
        cur += 1;
        while cur < bytes.len() && bytes[cur].is_ascii_whitespace() {
            cur += 1;
        }
        match bytes.get(cur).copied() {
            Some(q @ (b'"' | b'\'')) => {
                let start = cur + 1;
                let rest = &attrs[start..];
                let end = rest.find(q as char)?;
                return Some(&rest[..end]);
            }
            _ => continue,
        }
    }
    None
}

fn decode_basic_entities(input: &str) -> String {
    input
        .replace("&lt;", "<")
        .replace("&#60;", "<")
        .replace("&#x3c;", "<")
        .replace("&#X3C;", "<")
        .replace("&#x3C;", "<")
        .replace("&gt;", ">")
        .replace("&#62;", ">")
        .replace("&#x3e;", ">")
        .replace("&#X3E;", ">")
        .replace("&#x3E;", ">")
        .replace("&quot;", "\"")
        .replace("&#34;", "\"")
        .replace("&#x22;", "\"")
        .replace("&#X22;", "\"")
        .replace("&#39;", "'")
        .replace("&#x27;", "'")
        .replace("&#X27;", "'")
        .replace("&apos;", "'")
        .replace("&#x2f;", "/")
        .replace("&#x2F;", "/")
        .replace("&#x3d;", "=")
        .replace("&#x3D;", "=")
        .replace("&nbsp;", " ")
        .replace("&#160;", " ")
        .replace("&#38;", "&")
        .replace("&#x26;", "&")
        .replace("&#X26;", "&")
        .replace("&amp;", "&")
}
