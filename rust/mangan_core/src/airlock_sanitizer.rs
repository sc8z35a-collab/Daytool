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
    let validated_base = normalize_and_validate_url(source_url, true)?;
    let base_url = Url::parse(&validated_base.normalized_url)
        .map_err(|_| ManganError::InvalidInput("airlock_invalid_base_url"))?;

    let title = extract_html_title(raw_html).unwrap_or_else(|| validated_base.host.clone());
    let lower_raw = raw_html.to_ascii_lowercase();
    let had_script_or_img = lower_raw.contains("<script") || lower_raw.contains("<img");

    // Extract body fragment if present so `<head>` metadata never pollutes text output.
    let working_html = extract_body_inner(raw_html).unwrap_or(raw_html);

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

    let mut builder = Builder::empty();
    builder
        .tags(allowed_tags)
        .tag_attributes(tag_attributes)
        .url_schemes(allowed_schemes)
        .link_rel(Some("noopener noreferrer nofollow"))
        .strip_comments(true)
        .add_clean_content_tags(["script", "style", "noscript", "template", "svg", "math"]);

    let sanitized_html = builder.clean(working_html).to_string();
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

fn extract_html_title(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let start_tag = lower.find("<title")?;
    let after_open = html[start_tag..].find('>')? + start_tag + 1;
    let end_rel = lower[after_open..].find("</title>")?;
    let raw_title = &html[after_open..after_open + end_rel];
    let decoded = decode_basic_entities(raw_title);
    let collapsed: String = decoded.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        None
    } else {
        Some(collapsed.chars().take(180).collect())
    }
}

fn extract_body_inner(html: &str) -> Option<&str> {
    let lower = html.to_ascii_lowercase();
    let start_tag = lower.find("<body")?;
    let after_open = html[start_tag..].find('>')? + start_tag + 1;
    let end = lower[after_open..]
        .rfind("</body>")
        .map(|rel| after_open + rel)
        .unwrap_or(html.len());
    Some(&html[after_open..end])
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
    let mut cursor = sanitized_html;

    while let Some(pos) = cursor.find("<a ") {
        cursor = &cursor[pos + 3..];
        let Some(tag_end) = cursor.find('>') else {
            break;
        };
        let attrs = &cursor[..tag_end];
        cursor = &cursor[tag_end + 1..];
        let close = cursor.find("</a>").unwrap_or(0);
        let label_raw = &cursor[..close];
        if close > 0 {
            cursor = &cursor[close + 4..];
        }

        if let Some(href) = extract_href_attr(attrs) {
            let resolved = match base_url.join(&decode_basic_entities(href)) {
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
    let idx = attrs.find("href=\"")?;
    let rest = &attrs[idx + 6..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

fn decode_basic_entities(input: &str) -> String {
    input
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&nbsp;", " ")
}
