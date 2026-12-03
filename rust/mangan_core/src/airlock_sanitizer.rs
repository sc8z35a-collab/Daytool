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
        .generic_attributes(HashSet::new())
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
            "head",
            "title",
            "script",
            "style",
            "noscript",
            "template",
            "svg",
            "math",
            "iframe",
            "object",
            "embed",
            "noembed",
            "noframes",
            "textarea",
            "xmp",
            "plaintext",
            "listing",
            "applet",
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

fn is_bidi_format_char(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

fn is_html_tag_boundary(b: Option<u8>) -> bool {
    matches!(b, Some(b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n' | 0x0c))
}

fn find_html_comment_end(after_open: &str) -> Option<usize> {
    // WHATWG §13.2.5.49: handle abruptly closed comments `<!-->` and `<!--->`, plus `-->` / `--!>`.
    if after_open.starts_with('>') {
        return Some(1);
    }
    if after_open.starts_with("->") {
        return Some(2);
    }
    let bytes = after_open.as_bytes();
    let mut i = 0usize;
    while i + 2 < bytes.len() {
        if bytes[i] == b'-' && bytes[i + 1] == b'-' {
            if bytes[i + 2] == b'>' {
                return Some(i + 3);
            }
            if bytes[i + 2] == b'!' && bytes.get(i + 3) == Some(&b'>') {
                return Some(i + 4);
            }
        }
        i += 1;
    }
    None
}

fn strip_non_title_containers(html: &str) -> String {
    const NON_TITLE_BLOCKS: &[&str] = &[
        "script",
        "style",
        "svg",
        "math",
        "template",
        "noscript",
        "iframe",
        "textarea",
        "xmp",
        "plaintext",
        "noembed",
        "noframes",
        "object",
    ];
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
            if let Some(end) = find_html_comment_end(after_comment) {
                pos = tag_start + 4 + end;
                continue;
            }
            break;
        }
        let mut skipped = false;
        for &block in NON_TITLE_BLOCKS {
            let open_pat = format!("<{block}");
            if let Some(rest_after_open) = after_lt.strip_prefix(&open_pat) {
                let next = rest_after_open.as_bytes().first().copied();
                if is_html_tag_boundary(next) {
                    let Some(open_gt) = find_tag_close_gt(&html[tag_start..]) else {
                        pos = html.len();
                        skipped = true;
                        break;
                    };
                    let open_end = tag_start + open_gt + 1;
                    let open_tag = &html[tag_start..open_end];
                    // Foreign/void-capable containers like `<svg/>` or `<math/>` self-close.
                    if matches!(block, "svg" | "math")
                        && open_tag.trim_end_matches('>').trim_end().ends_with('/')
                    {
                        pos = open_end;
                        skipped = true;
                        break;
                    }
                    if block == "plaintext" {
                        pos = html.len();
                        skipped = true;
                        break;
                    }
                    let nestable = matches!(block, "svg" | "math" | "template");
                    let close_pat = format!("</{block}");
                    let mut depth = 1usize;
                    let mut scan = open_end;
                    let mut found_end = None;
                    while scan < lower.len() {
                        let Some(rel_lt) = lower[scan..].find('<') else {
                            break;
                        };
                        let cur = scan + rel_lt;
                        let slice = &lower[cur..];
                        if let Some(after_close) = slice.strip_prefix(&close_pat) {
                            let b = after_close.as_bytes().first().copied();
                            if is_html_tag_boundary(b) {
                                if let Some(gt) = after_close.find('>') {
                                    depth -= 1;
                                    scan = cur + close_pat.len() + gt + 1;
                                    if depth == 0 {
                                        found_end = Some(scan);
                                        break;
                                    }
                                    continue;
                                }
                            }
                        } else if nestable {
                            if let Some(after_nested) = slice.strip_prefix(&open_pat) {
                                if is_html_tag_boundary(after_nested.as_bytes().first().copied()) {
                                    if let Some(gt) = find_tag_close_gt(&html[cur..]) {
                                        let nested_end = cur + gt + 1;
                                        let self_closing = matches!(block, "svg" | "math")
                                            && html[cur..nested_end]
                                                .trim_end_matches('>')
                                                .trim_end()
                                                .ends_with('/');
                                        if !self_closing {
                                            depth = depth.saturating_add(1);
                                        }
                                        scan = nested_end;
                                        continue;
                                    }
                                }
                            }
                        }
                        scan = cur + 1;
                    }
                    pos = found_end.unwrap_or(html.len());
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
        if is_html_tag_boundary(next) {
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
    let mut expect_attr_val = false;
    for (idx, b) in slice.bytes().enumerate() {
        match quote {
            Some(q) if b == q => {
                quote = None;
                expect_attr_val = false;
            }
            Some(_) => {}
            None => {
                if b == b'>' {
                    return Some(idx);
                }
                if expect_attr_val {
                    if b.is_ascii_whitespace() {
                        continue;
                    }
                    if b == b'"' || b == b'\'' {
                        quote = Some(b);
                    }
                    expect_attr_val = false;
                } else if b == b'=' {
                    expect_attr_val = true;
                }
            }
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
            .filter(|c| !is_bidi_format_char(*c))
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
    let mut quote: Option<char> = None;
    let mut expect_val = false;
    let mut tag_buf = String::new();
    for ch in sanitized_html.chars() {
        if in_tag {
            if let Some(q) = quote {
                if ch == q {
                    quote = None;
                    expect_val = false;
                }
                continue;
            }
            if ch == '>' {
                in_tag = false;
                expect_val = false;
                let tag = tag_buf
                    .trim_start_matches('/')
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .trim_end_matches('/')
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
                        | "article"
                        | "section"
                        | "main"
                        | "header"
                        | "footer"
                        | "nav"
                        | "dt"
                        | "dd"
                        | "table"
                ) && !out.ends_with('\n')
                {
                    out.push('\n');
                } else if matches!(tag.as_str(), "td" | "th") && !out.ends_with([' ', '\n']) {
                    out.push(' ');
                }
                continue;
            }
            if expect_val {
                if ch.is_ascii_whitespace() {
                    continue;
                }
                if ch == '"' || ch == '\'' {
                    quote = Some(ch);
                }
                expect_val = false;
            } else if ch == '=' {
                expect_val = true;
            }
            if tag_buf.len() < 32 {
                tag_buf.push(ch);
            }
            continue;
        }
        if ch == '<' {
            in_tag = true;
            quote = None;
            expect_val = false;
            tag_buf.clear();
        } else {
            out.push(ch);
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
    // Tokenize HTML attributes left-to-right so `href=...` embedded inside another
    // quoted attribute value (e.g. `title="href='https://evil.example'"`) is skipped.
    let bytes = attrs.as_bytes();
    let mut cur = 0usize;
    while cur < bytes.len() {
        while cur < bytes.len() && (bytes[cur].is_ascii_whitespace() || bytes[cur] == b'/') {
            cur += 1;
        }
        if cur >= bytes.len() {
            break;
        }
        let name_start = cur;
        while cur < bytes.len()
            && !bytes[cur].is_ascii_whitespace()
            && bytes[cur] != b'='
            && bytes[cur] != b'/'
            && bytes[cur] != b'>'
        {
            cur += 1;
        }
        let name = &attrs[name_start..cur];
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
        if cur >= bytes.len() {
            break;
        }
        let (val, next_cur) = match bytes[cur] {
            q @ (b'"' | b'\'') => {
                let start = cur + 1;
                let end_rel = attrs[start..].find(q as char)?;
                (&attrs[start..start + end_rel], start + end_rel + 1)
            }
            _ => {
                let start = cur;
                while cur < bytes.len() && !bytes[cur].is_ascii_whitespace() && bytes[cur] != b'>' {
                    cur += 1;
                }
                (&attrs[start..cur], cur)
            }
        };
        cur = next_cur;
        if name.eq_ignore_ascii_case("href") {
            return Some(val);
        }
    }
    None
}

fn decode_basic_entities(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after_amp = &rest[amp + 1..];
        let mut decoded = None;
        let mut consumed = 0usize;
        if let Some(semi) = after_amp.find(';') {
            if semi > 0 && semi <= 12 {
                let ent = &after_amp[..semi];
                decoded = if let Some(num) = ent.strip_prefix('#') {
                    let code = if let Some(hex) =
                        num.strip_prefix('x').or_else(|| num.strip_prefix('X'))
                    {
                        u32::from_str_radix(hex, 16).ok()
                    } else {
                        num.parse::<u32>().ok()
                    };
                    code.and_then(char::from_u32)
                        .filter(|&c| {
                            c != '\0' && (!c.is_control() || matches!(c, '\t' | '\n' | '\r'))
                        })
                        .map(|c| if c == '\u{00A0}' { ' ' } else { c })
                } else {
                    match ent.to_ascii_lowercase().as_str() {
                        "lt" => Some('<'),
                        "gt" => Some('>'),
                        "quot" => Some('"'),
                        "apos" => Some('\''),
                        "nbsp" => Some(' '),
                        "amp" => Some('&'),
                        _ => None,
                    }
                };
                if decoded.is_some() {
                    consumed = semi + 1;
                }
            }
        }
        if let Some(ch) = decoded {
            out.push(ch);
            rest = &after_amp[consumed..];
        } else {
            out.push('&');
            rest = after_amp;
        }
    }
    out.push_str(rest);
    out
}
