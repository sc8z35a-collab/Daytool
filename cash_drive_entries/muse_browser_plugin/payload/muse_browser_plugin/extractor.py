"""Zero-dependency HTML/DOM cleaner, hidden-element stripper, Markdown & structure extractor.

Defends against OWASP LLM01 hidden-DOM prompt injection (Q2:A):
- Drops `<script>`, `<style>`, `<noscript>`, `<template>`, `<svg>`, HTML comments
- Drops nodes with `hidden`, `aria-hidden="true"`, `display:none`, `visibility:hidden`,
  `opacity:0`, `font-size:0`, or off-screen negative positioning (`left:-9999px`)
- Extracts structured outline (headings + char offsets), Markdown tables, links, and code blocks
- Detects JavaScript-only SPA shells that require automatic escalation to Tier-2 Chromium (Q9:A)
"""

from __future__ import annotations

import html
import re
import shutil
import subprocess
import tempfile
import urllib.parse
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

from .security import sanitize_untrusted_text

_VOID_TAGS = frozenset(
    {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}
)
_DROP_CONTENT_TAGS = frozenset({"script", "style", "noscript", "template", "svg", "iframe", "object", "embed"})
_BOILERPLATE_TAGS = frozenset({"nav", "footer", "aside"})
_BLOCK_TAGS = frozenset({"p", "div", "section", "article", "main", "blockquote", "li", "tr", "hr", "h1", "h2", "h3", "h4", "h5", "h6", "pre"})

_HIDDEN_STYLE_RE = re.compile(
    r"(?i)(display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?(?:\s*;|\s*$)|"
    r"font-size\s*:\s*0(?:px|em|rem|%)?(?:\s*;|\s*$)|"
    r"(?:left|top|text-indent)\s*:\s*-\d{4,}px|"
    r"clip\s*:\s*rect\(\s*0(?:px)?\s*,?\s*0(?:px)?\s*,?\s*0(?:px)?\s*,?\s*0(?:px)?\s*\))"
)

_SPA_ROOT_RE = re.compile(
    r'(?i)(<div\s+id=["\'](?:root|app|__next|__nuxt)["\']\s*>\s*</div>|'
    r"you need to enable javascript|please enable javascript|javascript is required|"
    r"__NEXT_DATA__|window\.__INITIAL_STATE__)"
)


@dataclass
class ExtractedDocument:
    title: str
    markdown: str
    outline: list[dict[str, Any]] = field(default_factory=list)
    links: list[dict[str, str]] = field(default_factory=list)
    tables: list[list[list[str]]] = field(default_factory=list)
    code_blocks: list[dict[str, str]] = field(default_factory=list)
    hidden_nodes_stripped: int = 0
    unicode_chars_stripped: int = 0
    injection_warnings: list[str] = field(default_factory=list)
    needs_js_rendering: bool = False


def _is_hidden_attrs(attrs_map: dict[str, str]) -> bool:
    if "hidden" in attrs_map:
        return True
    if attrs_map.get("aria-hidden", "").strip().lower() == "true":
        return True
    style = attrs_map.get("style", "")
    if style and _HIDDEN_STYLE_RE.search(style):
        return True
    cls = attrs_map.get("class", "").lower().split()
    if any(c in {"sr-only", "visually-hidden", "d-none", "hidden"} for c in cls):
        return True
    return False


class _SafeMarkdownHTMLParser(HTMLParser):
    def __init__(self, base_url: str, *, full_dom: bool = False) -> None:
        super().__init__(convert_charrefs=True)
        self._base_url = base_url
        self._full_dom = full_dom

        self.title_parts: list[str] = []
        self._in_title = False

        self._skip_depth = 0
        self.hidden_nodes_stripped = 0

        self._parts: list[str] = []
        self.outline: list[dict[str, Any]] = []
        self.links: list[dict[str, str]] = []
        self._seen_links: set[str] = set()
        self.tables: list[list[list[str]]] = []
        self.code_blocks: list[dict[str, str]] = []

        self._heading_level: int | None = None
        self._heading_buf: list[str] = []

        self._in_pre = False
        self._code_lang = ""
        self._code_buf: list[str] = []

        self._in_a_href: str | None = None
        self._a_text_buf: list[str] = []

        self._in_table = False
        self._cur_table: list[list[str]] = []
        self._cur_row: list[str] = []
        self._in_cell = False
        self._cell_buf: list[str] = []

    def _current_length(self) -> int:
        return sum(len(p) for p in self._parts)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attrs_map = {k.lower(): (v or "") for k, v in attrs}

        if self._skip_depth > 0:
            if t not in _VOID_TAGS:
                self._skip_depth += 1
            return

        if t in _DROP_CONTENT_TAGS:
            if t not in _VOID_TAGS:
                self._skip_depth = 1
            return

        if _is_hidden_attrs(attrs_map):
            self.hidden_nodes_stripped += 1
            if t not in _VOID_TAGS:
                self._skip_depth = 1
            return

        if not self._full_dom and t in _BOILERPLATE_TAGS:
            if t not in _VOID_TAGS:
                self._skip_depth = 1
            return

        if t == "title":
            self._in_title = True
            return

        if t in ("h1", "h2", "h3", "h4", "h5", "h6"):
            self._heading_level = int(t[1])
            self._heading_buf = []
            return

        if t == "pre":
            self._in_pre = True
            self._code_lang = ""
            self._code_buf = []
            return

        if t == "code" and self._in_pre:
            cls = attrs_map.get("class", "")
            m = re.search(r"(?:language|lang)-([a-zA-Z0-9_+-]+)", cls)
            if m:
                self._code_lang = m.group(1)
            return

        if t == "a":
            href = attrs_map.get("href", "").strip()
            if href and not href.lower().startswith(("javascript:", "data:", "vbscript:", "mailto:")):
                abs_url = urllib.parse.urljoin(self._base_url, href)
                if abs_url.startswith(("http://", "https://")):
                    self._in_a_href = abs_url
                    self._a_text_buf = []
            return

        if t == "table":
            self._in_table = True
            self._cur_table = []
            return
        if t == "tr" and self._in_table:
            self._cur_row = []
            return
        if t in ("td", "th") and self._in_table:
            self._in_cell = True
            self._cell_buf = []
            return

        if t == "br":
            self._parts.append("\n")
        elif t == "hr":
            self._parts.append("\n---\n")
        elif t == "li":
            self._parts.append("\n- ")
        elif t == "blockquote":
            self._parts.append("\n> ")
        elif t in _BLOCK_TAGS:
            self._parts.append("\n\n")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if self._skip_depth > 0:
            if t not in _VOID_TAGS:
                self._skip_depth -= 1
            return

        if t == "title":
            self._in_title = False
            return

        if t in ("h1", "h2", "h3", "h4", "h5", "h6") and self._heading_level is not None:
            heading_text = _collapse_ws("".join(self._heading_buf))
            if heading_text:
                self._parts.append("\n\n")
                offset = self._current_length()
                prefix = "#" * self._heading_level
                self._parts.append(f"{prefix} {heading_text}\n\n")
                self.outline.append(
                    {
                        "index": len(self.outline),
                        "level": self._heading_level,
                        "text": heading_text,
                        "offset": offset,
                    }
                )
            self._heading_level = None
            self._heading_buf = []
            return

        if t == "pre" and self._in_pre:
            code_text = "".join(self._code_buf).strip("\n")
            if code_text:
                self.code_blocks.append({"lang": self._code_lang, "code": code_text})
                self._parts.append(f"\n\n```{self._code_lang}\n{code_text}\n```\n\n")
            self._in_pre = False
            self._code_lang = ""
            self._code_buf = []
            return

        if t == "a" and self._in_a_href is not None:
            label = _collapse_ws("".join(self._a_text_buf)) or self._in_a_href
            if self._in_a_href not in self._seen_links and len(self.links) < 500:
                self._seen_links.add(self._in_a_href)
                self.links.append({"text": label[:200], "url": self._in_a_href})
            if not self._in_cell and self._heading_level is None:
                self._parts.append(f"[{label}]({self._in_a_href})")
            elif self._in_cell:
                self._cell_buf.append(label)
            elif self._heading_level is not None:
                self._heading_buf.append(label)
            self._in_a_href = None
            self._a_text_buf = []
            return

        if t in ("td", "th") and self._in_cell:
            cell = _collapse_ws("".join(self._cell_buf))
            self._cur_row.append(cell)
            self._in_cell = False
            self._cell_buf = []
            return

        if t == "tr" and self._in_table:
            if any(c for c in self._cur_row):
                self._cur_table.append(self._cur_row)
            self._cur_row = []
            return

        if t == "table" and self._in_table:
            if self._cur_table:
                self.tables.append(self._cur_table)
                self._parts.append("\n\n" + _render_markdown_table(self._cur_table) + "\n\n")
            self._in_table = False
            self._cur_table = []
            return

        if t in _BLOCK_TAGS:
            self._parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0:
            return
        if self._in_title:
            self.title_parts.append(data)
            return
        if self._in_pre:
            self._code_buf.append(data)
            return
        if self._heading_level is not None:
            self._heading_buf.append(data)
            return
        if self._in_a_href is not None:
            self._a_text_buf.append(data)
            return
        if self._in_cell:
            self._cell_buf.append(data)
            return
        cleaned = re.sub(r"[ \t\r\f\v]+", " ", data)
        if cleaned.strip():
            self._parts.append(cleaned)
        elif "\n" in data:
            self._parts.append(" ")

    def handle_comment(self, data: str) -> None:
        # Explicitly drop HTML comments (common LLM01 hidden-instruction vector)
        self.hidden_nodes_stripped += 1


def _collapse_ws(text: str) -> str:
    return re.sub(r"\s+", " ", html.unescape(text)).strip()


def _render_markdown_table(rows: list[list[str]]) -> str:
    if not rows:
        return ""
    width = max(len(r) for r in rows)
    norm = [r + [""] * (width - len(r)) for r in rows]
    header = "| " + " | ".join(c.replace("|", "\\|") for c in norm[0]) + " |"
    sep = "| " + " | ".join("---" for _ in range(width)) + " |"
    body = ["| " + " | ".join(c.replace("|", "\\|") for c in r) + " |" for r in norm[1:]]
    return "\n".join([header, sep, *body])


def _normalize_markdown(raw: str) -> str:
    text = raw.replace("\r\n", "\n").replace("\r", "\n")
    text = re.sub(r"[ \t]+\n", "\n", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def _recompute_outline_offsets(markdown: str, outline: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Re-align outline char offsets against the normalized Markdown text."""
    out: list[dict[str, Any]] = []
    search_from = 0
    for idx, item in enumerate(outline):
        marker = "#" * int(item["level"]) + " " + str(item["text"])
        pos = markdown.find(marker, search_from)
        if pos == -1:
            pos = max(0, min(len(markdown), int(item.get("offset", 0))))
        else:
            search_from = pos + len(marker)
        out.append(
            {
                "index": idx,
                "level": int(item["level"]),
                "text": str(item["text"]),
                "offset": pos,
            }
        )
    return out


def extract_html(raw_html: str, base_url: str, *, full_dom: bool = False) -> ExtractedDocument:
    """Convert raw HTML into sanitized Markdown, outline, links, tables, and code blocks."""
    parser = _SafeMarkdownHTMLParser(base_url, full_dom=full_dom)
    parser.feed(raw_html)
    parser.close()

    title_raw = _collapse_ws("".join(parser.title_parts))
    md_raw = _normalize_markdown("".join(parser._parts))

    # If main-only extraction yielded very little text, retry with full DOM automatically
    if not full_dom and len(md_raw) < 160 and len(raw_html) > 1500:
        fallback_parser = _SafeMarkdownHTMLParser(base_url, full_dom=True)
        fallback_parser.feed(raw_html)
        fallback_parser.close()
        fb_md = _normalize_markdown("".join(fallback_parser._parts))
        if len(fb_md) > len(md_raw) * 1.5:
            parser = fallback_parser
            md_raw = fb_md

    title_clean, title_warns, title_uni = sanitize_untrusted_text(title_raw)
    md_clean, md_warns, md_uni = sanitize_untrusted_text(md_raw)

    # Also sanitize outline, links, and code blocks
    warnings_set = list(dict.fromkeys([*title_warns, *md_warns]))
    total_uni = title_uni + md_uni

    outline = _recompute_outline_offsets(md_clean, parser.outline)
    clean_links: list[dict[str, str]] = []
    for lk in parser.links:
        t_clean, _, u_cnt = sanitize_untrusted_text(lk["text"])
        total_uni += u_cnt
        clean_links.append({"text": t_clean, "url": lk["url"]})

    needs_js = False
    if len(md_clean) < 280 and (_SPA_ROOT_RE.search(raw_html[:32_000]) is not None or raw_html.count("<script") >= 4):
        needs_js = True

    return ExtractedDocument(
        title=title_clean or urllib.parse.urlsplit(base_url).netloc,
        markdown=md_clean,
        outline=outline,
        links=clean_links,
        tables=parser.tables[:50],
        code_blocks=parser.code_blocks[:100],
        hidden_nodes_stripped=parser.hidden_nodes_stripped,
        unicode_chars_stripped=total_uni,
        injection_warnings=warnings_set,
        needs_js_rendering=needs_js,
    )


def extract_pdf_bytes(pdf_bytes: bytes, source_url: str) -> ExtractedDocument:
    """Extract text from PDF bytes using `pdftotext` if available, else safe ASCII/UTF-8 fallback."""
    text = ""
    pdftotext = shutil.which("pdftotext")
    if pdftotext:
        with tempfile.NamedTemporaryFile(suffix=".pdf", delete=True) as tf:
            tf.write(pdf_bytes)
            tf.flush()
            try:
                proc = subprocess.run(
                    [pdftotext, "-layout", tf.name, "-"],
                    capture_output=True,
                    timeout=15,
                    check=False,
                )
                if proc.returncode == 0:
                    text = proc.stdout.decode("utf-8", errors="replace")
            except (OSError, subprocess.SubprocessError):
                text = ""

    if not text.strip():
        # Minimal fallback: extract readable text strings inside PDF parentheses
        chunks = re.findall(rb"\(([^\x00-\x08\x0b\x0c\x0e-\x1f]{4,200})\)", pdf_bytes)
        decoded = [c.decode("latin-1", errors="ignore").strip() for c in chunks[:2000]]
        text = "\n".join(x for x in decoded if any(ch.isalpha() for ch in x))
        if not text.strip():
            text = "[PDF text extraction unavailable: install poppler-utils (pdftotext) for full PDF parsing]"

    cleaned, warns, uni = sanitize_untrusted_text(_normalize_markdown(text))
    return ExtractedDocument(
        title=Path(urllib.parse.urlsplit(source_url).path).name or "PDF Document",
        markdown=cleaned,
        unicode_chars_stripped=uni,
        injection_warnings=warns,
    )
