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

_CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_HIDDEN_STYLE_RE = re.compile(
    r"(?i)(display\s*:\s*none\b|visibility\s*:\s*(?:hidden|collapse)\b|"
    r"opacity\s*:\s*0(?:\.0+)?(?:\s*!important)?(?:\s*;|\s*$)|"
    r"font-size\s*:\s*0(?:px|em|rem|pt|%)?(?:\s*!important)?(?:\s*;|\s*$)|"
    r"(?:left|top|text-indent)\s*:\s*-\d{4,}px|"
    r"clip\s*:\s*rect\(\s*0(?:px)?\s*,?\s*0(?:px)?\s*,?\s*0(?:px)?\s*,?\s*0(?:px)?\s*\)|"
    r"clip-path\s*:\s*inset\(\s*100%\s*\)|"
    r"transform\s*:\s*scale\(\s*0(?:\.0+)?\s*(?:,\s*0(?:\.0+)?\s*)?\)|"
    r"color\s*:\s*(?:transparent|rgba\(\s*\d+\s*,\s*\d+\s*,\s*\d+\s*,\s*0(?:\.0+)?\s*\)))"
)
_MAX_PDF_TEXT_CHARS = 2 * 1024 * 1024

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
    if style:
        cleaned_style = _CSS_COMMENT_RE.sub("", style)
        if _HIDDEN_STYLE_RE.search(cleaned_style):
            return True
    cls = attrs_map.get("class", "").lower().split()
    if any(c in {"sr-only", "visually-hidden", "d-none", "hidden"} for c in cls):
        return True
    return False


def _markdown_code_fence(code_text: str) -> str:
    longest = 0
    for m in re.finditer(r"`+", code_text):
        longest = max(longest, len(m.group(0)))
    return "`" * max(3, longest + 1)


def _escape_md_link_label(label: str) -> str:
    return label.replace("\\", "\\\\").replace("[", "\\[").replace("]", "\\]")


def _escape_md_link_url(url: str) -> str:
    return url.replace("(", "%28").replace(")", "%29").replace(" ", "%20")


class _SafeMarkdownHTMLParser(HTMLParser):
    def __init__(self, base_url: str, *, full_dom: bool = False) -> None:
        super().__init__(convert_charrefs=True)
        self._base_url = base_url
        self._full_dom = full_dom

        self.title_parts: list[str] = []
        self._in_title = False

        self._skip_stack: list[str] = []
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

    def _flush_heading(self) -> None:
        if self._heading_level is None:
            return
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

    def _flush_pre(self) -> None:
        if not self._in_pre:
            return
        code_text = "".join(self._code_buf).strip("\n")
        if code_text:
            self.code_blocks.append({"lang": self._code_lang, "code": code_text})
            fence = _markdown_code_fence(code_text)
            self._parts.append(f"\n\n{fence}{self._code_lang}\n{code_text}\n{fence}\n\n")
        self._in_pre = False
        self._code_lang = ""
        self._code_buf = []

    def _flush_link(self) -> None:
        if self._in_a_href is None:
            return
        label = _collapse_ws("".join(self._a_text_buf)) or self._in_a_href
        if self._in_a_href not in self._seen_links and len(self.links) < 500:
            self._seen_links.add(self._in_a_href)
            self.links.append({"text": label[:200], "url": self._in_a_href})
        if not self._in_cell and self._heading_level is None:
            self._parts.append(f"[{_escape_md_link_label(label)}]({_escape_md_link_url(self._in_a_href)})")
        elif self._in_cell:
            self._cell_buf.append(label)
        elif self._heading_level is not None:
            self._heading_buf.append(label)
        self._in_a_href = None
        self._a_text_buf = []

    def _flush_table(self) -> None:
        if self._in_cell:
            cell = _collapse_ws("".join(self._cell_buf))
            self._cur_row.append(cell)
            self._in_cell = False
            self._cell_buf = []
        if self._in_table:
            if any(c for c in self._cur_row):
                self._cur_table.append(self._cur_row)
            self._cur_row = []
            if self._cur_table:
                self.tables.append(self._cur_table)
                self._parts.append("\n\n" + _render_markdown_table(self._cur_table) + "\n\n")
            self._in_table = False
            self._cur_table = []

    def close(self) -> None:
        super().close()
        self._flush_link()
        self._flush_heading()
        self._flush_pre()
        self._flush_table()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attrs_map = {k.lower(): (v or "") for k, v in attrs}

        if self._skip_stack:
            if t not in _VOID_TAGS:
                self._skip_stack.append(t)
            return

        if t in _DROP_CONTENT_TAGS:
            if t not in _VOID_TAGS:
                self._skip_stack.append(t)
            return

        if _is_hidden_attrs(attrs_map):
            self.hidden_nodes_stripped += 1
            if t not in _VOID_TAGS:
                self._skip_stack.append(t)
            return

        if not self._full_dom and t in _BOILERPLATE_TAGS:
            if t not in _VOID_TAGS:
                self._skip_stack.append(t)
            return

        if t == "title":
            self._in_title = True
            return

        if t in ("h1", "h2", "h3", "h4", "h5", "h6"):
            self._flush_heading()
            self._heading_level = int(t[1])
            self._heading_buf = []
            return

        if t == "pre":
            self._flush_pre()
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
            self._flush_link()
            href = attrs_map.get("href", "").strip()
            if href and not any(ord(c) < 0x20 or ord(c) == 0x7F for c in href):
                abs_url = urllib.parse.urljoin(self._base_url, href)
                try:
                    scheme = urllib.parse.urlsplit(abs_url).scheme.lower()
                except ValueError:
                    scheme = ""
                if scheme in ("http", "https"):
                    self._in_a_href = abs_url
                    self._a_text_buf = []
            return

        if t == "table":
            self._flush_table()
            self._in_table = True
            self._cur_table = []
            return
        if t == "tr" and self._in_table:
            if self._in_cell:
                self._cur_row.append(_collapse_ws("".join(self._cell_buf)))
                self._in_cell = False
                self._cell_buf = []
            if any(c for c in self._cur_row):
                self._cur_table.append(self._cur_row)
            self._cur_row = []
            return
        if t in ("td", "th") and self._in_table:
            if self._in_cell:
                self._cur_row.append(_collapse_ws("".join(self._cell_buf)))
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
        if self._skip_stack:
            if t not in _VOID_TAGS and t in self._skip_stack:
                # Pop back to matching tag so unclosed inner tags don't swallow the document
                # and stray closing tags can never exit a hidden/dropped block prematurely.
                for idx in range(len(self._skip_stack) - 1, -1, -1):
                    if self._skip_stack[idx] == t:
                        del self._skip_stack[idx:]
                        break
            return

        if t == "title":
            self._in_title = False
            return

        if t in ("h1", "h2", "h3", "h4", "h5", "h6") and self._heading_level is not None:
            self._flush_heading()
            return

        if t == "pre" and self._in_pre:
            self._flush_pre()
            return

        if t == "a" and self._in_a_href is not None:
            self._flush_link()
            return

        if t in ("td", "th") and self._in_cell:
            cell = _collapse_ws("".join(self._cell_buf))
            self._cur_row.append(cell)
            self._in_cell = False
            self._cell_buf = []
            return

        if t == "tr" and self._in_table:
            if self._in_cell:
                self._cur_row.append(_collapse_ws("".join(self._cell_buf)))
                self._in_cell = False
                self._cell_buf = []
            if any(c for c in self._cur_row):
                self._cur_table.append(self._cur_row)
            self._cur_row = []
            return

        if t == "table" and self._in_table:
            self._flush_table()
            return

        if t in _BLOCK_TAGS:
            self._parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_stack:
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

    # Also sanitize outline, links, tables, and code blocks while preserving injection warnings
    all_warnings: list[str] = [*title_warns, *md_warns]
    total_uni = title_uni + md_uni

    sanitized_outline_raw: list[dict[str, Any]] = []
    for item in parser.outline:
        h_clean, h_warn, h_uni = sanitize_untrusted_text(str(item.get("text", "")))
        all_warnings.extend(h_warn)
        total_uni += h_uni
        sanitized_outline_raw.append({**item, "text": h_clean})
    outline = _recompute_outline_offsets(md_clean, sanitized_outline_raw)

    clean_links: list[dict[str, str]] = []
    for lk in parser.links:
        t_clean, l_warn, u_cnt = sanitize_untrusted_text(lk["text"])
        all_warnings.extend(l_warn)
        total_uni += u_cnt
        clean_links.append({"text": t_clean, "url": lk["url"]})

    clean_tables: list[list[list[str]]] = []
    for tbl in parser.tables[:50]:
        c_tbl: list[list[str]] = []
        for row in tbl:
            c_row: list[str] = []
            for cell in row:
                c_cell, c_warn, c_uni = sanitize_untrusted_text(cell)
                all_warnings.extend(c_warn)
                total_uni += c_uni
                c_row.append(c_cell)
            c_tbl.append(c_row)
        clean_tables.append(c_tbl)

    clean_code_blocks: list[dict[str, str]] = []
    for cb in parser.code_blocks[:100]:
        c_code, cb_warn, cb_uni = sanitize_untrusted_text(cb["code"])
        all_warnings.extend(cb_warn)
        total_uni += cb_uni
        clean_code_blocks.append({"lang": cb["lang"], "code": c_code})

    warnings_set = list(dict.fromkeys(all_warnings))

    needs_js = False
    if len(md_clean) < 280 and (_SPA_ROOT_RE.search(raw_html[:32_000]) is not None or raw_html.count("<script") >= 4):
        needs_js = True

    return ExtractedDocument(
        title=title_clean or urllib.parse.urlsplit(base_url).netloc,
        markdown=md_clean,
        outline=outline,
        links=clean_links,
        tables=clean_tables,
        code_blocks=clean_code_blocks,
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
        with tempfile.TemporaryDirectory(prefix="muse_pdf_") as td:
            pdf_path = Path(td) / "input.pdf"
            pdf_path.write_bytes(pdf_bytes)
            try:
                proc = subprocess.run(
                    [pdftotext, "-layout", str(pdf_path), "-"],
                    capture_output=True,
                    timeout=15,
                    check=False,
                )
                if proc.returncode == 0:
                    raw_out = proc.stdout[: _MAX_PDF_TEXT_CHARS * 2]
                    text = raw_out.decode("utf-8", errors="replace")[:_MAX_PDF_TEXT_CHARS]
            except (OSError, subprocess.SubprocessError):
                text = ""

    if not text.strip():
        # Minimal fallback: extract readable text strings inside PDF parentheses
        chunks = re.findall(rb"\(([^\x00-\x08\x0b\x0c\x0e-\x1f]{4,200})\)", pdf_bytes)
        decoded = [c.decode("latin-1", errors="ignore").strip() for c in chunks[:2000]]
        text = "\n".join(x for x in decoded if any(ch.isalpha() for ch in x))
        if not text.strip():
            text = "[PDF text extraction unavailable: install poppler-utils (pdftotext) for full PDF parsing]"

    cleaned, warns, uni = sanitize_untrusted_text(_normalize_markdown(text[:_MAX_PDF_TEXT_CHARS]))
    return ExtractedDocument(
        title=Path(urllib.parse.urlsplit(source_url).path).name or "PDF Document",
        markdown=cleaned,
        unicode_chars_stripped=uni,
        injection_warnings=warns,
    )
