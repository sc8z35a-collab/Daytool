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
import os
import re
import select
import shutil
import subprocess
import tempfile
import time
import urllib.parse
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

from .security import sanitize_untrusted_text

_VOID_TAGS = frozenset(
    {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}
)
_DROP_CONTENT_TAGS = frozenset(
    {"script", "style", "noscript", "template", "svg", "iframe", "object", "embed", "canvas", "audio", "video", "annotation"}
)
_BOILERPLATE_TAGS = frozenset({"nav", "footer", "aside"})
_BLOCK_TAGS = frozenset({"p", "div", "section", "article", "main", "blockquote", "li", "tr", "hr", "h1", "h2", "h3", "h4", "h5", "h6", "pre"})

_CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_CSS_HEX_ESCAPE_RE = re.compile(r"\\([0-9a-fA-F]{1,6})[ \t\r\n\f]?")
_CSS_CHAR_ESCAPE_RE = re.compile(r"\\([^0-9a-fA-F\r\n\f])")
_HIDDEN_STYLE_RE = re.compile(
    r"(?i)(display\s*:\s*none\b|visibility\s*:\s*(?:hidden|collapse)\b|"
    r"content-visibility\s*:\s*hidden\b|"
    r"opacity\s*:\s*(?:0(?:\.0+)?|\.0+)%?(?:\s*!important)?(?:\s*;|\s*$)|"
    r"font-size\s*:\s*(?:0(?:\.0+)?|\.0+)(?:px|em|rem|pt|%|vw|vh|ch|ex|vmin|vmax)?(?:\s*!important)?(?:\s*;|\s*$)|"
    r"(?:left|right|top|bottom|text-indent|margin-left|margin-top)\s*:\s*-(?:\d{4,}px|\d{2,}(?:em|rem|vw|vh)|\d{3,}%)|"
    r"clip\s*:\s*rect\(\s*0(?:px)?\s*,?\s*0(?:px)?\s*,?\s*0(?:px)?\s*,?\s*0(?:px)?\s*\)|"
    r"clip-path\s*:\s*(?:inset\(\s*(?:50|100)%[^)]*\)|circle\(\s*0(?:\.0+)?(?:px|%)?[^)]*\)|polygon\(\s*0(?:px)?\s+0(?:px)?\s*\))|"
    r"transform\s*:\s*(?:scale(?:[xy]|3d)?\(\s*0(?:\.0+)?(?:\s*,\s*0(?:\.0+)?)*\s*\)|translate[xy]?\(\s*-\d{4,}px)|"
    r"color\s*:\s*(?:transparent\b|"
    r"rgba?\(\s*\d+(?:\.\d+)?%?\s*[,\s]\s*\d+(?:\.\d+)?%?\s*[,\s]\s*\d+(?:\.\d+)?%?\s*[,/]\s*(?:0(?:\.0+)?|\.0+)%?\s*\)|"
    r"hsla?\([^)]*[,/]\s*(?:0(?:\.0+)?|\.0+)%?\s*\)|"
    r"#[0-9a-f]{3}0(?:\s*!important)?(?:\s*;|\s*$)|"
    r"#[0-9a-f]{6}00(?:\s*!important)?(?:\s*;|\s*$)))"
)
_OVERFLOW_HIDDEN_RE = re.compile(r"(?i)overflow(?:-[xy])?\s*:\s*(?:hidden|clip)\b")
_ZERO_DIM_RE = re.compile(
    r"(?i)(?:^|;)\s*(?:max-)?(?:width|height)\s*:\s*(?:0(?:\.0+)?|\.0+|1)(?:px|em|rem|%)?(?:\s*!important)?(?:\s*;|\s*$)"
)
_MAX_PDF_TEXT_CHARS = 2 * 1024 * 1024
_MAX_OUTLINE_ITEMS = 1000
_MAX_TABLES = 50
_MAX_TABLE_ROWS = 500
_MAX_TABLE_COLS = 64
_MAX_TABLE_CELLS = 20_000
_MAX_CODE_BLOCKS = 100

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


def _unescape_css(style: str) -> str:
    def _hex_repl(match: re.Match[str]) -> str:
        try:
            cp = int(match.group(1), 16)
            if 1 <= cp <= 0x10FFFF:
                return chr(cp)
        except ValueError:
            pass
        return ""

    out = _CSS_HEX_ESCAPE_RE.sub(_hex_repl, style)
    return _CSS_CHAR_ESCAPE_RE.sub(r"\1", out)


def _is_hidden_attrs(attrs_map: dict[str, str]) -> bool:
    if "hidden" in attrs_map:
        return True
    if attrs_map.get("aria-hidden", "").strip().lower() == "true":
        return True
    style = attrs_map.get("style", "")
    if style:
        cleaned_style = _CSS_COMMENT_RE.sub("", _unescape_css(style))
        if _HIDDEN_STYLE_RE.search(cleaned_style):
            return True
        if _OVERFLOW_HIDDEN_RE.search(cleaned_style) and _ZERO_DIM_RE.search(cleaned_style):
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
        self._skip_tag_counts: dict[str, int] = {}
        self.hidden_nodes_stripped = 0

        self._parts: list[str] = []
        self._parts_len = 0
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
        self._cur_table_cells = 0
        self._cur_row: list[str] = []
        self._in_cell = False
        self._cell_buf: list[str] = []

    def _append_part(self, text: str) -> None:
        self._parts.append(text)
        self._parts_len += len(text)

    def _push_skip(self, tag: str) -> None:
        self._skip_stack.append(tag)
        self._skip_tag_counts[tag] = self._skip_tag_counts.get(tag, 0) + 1

    def _current_length(self) -> int:
        return self._parts_len

    def _flush_heading(self) -> None:
        if self._heading_level is None:
            return
        heading_text = _collapse_ws("".join(self._heading_buf))
        if heading_text:
            self._append_part("\n\n")
            offset = self._current_length()
            prefix = "#" * self._heading_level
            self._append_part(f"{prefix} {heading_text}\n\n")
            if len(self.outline) < _MAX_OUTLINE_ITEMS:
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
            if len(self.code_blocks) < _MAX_CODE_BLOCKS:
                self.code_blocks.append({"lang": self._code_lang, "code": code_text})
            fence = _markdown_code_fence(code_text)
            self._append_part(f"\n\n{fence}{self._code_lang}\n{code_text}\n{fence}\n\n")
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
            self._append_part(f"[{_escape_md_link_label(label)}]({_escape_md_link_url(self._in_a_href)})")
        elif self._in_cell:
            self._cell_buf.append(label)
        elif self._heading_level is not None:
            self._heading_buf.append(label)
        self._in_a_href = None
        self._a_text_buf = []

    def _append_cur_cell(self) -> None:
        if not self._in_cell:
            return
        if len(self._cur_row) < _MAX_TABLE_COLS and self._cur_table_cells < _MAX_TABLE_CELLS:
            self._cur_row.append(_collapse_ws("".join(self._cell_buf)))
            self._cur_table_cells += 1
        self._in_cell = False
        self._cell_buf = []

    def _append_cur_row(self) -> None:
        if any(c for c in self._cur_row) and len(self._cur_table) < _MAX_TABLE_ROWS:
            self._cur_table.append(self._cur_row)
        self._cur_row = []

    def _flush_table(self) -> None:
        self._append_cur_cell()
        if self._in_table:
            self._append_cur_row()
            if self._cur_table:
                if len(self.tables) < _MAX_TABLES:
                    self.tables.append(self._cur_table)
                rendered = _render_markdown_table(self._cur_table)
                if rendered:
                    self._append_part("\n\n" + rendered + "\n\n")
            self._in_table = False
            self._cur_table = []
            self._cur_table_cells = 0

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
                self._push_skip(t)
            return

        if t in _DROP_CONTENT_TAGS:
            if t not in _VOID_TAGS:
                self._push_skip(t)
            return

        if (t == "dialog" and "open" not in attrs_map) or _is_hidden_attrs(attrs_map):
            self.hidden_nodes_stripped += 1
            if t not in _VOID_TAGS:
                self._push_skip(t)
            return

        if not self._full_dom and t in _BOILERPLATE_TAGS:
            if t not in _VOID_TAGS:
                self._push_skip(t)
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
            self._cur_table_cells = 0
            return
        if t == "tr" and self._in_table:
            self._append_cur_cell()
            self._append_cur_row()
            return
        if t in ("td", "th") and self._in_table:
            self._append_cur_cell()
            self._in_cell = True
            self._cell_buf = []
            return

        if t == "br":
            self._append_part("\n")
        elif t == "hr":
            self._append_part("\n---\n")
        elif t == "li":
            self._append_part("\n- ")
        elif t == "blockquote":
            self._append_part("\n> ")
        elif t in _BLOCK_TAGS:
            self._append_part("\n\n")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if self._skip_stack:
            if t not in _VOID_TAGS and self._skip_tag_counts.get(t, 0) > 0:
                # Pop back to matching tag in O(popped) time so stray closing tags never scan O(N)
                while self._skip_stack:
                    popped = self._skip_stack.pop()
                    cnt = self._skip_tag_counts.get(popped, 0)
                    if cnt <= 1:
                        self._skip_tag_counts.pop(popped, None)
                    else:
                        self._skip_tag_counts[popped] = cnt - 1
                    if popped == t:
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
            self._append_cur_cell()
            return

        if t == "tr" and self._in_table:
            self._append_cur_cell()
            self._append_cur_row()
            return

        if t == "table" and self._in_table:
            self._flush_table()
            return

        if t in _BLOCK_TAGS:
            self._append_part("\n")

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
            self._append_part(cleaned)
        elif "\n" in data:
            self._append_part(" ")

    def handle_comment(self, data: str) -> None:
        # Explicitly drop HTML comments (common LLM01 hidden-instruction vector)
        self.hidden_nodes_stripped += 1


def _collapse_ws(text: str) -> str:
    return re.sub(r"\s+", " ", html.unescape(text)).strip()


def _render_markdown_table(rows: list[list[str]]) -> str:
    if not rows:
        return ""
    capped_rows = rows[:_MAX_TABLE_ROWS]
    width = min(_MAX_TABLE_COLS, max(len(r) for r in capped_rows))
    if width <= 0:
        return ""
    max_rows_for_budget = max(1, _MAX_TABLE_CELLS // width)
    capped_rows = capped_rows[:max_rows_for_budget]
    norm = [r[:width] + [""] * max(0, width - len(r)) for r in capped_rows]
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
        url_clean, url_warn, url_uni = sanitize_untrusted_text(lk["url"])
        all_warnings.extend(l_warn)
        all_warnings.extend(url_warn)
        total_uni += u_cnt + url_uni
        clean_links.append({"text": t_clean, "url": url_clean})

    clean_tables: list[list[list[str]]] = []
    for tbl in parser.tables[:_MAX_TABLES]:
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
    for cb in parser.code_blocks[:_MAX_CODE_BLOCKS]:
        c_code, cb_warn, cb_uni = sanitize_untrusted_text(cb["code"])
        all_warnings.extend(cb_warn)
        total_uni += cb_uni
        clean_code_blocks.append({"lang": cb["lang"], "code": c_code})

    fallback_title = ""
    if not title_clean:
        try:
            raw_host = urllib.parse.urlsplit(base_url).netloc
        except ValueError:
            raw_host = ""
        fallback_title, ft_warn, ft_uni = sanitize_untrusted_text(raw_host)
        all_warnings.extend(ft_warn)
        total_uni += ft_uni

    warnings_set = list(dict.fromkeys(all_warnings))

    needs_js = False
    if len(md_clean) < 280 and (_SPA_ROOT_RE.search(raw_html[:32_000]) is not None or raw_html.count("<script") >= 4):
        needs_js = True

    return ExtractedDocument(
        title=title_clean or fallback_title,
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


def _run_pdftotext_bounded(pdftotext: str, pdf_path: Path, *, max_bytes: int, timeout_sec: float = 15.0) -> bytes:
    proc = subprocess.Popen(
        [pdftotext, "-layout", str(pdf_path), "-"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    out = bytearray()
    deadline = time.monotonic() + max(0.5, timeout_sec)
    try:
        assert proc.stdout is not None
        fd = proc.stdout.fileno()
        os.set_blocking(fd, False)
        while len(out) < max_bytes:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                proc.kill()
                proc.wait(timeout=3)
                return b""
            ready, _, _ = select.select([fd], [], [], min(0.2, remaining))
            if not ready:
                if proc.poll() is not None:
                    break
                continue
            try:
                chunk = os.read(fd, min(65_536, max_bytes - len(out)))
            except BlockingIOError:
                continue
            if not chunk:
                break
            out.extend(chunk)
        if len(out) >= max_bytes and proc.poll() is None:
            proc.kill()
            proc.wait(timeout=3)
            return bytes(out)
        rc = proc.wait(timeout=max(0.2, deadline - time.monotonic()))
        return bytes(out) if rc == 0 else b""
    except (OSError, subprocess.SubprocessError):
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=3)
        except Exception:  # noqa: BLE001
            pass
        return b""
    finally:
        if proc.stdout is not None and not proc.stdout.closed:
            try:
                proc.stdout.close()
            except OSError:
                pass


def extract_pdf_bytes(pdf_bytes: bytes, source_url: str) -> ExtractedDocument:
    """Extract text from PDF bytes using `pdftotext` if available, else safe ASCII/UTF-8 fallback."""
    text = ""
    pdftotext = shutil.which("pdftotext")
    if pdftotext:
        with tempfile.TemporaryDirectory(prefix="muse_pdf_") as td:
            pdf_path = Path(td) / "input.pdf"
            pdf_path.write_bytes(pdf_bytes)
            raw_out = _run_pdftotext_bounded(
                pdftotext,
                pdf_path,
                max_bytes=_MAX_PDF_TEXT_CHARS * 2,
                timeout_sec=15.0,
            )
            if raw_out:
                text = raw_out.decode("utf-8", errors="replace")[:_MAX_PDF_TEXT_CHARS]

    if not text.strip():
        # Minimal fallback: extract readable text strings inside PDF parentheses
        chunks = re.findall(rb"\(([^\x00-\x08\x0b\x0c\x0e-\x1f]{4,200})\)", pdf_bytes)
        decoded = [c.decode("latin-1", errors="ignore").strip() for c in chunks[:2000]]
        text = "\n".join(x for x in decoded if any(ch.isalpha() for ch in x))
        if not text.strip():
            text = "[PDF text extraction unavailable: install poppler-utils (pdftotext) for full PDF parsing]"

    cleaned, warns, uni = sanitize_untrusted_text(_normalize_markdown(text[:_MAX_PDF_TEXT_CHARS]))
    try:
        raw_title = Path(urllib.parse.urlsplit(source_url).path).name or "PDF Document"
    except ValueError:
        raw_title = "PDF Document"
    clean_title, t_warns, t_uni = sanitize_untrusted_text(raw_title)
    return ExtractedDocument(
        title=clean_title or "PDF Document",
        markdown=cleaned,
        unicode_chars_stripped=uni + t_uni,
        injection_warnings=list(dict.fromkeys([*t_warns, *warns])),
    )
