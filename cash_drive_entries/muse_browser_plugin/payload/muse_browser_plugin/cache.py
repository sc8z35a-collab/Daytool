"""Local SQLite WAL cache, lossless cursor pagination, in-page search, and multi-tab store (Q11:A)."""

from __future__ import annotations

import contextlib
import hashlib
import json
import math
import os
import re
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

from .config import BUDGET_PRESETS
from .extractor import ExtractedDocument
from .security import wrap_untrusted_content

_MAX_REGEX_PATTERN_LEN = 512


@dataclass(frozen=True)
class CachedPage:
    page_id: str
    url: str
    title: str
    fetch_tier: str
    status_code: int
    fetched_at: float
    markdown: str
    outline: list[dict[str, Any]]
    links: list[dict[str, str]]
    tables: list[list[list[str]]]
    code_blocks: list[dict[str, str]]
    injection_warnings: list[str]
    hidden_nodes_stripped: int
    unicode_chars_stripped: int


def make_page_id(url: str) -> str:
    return hashlib.sha256(url.encode("utf-8")).hexdigest()[:16]


def _safe_json_loads(raw: Any, fallback: Any) -> Any:
    if not isinstance(raw, str):
        return fallback
    try:
        parsed = json.loads(raw)
    except ValueError:
        return fallback
    return parsed if type(parsed) is type(fallback) else fallback


class PageCacheStore:
    """Bounded LRU SQLite cache storing full lossless extracted pages & active tabs."""

    def __init__(self, db_path: Path, *, max_cache_mb: int = 512, max_tabs: int = 3) -> None:
        self._db_path = db_path
        self._max_bytes = max(16, max_cache_mb) * 1024 * 1024
        self._max_tabs = max(1, min(3, max_tabs))
        self._init_schema()

    @contextlib.contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        if self._db_path.is_symlink():
            raise OSError(f"Refusing symlinked cache database: {self._db_path}")
        conn = sqlite3.connect(str(self._db_path), timeout=5.0)
        try:
            conn.execute("PRAGMA busy_timeout=5000;")
            conn.execute("PRAGMA journal_mode=WAL;")
            try:
                if not self._db_path.is_symlink():
                    os.chmod(self._db_path, 0o600)
            except OSError:
                pass
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS pages (
                    page_id TEXT PRIMARY KEY,
                    url TEXT NOT NULL,
                    title TEXT NOT NULL,
                    fetch_tier TEXT NOT NULL,
                    status_code INTEGER NOT NULL,
                    fetched_at REAL NOT NULL,
                    last_accessed REAL NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    markdown TEXT NOT NULL,
                    outline_json TEXT NOT NULL,
                    links_json TEXT NOT NULL,
                    tables_json TEXT NOT NULL,
                    code_blocks_json TEXT NOT NULL,
                    warnings_json TEXT NOT NULL,
                    hidden_stripped INTEGER NOT NULL DEFAULT 0,
                    unicode_stripped INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS tabs (
                    tab_id TEXT PRIMARY KEY,
                    page_id TEXT NOT NULL,
                    url TEXT NOT NULL,
                    title TEXT NOT NULL,
                    cursor_pos INTEGER NOT NULL DEFAULT 0,
                    updated_at REAL NOT NULL
                )
                """
            )

    def put_page(
        self,
        *,
        url: str,
        fetch_tier: str,
        status_code: int,
        doc: ExtractedDocument,
    ) -> CachedPage:
        now = time.time()
        page_id = make_page_id(url)
        outline_json = json.dumps(doc.outline, ensure_ascii=False)
        links_json = json.dumps(doc.links, ensure_ascii=False)
        tables_json = json.dumps(doc.tables, ensure_ascii=False)
        code_json = json.dumps(doc.code_blocks, ensure_ascii=False)
        warns_json = json.dumps(doc.injection_warnings, ensure_ascii=False)
        size_bytes = (
            len(doc.markdown.encode("utf-8"))
            + len(outline_json.encode("utf-8"))
            + len(links_json.encode("utf-8"))
            + len(tables_json.encode("utf-8"))
            + len(code_json.encode("utf-8"))
        )
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO pages(
                    page_id, url, title, fetch_tier, status_code, fetched_at, last_accessed,
                    size_bytes, markdown, outline_json, links_json, tables_json,
                    code_blocks_json, warnings_json, hidden_stripped, unicode_stripped
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(page_id) DO UPDATE SET
                    url=excluded.url,
                    title=excluded.title,
                    fetch_tier=excluded.fetch_tier,
                    status_code=excluded.status_code,
                    fetched_at=excluded.fetched_at,
                    last_accessed=excluded.last_accessed,
                    size_bytes=excluded.size_bytes,
                    markdown=excluded.markdown,
                    outline_json=excluded.outline_json,
                    links_json=excluded.links_json,
                    tables_json=excluded.tables_json,
                    code_blocks_json=excluded.code_blocks_json,
                    warnings_json=excluded.warnings_json,
                    hidden_stripped=excluded.hidden_stripped,
                    unicode_stripped=excluded.unicode_stripped
                """,
                (
                    page_id,
                    url,
                    doc.title,
                    fetch_tier,
                    status_code,
                    now,
                    now,
                    size_bytes,
                    doc.markdown,
                    outline_json,
                    links_json,
                    tables_json,
                    code_json,
                    warns_json,
                    doc.hidden_nodes_stripped,
                    doc.unicode_chars_stripped,
                ),
            )
            self._evict_lru(conn, protect_page_id=page_id)
        return CachedPage(
            page_id=page_id,
            url=url,
            title=doc.title,
            fetch_tier=fetch_tier,
            status_code=status_code,
            fetched_at=now,
            markdown=doc.markdown,
            outline=doc.outline,
            links=doc.links,
            tables=doc.tables,
            code_blocks=doc.code_blocks,
            injection_warnings=doc.injection_warnings,
            hidden_nodes_stripped=doc.hidden_nodes_stripped,
            unicode_chars_stripped=doc.unicode_chars_stripped,
        )

    def _evict_lru(self, conn: sqlite3.Connection, *, protect_page_id: str | None = None) -> None:
        total = conn.execute("SELECT COALESCE(SUM(size_bytes), 0) FROM pages").fetchone()[0]
        if int(total) <= self._max_bytes:
            return
        rows = conn.execute(
            "SELECT page_id, size_bytes FROM pages ORDER BY last_accessed ASC"
        ).fetchall()
        cur = int(total)
        evicted_ids: list[str] = []
        for pid, sz in rows:
            if cur <= self._max_bytes:
                break
            if protect_page_id is not None and str(pid) == protect_page_id:
                continue
            conn.execute("DELETE FROM pages WHERE page_id = ?", (pid,))
            evicted_ids.append(str(pid))
            cur -= int(sz)
        for pid in evicted_ids:
            conn.execute("DELETE FROM tabs WHERE page_id = ?", (pid,))

    def get_page(self, page_id: str) -> CachedPage | None:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT page_id, url, title, fetch_tier, status_code, fetched_at,
                       markdown, outline_json, links_json, tables_json,
                       code_blocks_json, warnings_json, hidden_stripped, unicode_stripped
                FROM pages WHERE page_id = ?
                """,
                (page_id,),
            ).fetchone()
            if not row:
                return None
            conn.execute("UPDATE pages SET last_accessed = ? WHERE page_id = ?", (time.time(), page_id))
        return CachedPage(
            page_id=str(row[0]),
            url=str(row[1]),
            title=str(row[2]),
            fetch_tier=str(row[3]),
            status_code=int(row[4]),
            fetched_at=float(row[5]),
            markdown=str(row[6]),
            outline=_safe_json_loads(row[7], []),
            links=_safe_json_loads(row[8], []),
            tables=_safe_json_loads(row[9], []),
            code_blocks=_safe_json_loads(row[10], []),
            injection_warnings=_safe_json_loads(row[11], []),
            hidden_nodes_stripped=int(row[12]),
            unicode_chars_stripped=int(row[13]),
        )

    def stats(self) -> dict[str, Any]:
        with self._connect() as conn:
            p_cnt, p_bytes = conn.execute(
                "SELECT COUNT(*), COALESCE(SUM(size_bytes), 0) FROM pages"
            ).fetchone()
            t_cnt = conn.execute("SELECT COUNT(*) FROM tabs").fetchone()[0]
        return {
            "cached_pages": int(p_cnt),
            "cache_bytes": int(p_bytes),
            "open_tabs": int(t_cnt),
            "max_tabs": self._max_tabs,
        }

    # --- Managed Multi-Tab Session Store (bounded to max_tabs for 8 GiB no-swap VM) ---

    def open_tab(self, page: CachedPage) -> dict[str, Any]:
        now = time.time()
        tab_id = f"tab_{page.page_id[:8]}"
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO tabs(tab_id, page_id, url, title, cursor_pos, updated_at)
                VALUES (?, ?, ?, ?, 0, ?)
                ON CONFLICT(tab_id) DO UPDATE SET
                    page_id=excluded.page_id,
                    url=excluded.url,
                    title=excluded.title,
                    updated_at=excluded.updated_at
                """,
                (tab_id, page.page_id, page.url, page.title, now),
            )
            # Enforce hard concurrency tab cap via LRU eviction
            rows = conn.execute(
                "SELECT tab_id FROM tabs ORDER BY updated_at DESC"
            ).fetchall()
            for old in rows[self._max_tabs :]:
                conn.execute("DELETE FROM tabs WHERE tab_id = ?", (old[0],))
        return {"tab_id": tab_id, "page_id": page.page_id, "url": page.url, "title": page.title}

    def list_tabs(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT tab_id, page_id, url, title, cursor_pos, updated_at FROM tabs ORDER BY updated_at DESC"
            ).fetchall()
        return [
            {
                "tab_id": str(r[0]),
                "page_id": str(r[1]),
                "url": str(r[2]),
                "title": str(r[3]),
                "cursor_pos": int(r[4]),
                "updated_at": float(r[5]),
            }
            for r in rows
        ]

    def close_tab(self, tab_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM tabs WHERE tab_id = ?", (tab_id,))
            return cur.rowcount > 0

    def clear_tabs(self) -> int:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM tabs")
            return cur.rowcount


def _slice_json_items_bounded(items: list[Any], start: int, limit: int) -> tuple[str, int | None, bool]:
    """Serialize a slice of structured items within `limit` chars without emitting broken JSON."""
    if start >= len(items):
        return "[]", None, False
    selected: list[Any] = []
    approx_chars = 2
    idx = start
    while idx < len(items):
        encoded = json.dumps(items[idx], ensure_ascii=False, indent=2)
        if selected and approx_chars + len(encoded) + 2 > limit:
            break
        selected.append(items[idx])
        approx_chars += len(encoded) + 2
        idx += 1
    body = json.dumps(selected, ensure_ascii=False, indent=2)
    truncated = len(body) > limit or idx < len(items)
    if len(body) > limit:
        body = body[:limit]
    next_cur = idx if idx < len(items) else None
    return body, next_cur, truncated


def slice_page_lossless(
    page: CachedPage,
    *,
    cursor: int = 0,
    section: int | None = None,
    budget: str = "standard",
    max_chars: int | None = None,
    view: str = "text",
) -> dict[str, Any]:
    """Return a lossless, token-budgeted slice wrapped in random-nonce untrusted boundaries (Q11:A)."""
    limit = max_chars if (max_chars is not None and max_chars > 0) else BUDGET_PRESETS.get(budget, 12_000)
    limit = max(256, min(limit, 128_000))
    safe_cursor = max(0, int(cursor))

    if view == "outline":
        body_raw, next_cur, truncated = _slice_json_items_bounded(page.outline, safe_cursor, limit)
        wrapped, nonce = wrap_untrusted_content(body_raw, source_url=page.url)
        return {
            "page_id": page.page_id,
            "url": page.url,
            "title": page.title,
            "view": "outline",
            "total_headings": len(page.outline),
            "cursor": safe_cursor,
            "next_cursor": next_cur,
            "has_more": next_cur is not None,
            "truncated": truncated,
            "injection_warnings": page.injection_warnings,
            "nonce": nonce,
            "content": wrapped,
        }

    if view == "links":
        slice_links = page.links[safe_cursor : safe_cursor + 100]
        body_raw = json.dumps(slice_links, ensure_ascii=False, indent=2)
        wrapped, nonce = wrap_untrusted_content(body_raw, source_url=page.url)
        next_cur = safe_cursor + len(slice_links) if safe_cursor + len(slice_links) < len(page.links) else None
        return {
            "page_id": page.page_id,
            "url": page.url,
            "view": "links",
            "total_links": len(page.links),
            "cursor": safe_cursor,
            "next_cursor": next_cur,
            "has_more": next_cur is not None,
            "injection_warnings": page.injection_warnings,
            "nonce": nonce,
            "content": wrapped,
        }

    if view == "tables":
        body_raw, next_cur, truncated = _slice_json_items_bounded(page.tables, safe_cursor, limit)
        wrapped, nonce = wrap_untrusted_content(body_raw, source_url=page.url)
        return {
            "page_id": page.page_id,
            "url": page.url,
            "view": "tables",
            "total_tables": len(page.tables),
            "cursor": safe_cursor,
            "next_cursor": next_cur,
            "has_more": next_cur is not None,
            "truncated": truncated,
            "injection_warnings": page.injection_warnings,
            "nonce": nonce,
            "content": wrapped,
        }

    if view == "code":
        body_raw, next_cur, truncated = _slice_json_items_bounded(page.code_blocks, safe_cursor, limit)
        wrapped, nonce = wrap_untrusted_content(body_raw, source_url=page.url)
        return {
            "page_id": page.page_id,
            "url": page.url,
            "view": "code",
            "total_code_blocks": len(page.code_blocks),
            "cursor": safe_cursor,
            "next_cursor": next_cur,
            "has_more": next_cur is not None,
            "truncated": truncated,
            "injection_warnings": page.injection_warnings,
            "nonce": nonce,
            "content": wrapped,
        }

    # Default lossless text pagination (cursor or section jump)
    text = page.markdown
    total_chars = len(text)
    start = safe_cursor
    if section is not None and 0 <= section < len(page.outline):
        start = max(0, min(total_chars, int(page.outline[section]["offset"])))
    if start > total_chars:
        start = total_chars

    end = min(total_chars, start + limit)
    # Snap cleanly to a newline boundary if within the last 10% of the slice
    if end < total_chars:
        snap = text.rfind("\n", start + int(limit * 0.85), end)
        if snap > start:
            end = snap

    chunk = text[start:end]
    next_cursor = end if end < total_chars else None
    wrapped, nonce = wrap_untrusted_content(chunk, source_url=page.url)
    return {
        "page_id": page.page_id,
        "url": page.url,
        "title": page.title,
        "fetch_tier": page.fetch_tier,
        "status_code": page.status_code,
        "view": "text",
        "cursor": start,
        "end_cursor": end,
        "next_cursor": next_cursor,
        "total_chars": total_chars,
        "has_more": next_cursor is not None,
        "outline_preview": page.outline[:20],
        "stats": {
            "headings": len(page.outline),
            "links": len(page.links),
            "tables": len(page.tables),
            "code_blocks": len(page.code_blocks),
            "hidden_nodes_stripped": page.hidden_nodes_stripped,
            "unicode_chars_stripped": page.unicode_chars_stripped,
        },
        "injection_warnings": page.injection_warnings,
        "nonce": nonce,
        "content": wrapped,
    }


def _split_paragraphs_with_offsets(text: str) -> list[tuple[int, str]]:
    paragraphs: list[tuple[int, str]] = []
    pos = 0
    for match in re.finditer(r"\n\n", text):
        paragraphs.append((pos, text[pos : match.start()]))
        pos = match.end()
    paragraphs.append((pos, text[pos:]))
    return paragraphs


def search_in_page(
    page: CachedPage,
    pattern: str,
    *,
    is_regex: bool = False,
    context_paragraphs: int = 1,
    max_matches: int = 20,
) -> dict[str, Any]:
    """BM25-like keyword or regex search over cached page paragraphs with exact cursor offsets."""
    ctx_paras = max(0, min(10, int(context_paragraphs)))
    cap_matches = max(1, min(100, int(max_matches)))
    paragraphs = _split_paragraphs_with_offsets(page.markdown)

    matches: list[dict[str, Any]] = []
    if is_regex:
        if not isinstance(pattern, str) or not pattern:
            return {"ok": False, "error": "EMPTY_REGEX_PATTERN", "matches": []}
        if len(pattern) > _MAX_REGEX_PATTERN_LEN:
            return {"ok": False, "error": f"REGEX_TOO_LONG:{len(pattern)}", "matches": []}
        try:
            rx = re.compile(pattern, re.IGNORECASE)
        except re.error as exc:
            return {"ok": False, "error": f"INVALID_REGEX:{exc}", "matches": []}
        for i, (offset, para) in enumerate(paragraphs):
            if rx.search(para):
                lo = max(0, i - ctx_paras)
                hi = min(len(paragraphs), i + ctx_paras + 1)
                excerpt = "\n\n".join(p[1] for p in paragraphs[lo:hi])
                matches.append({"paragraph_index": i, "cursor": offset, "score": 1.0, "excerpt": excerpt})
                if len(matches) >= cap_matches:
                    break
    else:
        terms = [t.lower() for t in re.findall(r"[\w\u3040-\u30ff\u4e00-\u9fff]+", pattern) if len(t) >= 2]
        if not terms:
            terms = [pattern.strip().lower()] if pattern.strip() else []
        n_docs = max(1, len(paragraphs))
        df: dict[str, int] = {}
        for t in terms:
            df[t] = sum(1 for _, p in paragraphs if t in p.lower())
        scored: list[tuple[float, int, int]] = []
        for i, (offset, para) in enumerate(paragraphs):
            low = para.lower()
            score = 0.0
            for t in terms:
                tf = low.count(t)
                if tf > 0:
                    idf = math.log(1.0 + (n_docs - df[t] + 0.5) / (df[t] + 0.5))
                    score += idf * (tf * 2.2) / (tf + 1.2)
            if score > 0:
                scored.append((score, i, offset))
        scored.sort(key=lambda x: x[0], reverse=True)
        for score, i, offset in scored[:cap_matches]:
            lo = max(0, i - ctx_paras)
            hi = min(len(paragraphs), i + ctx_paras + 1)
            excerpt = "\n\n".join(p[1] for p in paragraphs[lo:hi])
            matches.append({"paragraph_index": i, "cursor": offset, "score": round(score, 3), "excerpt": excerpt})

    wrapped_matches = []
    for m in matches:
        w, nonce = wrap_untrusted_content(m["excerpt"], source_url=page.url)
        wrapped_matches.append(
            {
                "paragraph_index": m["paragraph_index"],
                "cursor": m["cursor"],
                "score": m["score"],
                "nonce": nonce,
                "excerpt": w,
            }
        )
    return {
        "ok": True,
        "page_id": page.page_id,
        "url": page.url,
        "pattern": pattern,
        "regex": is_regex,
        "match_count": len(wrapped_matches),
        "matches": wrapped_matches,
    }
