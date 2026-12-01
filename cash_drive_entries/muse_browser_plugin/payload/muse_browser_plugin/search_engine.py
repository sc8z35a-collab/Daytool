"""Multi-engine real search stack for Meta Muse Secure VM (Q7:B, Q8:A).

Tiers:
- Tier 0 (Primary): Local user-space SearXNG (`2026.11.30+ac80ddb03`, AGPL-3.0-or-later)
  running rootless without Docker/Valkey on `127.0.0.1:<port>` with JSON API (`GET`).
- Tier 1 (Zero-Dep Built-in): Concurrent bodiless-GET multi-engine search across
  DuckDuckGo HTML, Wikipedia API, GitHub Search API, arXiv Atom API, and HN Algolia API.
- Tier 2 (Optional BYOK): Official APIs via env vars (`MUSE_BRAVE_API_KEY`,
  `MUSE_GOOGLE_CSE_KEY`+`MUSE_GOOGLE_CSE_CX`, `MUSE_KAGI_API_KEY`, `MUSE_TAVILY_API_KEY`,
  `MUSE_SERPER_API_KEY`) — never written to disk or logs.

All results undergo canonical URL deduplication, Reciprocal Rank Fusion (RRF, k=60),
and OWASP LLM01 untrusted-text sanitization before returning to Muse.
"""

from __future__ import annotations

import concurrent.futures
import html
import json
import os
import re
import signal
import ssl
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .config import PluginConfig
from .security import (
    detect_muse_environment,
    ensure_loopback_no_proxy,
    sanitize_untrusted_text,
    wrap_untrusted_content,
)
from .telemetry import TelemetryLogger

_TRACKING_PARAMS = frozenset(
    {
        "utm_source",
        "utm_medium",
        "utm_campaign",
        "utm_term",
        "utm_content",
        "fbclid",
        "gclid",
        "dclid",
        "mc_cid",
        "mc_eid",
        "igshid",
        "yclid",
    }
)


@dataclass
class SearchHit:
    title: str
    url: str
    snippet: str
    engine: str
    rank: int
    published: str = ""
    score: float = 0.0
    engines: list[str] = field(default_factory=list)


def canonicalize_url(url: str) -> str:
    """Normalize URL and strip tracking query parameters for deduplication."""
    raw = url.strip()
    parsed = urllib.parse.urlsplit(raw)
    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()
    path = parsed.path or "/"
    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")
    query_pairs = [
        (k, v)
        for k, v in urllib.parse.parse_qsl(parsed.query, keep_blank_values=False)
        if k.lower() not in _TRACKING_PARAMS
    ]
    query_pairs.sort()
    query = urllib.parse.urlencode(query_pairs)
    return urllib.parse.urlunsplit((scheme, netloc, path, query, ""))


def rrf_fuse(hits_by_engine: dict[str, list[SearchHit]], *, k: int = 60, limit: int = 10) -> list[SearchHit]:
    """Reciprocal Rank Fusion (RRF) across heterogeneous search engines."""
    merged: dict[str, SearchHit] = {}
    for engine_name, hits in hits_by_engine.items():
        for idx, hit in enumerate(hits, start=1):
            if not hit.url.startswith(("http://", "https://")):
                continue
            key = canonicalize_url(hit.url)
            contrib = 1.0 / (k + idx)
            if key not in merged:
                merged[key] = SearchHit(
                    title=hit.title,
                    url=hit.url,
                    snippet=hit.snippet,
                    engine=engine_name,
                    rank=idx,
                    published=hit.published,
                    score=contrib,
                    engines=[engine_name],
                )
            else:
                existing = merged[key]
                existing.score += contrib
                if engine_name not in existing.engines:
                    existing.engines.append(engine_name)
                if len(hit.snippet) > len(existing.snippet):
                    existing.snippet = hit.snippet
                if not existing.published and hit.published:
                    existing.published = hit.published

    ranked = sorted(merged.values(), key=lambda h: (-h.score, h.rank))
    out: list[SearchHit] = []
    for pos, item in enumerate(ranked[: max(1, limit)], start=1):
        item.rank = pos
        item.score = round(item.score, 6)
        out.append(item)
    return out


def _ssl_context() -> ssl.SSLContext:
    ca = detect_muse_environment().sentinel_ca_bundle
    if ca and Path(ca).is_file():
        return ssl.create_default_context(cafile=ca)
    return ssl.create_default_context()


def _http_get_text(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
    bypass_proxy: bool = False,
    max_bytes: int = 2 * 1024 * 1024,
) -> tuple[int, str]:
    req_headers = {
        "User-Agent": (
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36"
        ),
        "Accept": "application/json, text/html, application/xml;q=0.9, */*;q=0.8",
    }
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers, method="GET")
    handlers: list[Any] = [urllib.request.HTTPSHandler(context=_ssl_context())]
    if bypass_proxy:
        handlers.append(urllib.request.ProxyHandler({}))
    opener = urllib.request.build_opener(*handlers)
    with opener.open(req, timeout=timeout) as resp:
        status = int(getattr(resp, "status", 200))
        data = resp.read(max_bytes + 1)
        if len(data) > max_bytes:
            data = data[:max_bytes]
        return status, data.decode("utf-8", errors="replace")


# --- Tier 0: Local User-Space SearXNG Daemon Management (AGPL-3.0-or-later) ---


class SearxngManager:
    """Manages rootless, Docker-less local SearXNG instance on 127.0.0.1."""

    def __init__(self, cfg: PluginConfig) -> None:
        self._cfg = cfg
        self._pid_file = cfg.data_dir / "searxng.pid"
        self._settings_file = cfg.data_dir / "searxng_settings.yml"
        self._venv_python = cfg.home_dir / ".venv-searxng" / "bin" / "python"
        self._src_dir = cfg.home_dir / "searxng-src"

    def is_installed(self) -> bool:
        return self._venv_python.is_file() and self._settings_file.is_file()

    def is_healthy(self, timeout: float = 1.5) -> bool:
        try:
            status, _ = _http_get_text(
                f"{self._cfg.searxng_base_url}/healthz",
                timeout=timeout,
                bypass_proxy=True,
            )
            if 200 <= status < 400:
                return True
        except Exception:  # noqa: BLE001
            pass
        try:
            status, _ = _http_get_text(
                f"{self._cfg.searxng_base_url}/",
                timeout=timeout,
                bypass_proxy=True,
            )
            return 200 <= status < 400
        except Exception:  # noqa: BLE001
            return False

    def status(self) -> dict[str, Any]:
        pid = self._read_pid()
        running = bool(pid and _pid_alive(pid))
        healthy = self.is_healthy()
        return {
            "installed": self.is_installed(),
            "running": running or healthy,
            "healthy": healthy,
            "pid": pid if running else None,
            "base_url": self._cfg.searxng_base_url,
            "settings_path": str(self._settings_file),
            "license": "AGPL-3.0-or-later",
            "pinned_snapshot": "2026.11.30+ac80ddb03",
        }

    def start(self, wait_sec: float = 8.0) -> dict[str, Any]:
        if self.is_healthy():
            return {"ok": True, "already_running": True, **self.status()}
        if not self.is_installed():
            return {
                "ok": False,
                "error": "SEARXNG_NOT_INSTALLED",
                "hint": "install.sh を実行するか builtin マルチエンジンモードを使用してください",
                **self.status(),
            }
        self._cfg.ensure_secure_dirs()
        env = ensure_loopback_no_proxy()
        env["SEARXNG_SETTINGS_PATH"] = str(self._settings_file)
        env["SEARXNG_PORT"] = str(self._cfg.searxng_port)
        env["SEARXNG_BIND_ADDRESS"] = "127.0.0.1"
        log_file = self._cfg.data_dir / "searxng.log"
        cwd = str(self._src_dir) if self._src_dir.is_dir() else str(self._cfg.home_dir)
        with open(log_file, "ab") as lf:
            proc = subprocess.Popen(
                [str(self._venv_python), "-m", "searx.webapp"],
                cwd=cwd,
                env=env,
                stdout=lf,
                stderr=lf,
                start_new_session=True,
            )
        self._pid_file.write_text(str(proc.pid), encoding="utf-8")
        deadline = time.monotonic() + wait_sec
        while time.monotonic() < deadline:
            if self.is_healthy(timeout=1.0):
                return {"ok": True, "started": True, **self.status()}
            time.sleep(0.35)
        return {"ok": False, "error": "SEARXNG_START_TIMEOUT", **self.status()}

    def stop(self) -> dict[str, Any]:
        pid = self._read_pid()
        if pid and _pid_alive(pid):
            try:
                os.kill(pid, signal.SIGTERM)
                time.sleep(0.3)
            except OSError:
                pass
        if self._pid_file.is_file():
            try:
                self._pid_file.unlink()
            except OSError:
                pass
        return {"ok": True, **self.status()}

    def _read_pid(self) -> int | None:
        if not self._pid_file.is_file():
            return None
        try:
            return int(self._pid_file.read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            return None


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


# --- Individual Engine Query Adapters ---


def query_searxng(
    query: str,
    *,
    base_url: str,
    category: str = "general",
    lang: str = "ja-JP",
    time_range: str = "",
    page: int = 1,
    timeout: float = 10.0,
    fetcher: Callable[..., tuple[int, str]] = _http_get_text,
) -> list[SearchHit]:
    params: dict[str, Any] = {
        "q": query,
        "format": "json",
        "categories": category or "general",
        "pageno": max(1, page),
    }
    if lang:
        params["language"] = lang
    if time_range in {"day", "week", "month", "year"}:
        params["time_range"] = time_range
    url = f"{base_url.rstrip('/')}/search?{urllib.parse.urlencode(params)}"
    status, body = fetcher(url, timeout=timeout, bypass_proxy=True)
    if status != 200:
        raise RuntimeError(f"SEARXNG_HTTP_{status}")
    payload = json.loads(body)
    results = payload.get("results") or []
    hits: list[SearchHit] = []
    for idx, item in enumerate(results, start=1):
        if not isinstance(item, dict):
            continue
        link = str(item.get("url", "")).strip()
        title = str(item.get("title", "")).strip()
        snippet = str(item.get("content", "")).strip()
        pub = str(item.get("publishedDate", "") or "")
        eng_list = item.get("engines")
        eng = f"searxng:{eng_list[0]}" if isinstance(eng_list, list) and eng_list else "searxng"
        if link:
            hits.append(SearchHit(title=title, url=link, snippet=snippet, engine=eng, rank=idx, published=pub))
    return hits


def query_duckduckgo_html(
    query: str,
    *,
    timeout: float = 10.0,
    fetcher: Callable[..., tuple[int, str]] = _http_get_text,
) -> list[SearchHit]:
    url = f"https://html.duckduckgo.com/html/?{urllib.parse.urlencode({'q': query})}"
    status, body = fetcher(url, timeout=timeout)
    if status != 200:
        raise RuntimeError(f"DDG_HTTP_{status}")
    hits: list[SearchHit] = []
    # Parse DuckDuckGo HTML result blocks without external dependencies
    blocks = re.findall(
        r'<a[^>]+class="[^"]*result__a[^"]*"[^>]+href="([^"]+)"[^>]*>(.*?)</a>'
        r'(?:.*?<a[^>]+class="[^"]*result__snippet[^"]*"[^>]*>(.*?)</a>)?',
        body,
        flags=re.IGNORECASE | re.DOTALL,
    )
    for idx, (raw_href, raw_title, raw_snip) in enumerate(blocks[:20], start=1):
        href = html.unescape(raw_href)
        if "uddg=" in href:
            qs = urllib.parse.parse_qs(urllib.parse.urlsplit(href).query)
            if "uddg" in qs and qs["uddg"]:
                href = qs["uddg"][0]
        if href.startswith("//"):
            href = "https:" + href
        title = _strip_tags(raw_title)
        snippet = _strip_tags(raw_snip)
        if href.startswith(("http://", "https://")) and title:
            hits.append(SearchHit(title=title, url=href, snippet=snippet, engine="duckduckgo", rank=idx))
    return hits


def query_wikipedia(
    query: str,
    *,
    lang: str = "ja",
    timeout: float = 8.0,
    fetcher: Callable[..., tuple[int, str]] = _http_get_text,
) -> list[SearchHit]:
    wiki_lang = "ja" if lang.lower().startswith("ja") else "en"
    params = urllib.parse.urlencode(
        {
            "action": "query",
            "list": "search",
            "srsearch": query,
            "srlimit": 8,
            "format": "json",
            "utf8": 1,
        }
    )
    url = f"https://{wiki_lang}.wikipedia.org/w/api.php?{params}"
    status, body = fetcher(url, timeout=timeout)
    if status != 200:
        raise RuntimeError(f"WIKI_HTTP_{status}")
    data = json.loads(body)
    items = (data.get("query") or {}).get("search") or []
    hits: list[SearchHit] = []
    for idx, it in enumerate(items, start=1):
        title = str(it.get("title", "")).strip()
        snippet = _strip_tags(str(it.get("snippet", "")))
        page_url = f"https://{wiki_lang}.wikipedia.org/wiki/{urllib.parse.quote(title.replace(' ', '_'))}"
        if title:
            hits.append(
                SearchHit(
                    title=title,
                    url=page_url,
                    snippet=snippet,
                    engine=f"wikipedia_{wiki_lang}",
                    rank=idx,
                    published=str(it.get("timestamp", "")),
                )
            )
    return hits


def query_github_repos(
    query: str,
    *,
    timeout: float = 8.0,
    fetcher: Callable[..., tuple[int, str]] = _http_get_text,
) -> list[SearchHit]:
    params = urllib.parse.urlencode({"q": query, "per_page": 8})
    url = f"https://api.github.com/search/repositories?{params}"
    status, body = fetcher(url, headers={"Accept": "application/vnd.github+json"}, timeout=timeout)
    if status != 200:
        raise RuntimeError(f"GITHUB_HTTP_{status}")
    data = json.loads(body)
    hits: list[SearchHit] = []
    for idx, it in enumerate((data.get("items") or [])[:8], start=1):
        link = str(it.get("html_url", "")).strip()
        name = str(it.get("full_name", "")).strip()
        desc = str(it.get("description") or "").strip()
        stars = it.get("stargazers_count", 0)
        if link:
            hits.append(
                SearchHit(
                    title=f"{name} (★{stars})",
                    url=link,
                    snippet=desc,
                    engine="github",
                    rank=idx,
                    published=str(it.get("updated_at", "")),
                )
            )
    return hits


def query_arxiv(
    query: str,
    *,
    timeout: float = 10.0,
    fetcher: Callable[..., tuple[int, str]] = _http_get_text,
) -> list[SearchHit]:
    params = urllib.parse.urlencode({"search_query": f"all:{query}", "start": 0, "max_results": 8})
    url = f"https://export.arxiv.org/api/query?{params}"
    status, body = fetcher(url, timeout=timeout)
    if status != 200:
        raise RuntimeError(f"ARXIV_HTTP_{status}")
    ns = {"atom": "http://www.w3.org/2005/Atom"}
    root = ET.fromstring(body)
    hits: list[SearchHit] = []
    for idx, entry in enumerate(root.findall("atom:entry", ns)[:8], start=1):
        title = _collapse_ws(entry.findtext("atom:title", default="", namespaces=ns))
        summary = _collapse_ws(entry.findtext("atom:summary", default="", namespaces=ns))[:320]
        link = _collapse_ws(entry.findtext("atom:id", default="", namespaces=ns))
        pub = _collapse_ws(entry.findtext("atom:published", default="", namespaces=ns))
        if link and title:
            hits.append(SearchHit(title=title, url=link, snippet=summary, engine="arxiv", rank=idx, published=pub))
    return hits


def query_hackernews(
    query: str,
    *,
    timeout: float = 8.0,
    fetcher: Callable[..., tuple[int, str]] = _http_get_text,
) -> list[SearchHit]:
    params = urllib.parse.urlencode({"query": query, "hitsPerPage": 8})
    url = f"https://hn.algolia.com/api/v1/search?{params}"
    status, body = fetcher(url, timeout=timeout)
    if status != 200:
        raise RuntimeError(f"HN_HTTP_{status}")
    data = json.loads(body)
    hits: list[SearchHit] = []
    for idx, it in enumerate((data.get("hits") or [])[:8], start=1):
        title = str(it.get("title") or it.get("story_title") or "").strip()
        oid = str(it.get("objectID") or "")
        link = str(it.get("url") or (f"https://news.ycombinator.com/item?id={oid}" if oid else "")).strip()
        pts = it.get("points", 0)
        if title and link:
            hits.append(
                SearchHit(
                    title=title,
                    url=link,
                    snippet=f"HN points={pts}, comments={it.get('num_comments', 0)}",
                    engine="hackernews",
                    rank=idx,
                    published=str(it.get("created_at", "")),
                )
            )
    return hits


def query_brave_byok(
    query: str,
    *,
    api_key: str,
    limit: int = 10,
    timeout: float = 10.0,
    fetcher: Callable[..., tuple[int, str]] = _http_get_text,
) -> list[SearchHit]:
    params = urllib.parse.urlencode({"q": query, "count": min(20, max(1, limit))})
    url = f"https://api.search.brave.com/res/v1/web/search?{params}"
    status, body = fetcher(
        url,
        headers={"X-Subscription-Token": api_key, "Accept": "application/json"},
        timeout=timeout,
    )
    if status != 200:
        raise RuntimeError(f"BRAVE_HTTP_{status}")
    data = json.loads(body)
    items = ((data.get("web") or {}).get("results")) or []
    hits: list[SearchHit] = []
    for idx, it in enumerate(items, start=1):
        link = str(it.get("url", "")).strip()
        if link:
            hits.append(
                SearchHit(
                    title=str(it.get("title", "")).strip(),
                    url=link,
                    snippet=str(it.get("description", "")).strip(),
                    engine="byok:brave",
                    rank=idx,
                    published=str(it.get("age", "")),
                )
            )
    return hits


def query_google_cse_byok(
    query: str,
    *,
    api_key: str,
    cx: str,
    limit: int = 10,
    timeout: float = 10.0,
    fetcher: Callable[..., tuple[int, str]] = _http_get_text,
) -> list[SearchHit]:
    params = urllib.parse.urlencode({"q": query, "key": api_key, "cx": cx, "num": min(10, max(1, limit))})
    url = f"https://www.googleapis.com/customsearch/v1?{params}"
    status, body = fetcher(url, timeout=timeout)
    if status != 200:
        raise RuntimeError(f"GOOGLE_CSE_HTTP_{status}")
    data = json.loads(body)
    hits: list[SearchHit] = []
    for idx, it in enumerate(data.get("items") or [], start=1):
        link = str(it.get("link", "")).strip()
        if link:
            hits.append(
                SearchHit(
                    title=str(it.get("title", "")).strip(),
                    url=link,
                    snippet=str(it.get("snippet", "")).strip(),
                    engine="byok:google_cse",
                    rank=idx,
                )
            )
    return hits


def query_kagi_byok(
    query: str,
    *,
    api_key: str,
    limit: int = 10,
    timeout: float = 10.0,
    fetcher: Callable[..., tuple[int, str]] = _http_get_text,
) -> list[SearchHit]:
    params = urllib.parse.urlencode({"q": query, "limit": min(20, max(1, limit))})
    url = f"https://kagi.com/api/v0/search?{params}"
    status, body = fetcher(url, headers={"Authorization": f"Bot {api_key}"}, timeout=timeout)
    if status != 200:
        raise RuntimeError(f"KAGI_HTTP_{status}")
    data = json.loads(body)
    hits: list[SearchHit] = []
    for idx, it in enumerate(data.get("data") or [], start=1):
        if it.get("t") != 0:
            continue
        link = str(it.get("url", "")).strip()
        if link:
            hits.append(
                SearchHit(
                    title=str(it.get("title", "")).strip(),
                    url=link,
                    snippet=str(it.get("snippet", "")).strip(),
                    engine="byok:kagi",
                    rank=idx,
                    published=str(it.get("published", "")),
                )
            )
    return hits


def _strip_tags(raw: str) -> str:
    return _collapse_ws(html.unescape(re.sub(r"<[^>]+>", " ", raw)))


def _collapse_ws(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


# --- Unified Meta-Search Orchestrator ---


class MetaSearchOrchestrator:
    """Coordinates SearXNG, built-in zero-dep engines, and optional BYOK search APIs."""

    def __init__(
        self,
        cfg: PluginConfig,
        telemetry: TelemetryLogger,
        *,
        fetcher: Callable[..., tuple[int, str]] = _http_get_text,
    ) -> None:
        self._cfg = cfg
        self._telemetry = telemetry
        self._fetcher = fetcher
        self.searxng = SearxngManager(cfg)

    def search(
        self,
        query: str,
        *,
        category: str = "general",
        lang: str | None = None,
        time_range: str = "",
        page: int = 1,
        limit: int = 10,
        engines_mode: str | None = None,
    ) -> dict[str, Any]:
        t0 = time.monotonic()
        mode = (engines_mode or self._cfg.search_mode or "auto").lower()
        effective_lang = lang or self._cfg.default_lang
        jobs: dict[str, Callable[[], list[SearchHit]]] = {}

        # Optional BYOK engines (env vars only, zero disk persistence)
        brave_key = os.environ.get("MUSE_BRAVE_API_KEY", "").strip()
        gcse_key = os.environ.get("MUSE_GOOGLE_CSE_KEY", "").strip()
        gcse_cx = os.environ.get("MUSE_GOOGLE_CSE_CX", "").strip()
        kagi_key = os.environ.get("MUSE_KAGI_API_KEY", "").strip()

        if mode in {"auto", "byok"}:
            if brave_key:
                jobs["byok:brave"] = lambda: query_brave_byok(
                    query, api_key=brave_key, limit=limit, timeout=self._cfg.http_timeout_sec, fetcher=self._fetcher
                )
            if gcse_key and gcse_cx:
                jobs["byok:google_cse"] = lambda: query_google_cse_byok(
                    query,
                    api_key=gcse_key,
                    cx=gcse_cx,
                    limit=limit,
                    timeout=self._cfg.http_timeout_sec,
                    fetcher=self._fetcher,
                )
            if kagi_key:
                jobs["byok:kagi"] = lambda: query_kagi_byok(
                    query, api_key=kagi_key, limit=limit, timeout=self._cfg.http_timeout_sec, fetcher=self._fetcher
                )

        # Tier 0: Local SearXNG (auto-start on demand if installed)
        if mode in {"auto", "searxng"}:
            if self._cfg.searxng_auto_start and self.searxng.is_installed() and not self.searxng.is_healthy(timeout=0.8):
                self.searxng.start(wait_sec=6.0)
            if self.searxng.is_healthy(timeout=1.0):
                jobs["searxng"] = lambda: query_searxng(
                    query,
                    base_url=self._cfg.searxng_base_url,
                    category=category,
                    lang=effective_lang,
                    time_range=time_range,
                    page=page,
                    timeout=self._cfg.http_timeout_sec,
                    fetcher=self._fetcher,
                )

        # Tier 1: Built-in zero-dependency real multi-engine fan-out
        if mode in {"auto", "builtin"} or not jobs:
            jobs["duckduckgo"] = lambda: query_duckduckgo_html(
                query, timeout=self._cfg.http_timeout_sec, fetcher=self._fetcher
            )
            jobs["wikipedia"] = lambda: query_wikipedia(
                query, lang=effective_lang, timeout=self._cfg.http_timeout_sec, fetcher=self._fetcher
            )
            if category in {"it", "general"}:
                jobs["github"] = lambda: query_github_repos(
                    query, timeout=self._cfg.http_timeout_sec, fetcher=self._fetcher
                )
                jobs["hackernews"] = lambda: query_hackernews(
                    query, timeout=self._cfg.http_timeout_sec, fetcher=self._fetcher
                )
            if category == "science":
                jobs["arxiv"] = lambda: query_arxiv(
                    query, timeout=self._cfg.http_timeout_sec, fetcher=self._fetcher
                )

        hits_by_engine: dict[str, list[SearchHit]] = {}
        engine_diagnostics: dict[str, dict[str, Any]] = {}
        max_workers = min(4, max(1, len(jobs)))

        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
            fut_map = {pool.submit(fn): name for name, fn in jobs.items()}
            for fut in concurrent.futures.as_completed(fut_map):
                name = fut_map[fut]
                et0 = time.monotonic()
                try:
                    res = fut.result()
                    hits_by_engine[name] = res
                    engine_diagnostics[name] = {"ok": True, "count": len(res)}
                except Exception as exc:  # noqa: BLE001
                    engine_diagnostics[name] = {
                        "ok": False,
                        "error": str(exc)[:180],
                        "elapsed_ms": int((time.monotonic() - et0) * 1000),
                    }

        fused = rrf_fuse(hits_by_engine, k=60, limit=limit)
        all_warnings: list[str] = []
        sanitized_results: list[dict[str, Any]] = []
        for item in fused:
            t_clean, t_warn, _ = sanitize_untrusted_text(item.title)
            s_clean, s_warn, _ = sanitize_untrusted_text(item.snippet)
            all_warnings.extend(t_warn)
            all_warnings.extend(s_warn)
            sanitized_results.append(
                {
                    "rank": item.rank,
                    "title": t_clean,
                    "url": item.url,
                    "snippet": s_clean,
                    "engines": item.engines,
                    "rrf_score": item.score,
                    "published": item.published,
                }
            )

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        warnings_unique = list(dict.fromkeys(all_warnings))
        wrapped_json, nonce = wrap_untrusted_content(
            json.dumps(sanitized_results, ensure_ascii=False, indent=2),
            source_url=f"metasearch://{category}/{urllib.parse.quote(query)}",
        )
        self._telemetry.log(
            "search",
            query=query,
            category=category,
            mode=mode,
            result_count=len(sanitized_results),
            elapsed_ms=elapsed_ms,
            engines_ok=sum(1 for d in engine_diagnostics.values() if d.get("ok")),
            engines_total=len(engine_diagnostics),
            injection_warnings=len(warnings_unique),
        )
        return {
            "ok": True,
            "query": query,
            "category": category,
            "mode": mode,
            "result_count": len(sanitized_results),
            "elapsed_ms": elapsed_ms,
            "engines": engine_diagnostics,
            "injection_warnings": warnings_unique,
            "nonce": nonce,
            "results_untrusted": wrapped_json,
            "results": sanitized_results,
        }
