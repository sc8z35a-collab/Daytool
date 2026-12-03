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
from html.parser import HTMLParser
import json
import math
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
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .config import PluginConfig
from .security import (
    build_safe_opener,
    detect_muse_environment,
    ensure_loopback_no_proxy,
    read_response_bounded,
    sanitize_untrusted_text,
    validate_url_and_resolve,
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
_XML_UNSAFE_DTD_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_SECRET_QUERY_RE = re.compile(r"(?i)([?&](?:key|api_key|apikey|token|secret)=)[^&\s]+")
_AUTH_TOKEN_RE = re.compile(r"(?i)\b((?:Bearer|Bot|Token)\s+)[A-Za-z0-9._~+/=-]{6,}")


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
    try:
        parsed = urllib.parse.urlsplit(raw)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower().rstrip(".")
        port = parsed.port
    except ValueError:
        return raw
    if host:
        host_fmt = f"[{host}]" if ":" in host else host
        is_default = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
        netloc = host_fmt if (port is None or is_default) else f"{host_fmt}:{port}"
    else:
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
    if isinstance(k, bool) or not isinstance(k, (int, float)) or not math.isfinite(k) or k < 1:
        safe_k = 60
    else:
        safe_k = max(1, int(k))
    if isinstance(limit, bool) or not isinstance(limit, (int, float)) or not math.isfinite(limit):
        safe_limit = 10
    else:
        safe_limit = max(1, min(100, int(limit)))

    merged: dict[str, SearchHit] = {}
    for engine_name, hits in hits_by_engine.items():
        seen_in_engine: set[str] = set()
        for idx, hit in enumerate(hits, start=1):
            raw_url = (hit.url or "").strip()
            if any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw_url):
                continue
            if not raw_url.lower().startswith(("http://", "https://")):
                continue
            key = canonicalize_url(raw_url)
            if key in seen_in_engine:
                continue
            seen_in_engine.add(key)
            contrib = 1.0 / (safe_k + idx)
            if key not in merged:
                merged[key] = SearchHit(
                    title=hit.title,
                    url=raw_url,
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
    for pos, item in enumerate(ranked[:safe_limit], start=1):
        item.rank = pos
        item.score = round(item.score, 6)
        out.append(item)
    return out


def _ssl_context() -> ssl.SSLContext:
    ca = detect_muse_environment().sentinel_ca_bundle
    if ca and Path(ca).is_file():
        return ssl.create_default_context(cafile=ca)
    return ssl.create_default_context()


def _decompress_single_bounded(raw: bytes, wbits: int, max_bytes: int) -> bytes:
    decomp = zlib.decompressobj(wbits)
    out = bytearray()
    mv = memoryview(raw)
    step = 65_536
    hit_cap = False
    for off in range(0, len(mv), step):
        remaining = max_bytes - len(out)
        if remaining <= 0:
            hit_cap = True
            break
        out.extend(decomp.decompress(mv[off : off + step], remaining))
        if decomp.unconsumed_tail:
            hit_cap = True
            break
    if not hit_cap and len(out) < max_bytes and not decomp.unconsumed_tail:
        tail = decomp.flush()
        out.extend(tail[: max_bytes - len(out)])
    return bytes(out)


def _decompress_search_bytes(raw: bytes, encoding: str, max_bytes: int) -> bytes:
    cap = max(1024, int(max_bytes))
    encodings = [e.strip().lower() for e in (encoding or "").split(",") if e.strip()]
    if not encodings:
        return raw[:cap]
    if len(encodings) > 3:
        raise ValueError(f"EXCESSIVE_CONTENT_ENCODING_DEPTH:{len(encodings)}")
    data = raw
    for enc in reversed(encodings):
        if enc in ("", "identity"):
            continue
        try:
            if enc in ("gzip", "x-gzip"):
                data = _decompress_single_bounded(data, 16 + zlib.MAX_WBITS, cap)
            elif enc == "deflate":
                try:
                    data = _decompress_single_bounded(data, zlib.MAX_WBITS, cap)
                except zlib.error:
                    data = _decompress_single_bounded(data, -zlib.MAX_WBITS, cap)
        except (zlib.error, OSError, EOFError):
            return raw[:cap]
    return data[:cap]


def _http_get_text(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
    bypass_proxy: bool = False,
    max_bytes: int = 2 * 1024 * 1024,
) -> tuple[int, str]:
    validated = validate_url_and_resolve(url, allow_local_host=bypass_proxy)
    req_headers = {
        "User-Agent": (
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36"
        ),
        "Accept": "application/json, text/html, application/xml;q=0.9, */*;q=0.8",
        "Accept-Encoding": "gzip, deflate",
    }
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(validated.url, headers=req_headers, method="GET")
    opener, _ = build_safe_opener(
        validated,
        ssl_context=_ssl_context(),
        max_redirects=5,
        allow_local_host=bypass_proxy,
        bypass_proxy=bypass_proxy,
    )
    with opener.open(req, timeout=timeout) as resp:
        status = int(getattr(resp, "status", 200))
        data = read_response_bounded(resp, max_bytes=max_bytes, timeout_sec=timeout)
        enc = resp.headers.get("Content-Encoding", "") if resp.headers else ""
        decoded_bytes = _decompress_search_bytes(data, enc, max_bytes)
        return status, decoded_bytes.decode("utf-8", errors="replace")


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
        running = bool(pid and _pid_is_searxng(pid))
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
        if log_file.is_symlink() or self._pid_file.is_symlink():
            return {"ok": False, "error": "SYMLINK_REFUSED", **self.status()}
        cwd = str(self._src_dir) if self._src_dir.is_dir() else str(self._cfg.home_dir)
        open_flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
        log_fd = os.open(str(log_file), open_flags, 0o600)
        with os.fdopen(log_fd, "ab") as lf:
            proc = subprocess.Popen(
                [str(self._venv_python), "-m", "searx.webapp"],
                cwd=cwd,
                env=env,
                stdout=lf,
                stderr=lf,
                start_new_session=True,
            )
        try:
            pid_fd = os.open(
                str(self._pid_file),
                os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
            with os.fdopen(pid_fd, "w", encoding="utf-8") as pf:
                pf.write(str(proc.pid))
        except OSError:
            proc.terminate()
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2.0)
            return {"ok": False, "error": "PID_FILE_WRITE_FAILED", **self.status()}
        deadline = time.monotonic() + max(0.2, float(wait_sec))
        while time.monotonic() < deadline:
            exit_code = proc.poll()
            if exit_code is not None:
                if self._pid_file.is_file() and not self._pid_file.is_symlink():
                    try:
                        self._pid_file.unlink()
                    except OSError:
                        pass
                return {"ok": False, "error": f"SEARXNG_EXITED_{exit_code}", **self.status()}
            if self.is_healthy(timeout=1.0):
                return {"ok": True, "started": True, **self.status()}
            time.sleep(0.35)
        # Cleanly terminate hung startup process so it does not leak or trigger ResourceWarning
        proc.terminate()
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2.0)
        if self._pid_file.is_file() and not self._pid_file.is_symlink():
            try:
                self._pid_file.unlink()
            except OSError:
                pass
        return {"ok": False, "error": "SEARXNG_START_TIMEOUT", **self.status()}

    def stop(self) -> dict[str, Any]:
        pid = self._read_pid()
        still_alive = False
        if pid and _pid_is_searxng(pid):
            try:
                os.kill(pid, signal.SIGTERM)
                for _ in range(10):
                    if not _pid_alive(pid):
                        break
                    time.sleep(0.1)
                if _pid_alive(pid):
                    os.kill(pid, signal.SIGKILL)
                    for _ in range(5):
                        if not _pid_alive(pid):
                            break
                        time.sleep(0.05)
                still_alive = _pid_alive(pid)
            except OSError:
                still_alive = _pid_alive(pid)
        if not still_alive and self._pid_file.is_file() and not self._pid_file.is_symlink():
            try:
                self._pid_file.unlink()
            except OSError:
                pass
        return {"ok": not still_alive, **self.status()}

    def _read_pid(self) -> int | None:
        if not self._pid_file.is_file() or self._pid_file.is_symlink():
            return None
        try:
            pid = int(self._pid_file.read_text(encoding="utf-8").strip())
            return pid if pid > 1 else None
        except (OSError, ValueError):
            return None


def _pid_alive(pid: int) -> bool:
    if pid <= 1:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _pid_is_searxng(pid: int) -> bool:
    if not _pid_alive(pid):
        return False
    cmdline_path = Path(f"/proc/{pid}/cmdline")
    if cmdline_path.is_file():
        try:
            raw = cmdline_path.read_bytes().decode("utf-8", errors="ignore").lower()
            return "searx.webapp" in raw or "searxng" in raw
        except OSError:
            return False
    return False


# --- Individual Engine Query Adapters ---


class _DuckDuckGoHTMLParser(HTMLParser):
    """Linear-time, attribute-order-independent parser for DuckDuckGo HTML results."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.results: list[tuple[str, str, str]] = []
        self._cur_href: str | None = None
        self._cur_title: list[str] = []
        self._in_title = False
        self._in_snippet = False
        self._cur_snippet: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attrs_map = {k.lower(): (v or "") for k, v in attrs}
        classes = set(attrs_map.get("class", "").lower().split())
        if t == "a" and "result__a" in classes:
            if self._cur_href is not None:
                self.results.append((self._cur_href, "".join(self._cur_title), "".join(self._cur_snippet)))
            self._cur_href = attrs_map.get("href", "").strip()
            self._cur_title = []
            self._cur_snippet = []
            self._in_title = True
            self._in_snippet = False
        elif "result__snippet" in classes and self._cur_href is not None:
            self._in_snippet = True
            self._cur_snippet = []

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "a" and self._in_title:
            self._in_title = False
        elif self._in_snippet and t in ("a", "div", "span", "p"):
            self._in_snippet = False

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self._cur_title.append(data)
        elif self._in_snippet:
            self._cur_snippet.append(data)

    def close(self) -> None:
        super().close()
        if self._cur_href is not None:
            self.results.append((self._cur_href, "".join(self._cur_title), "".join(self._cur_snippet)))
            self._cur_href = None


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
    if not isinstance(payload, dict):
        return []
    results = payload.get("results") or []
    if not isinstance(results, list):
        return []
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
    parser = _DuckDuckGoHTMLParser()
    parser.feed(body)
    parser.close()
    hits: list[SearchHit] = []
    for idx, (raw_href, raw_title, raw_snip) in enumerate(parser.results[:20], start=1):
        href = html.unescape(raw_href)
        if "uddg=" in href:
            try:
                qs = urllib.parse.parse_qs(urllib.parse.urlsplit(href).query)
            except ValueError:
                qs = {}
            if "uddg" in qs and qs["uddg"]:
                href = qs["uddg"][0]
        if href.startswith("//"):
            href = "https:" + href
        title = _collapse_ws(raw_title)
        snippet = _collapse_ws(raw_snip)
        if href.lower().startswith(("http://", "https://")) and title:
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
    if not isinstance(data, dict):
        return []
    qobj = data.get("query")
    items = qobj.get("search") if isinstance(qobj, dict) else []
    if not isinstance(items, list):
        return []
    hits: list[SearchHit] = []
    for idx, it in enumerate(items, start=1):
        if not isinstance(it, dict):
            continue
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
    if not isinstance(data, dict) or not isinstance(data.get("items"), list):
        return []
    hits: list[SearchHit] = []
    for idx, it in enumerate(data["items"][:8], start=1):
        if not isinstance(it, dict):
            continue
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
    if _XML_UNSAFE_DTD_RE.search(body):
        raise ValueError("ARXIV_UNSAFE_XML_DTD_BLOCKED")
    ns = {"atom": "http://www.w3.org/2005/Atom"}
    try:
        root = ET.fromstring(body)
    except ET.ParseError as exc:
        raise RuntimeError(f"ARXIV_XML_PARSE_ERROR:{exc}") from exc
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
    if not isinstance(data, dict) or not isinstance(data.get("hits"), list):
        return []
    hits: list[SearchHit] = []
    for idx, it in enumerate(data["hits"][:8], start=1):
        if not isinstance(it, dict):
            continue
        title = str(it.get("title") or it.get("story_title") or "").strip()
        oid = str(it.get("objectID") or "").strip()
        fallback_hn = f"https://news.ycombinator.com/item?id={urllib.parse.quote(oid, safe='')}" if oid else ""
        link = str(it.get("url") or fallback_hn).strip()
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
    if not isinstance(data, dict):
        return []
    web_obj = data.get("web")
    items = web_obj.get("results") if isinstance(web_obj, dict) else []
    if not isinstance(items, list):
        return []
    hits: list[SearchHit] = []
    for idx, it in enumerate(items, start=1):
        if not isinstance(it, dict):
            continue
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
    if not isinstance(data, dict) or not isinstance(data.get("items"), list):
        return []
    hits: list[SearchHit] = []
    for idx, it in enumerate(data["items"], start=1):
        if not isinstance(it, dict):
            continue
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
    if not isinstance(data, dict) or not isinstance(data.get("data"), list):
        return []
    hits: list[SearchHit] = []
    for idx, it in enumerate(data["data"], start=1):
        if not isinstance(it, dict) or it.get("t") != 0:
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


def _scrub_engine_error(raw_err: str, secrets_to_mask: tuple[str, ...]) -> str:
    cleaned = _SECRET_QUERY_RE.sub(r"\1[REDACTED]", raw_err)
    cleaned = _AUTH_TOKEN_RE.sub(r"\1[REDACTED]", cleaned)
    for sec in secrets_to_mask:
        if sec:
            cleaned = cleaned.replace(sec, "[REDACTED]")
            cleaned = cleaned.replace(urllib.parse.quote_plus(sec), "[REDACTED]")
            cleaned = cleaned.replace(urllib.parse.quote(sec, safe=""), "[REDACTED]")
    return cleaned[:180]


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
        secrets_mask = (brave_key, gcse_key, kagi_key)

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
            fut_map: dict[concurrent.futures.Future[list[SearchHit]], tuple[str, float]] = {}
            for name, fn in jobs.items():
                fut_map[pool.submit(fn)] = (name, time.monotonic())
            for fut in concurrent.futures.as_completed(fut_map):
                name, et0 = fut_map[fut]
                try:
                    res = fut.result()
                    hits_by_engine[name] = res
                    engine_diagnostics[name] = {
                        "ok": True,
                        "count": len(res),
                        "elapsed_ms": int((time.monotonic() - et0) * 1000),
                    }
                except Exception as exc:  # noqa: BLE001
                    engine_diagnostics[name] = {
                        "ok": False,
                        "error": _scrub_engine_error(str(exc), secrets_mask),
                        "elapsed_ms": int((time.monotonic() - et0) * 1000),
                    }

        fused = rrf_fuse(hits_by_engine, k=60, limit=limit)
        all_warnings: list[str] = []
        sanitized_results: list[dict[str, Any]] = []
        for item in fused:
            t_clean, t_warn, _ = sanitize_untrusted_text(item.title)
            s_clean, s_warn, _ = sanitize_untrusted_text(item.snippet)
            u_clean, u_warn, _ = sanitize_untrusted_text(item.url)
            p_clean, p_warn, _ = sanitize_untrusted_text(item.published)
            all_warnings.extend(t_warn)
            all_warnings.extend(s_warn)
            all_warnings.extend(u_warn)
            all_warnings.extend(p_warn)
            sanitized_results.append(
                {
                    "rank": item.rank,
                    "title": t_clean,
                    "url": u_clean,
                    "snippet": s_clean,
                    "engines": item.engines,
                    "rrf_score": item.score,
                    "published": p_clean,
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
