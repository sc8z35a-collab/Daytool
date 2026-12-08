"""Hybrid 3-Tier Browser & Page Retrieval Engine for Meta Muse Secure VM (Q4:B, Q9:A, Q10:A).

Tier 1: Fast HTTP/TLS with Sentinel proxy/CA support, SafeRedirectHandler, 10 MiB cap,
        jittered backoff, per-domain circuit breaker, PDF parsing, and SPA shell detection.
Tier 2: Real Chromium browser engine:
        - Prefers Playwright 1.65.2 driving Muse VM's bundled `/opt/meta-chromium/chrome`
          with a persistent isolated `0700` profile (`data/browser_profile`, Q4:B),
          ad/tracker/media request blocking (protecting 8 GiB no-swap RAM & Sentinel 2 MiB/60m budget),
          and SSRF route interception.
        - Falls back to direct `/opt/meta-chromium/chrome --headless=new --dump-dom` if Playwright
          is unavailable.
        - Refuses to launch Chromium when `/proc/meminfo` MemAvailable < threshold (OOM guard).
Tier 3: Human Handoff (`HUMAN_HANDOFF_REQUIRED`) whenever CAPTCHA, Cloudflare Challenge,
        or authentication wall is encountered (Q1:A — never bypassed).
"""

from __future__ import annotations

import codecs
import json
import os
import re
import select
import shutil
import ssl
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable

from .cache import PageCacheStore, slice_page_lossless
from .config import PluginConfig
from .extractor import ExtractedDocument, extract_html, extract_pdf_bytes
from .resilience import (
    CircuitOpenError,
    DomainCircuitBreaker,
    has_headroom_for_browser,
    retry_with_backoff,
)
from .security import (
    SSRFBlockedError,
    ValidatedUrl,
    build_safe_opener,
    detect_human_handoff,
    detect_muse_environment,
    read_response_bounded,
    validate_url_and_resolve,
)
from .telemetry import TelemetryLogger

# Ad / tracker / telemetry host patterns blocked in Tier-2 Chromium to save RAM & Sentinel budget
BLOCKED_TRACKER_PATTERNS: tuple[str, ...] = (
    "doubleclick.net",
    "googlesyndication.com",
    "google-analytics.com",
    "googletagmanager.com",
    "facebook.net/en_US/fbevents.js",
    "connect.facebook.net",
    "hotjar.com",
    "segment.io",
    "mixpanel.com",
    "amplitude.com",
    "sentry.io",
    "clarity.ms",
    "adservice.google.",
)

_CHARSET_RE = re.compile(r"charset\s*=\s*[\"']?([a-zA-Z0-9._-]+)", re.IGNORECASE)
_MAX_ACT_STEPS = 25


@dataclass
class FetchOutcome:
    ok: bool
    status_code: int
    final_url: str
    content_type: str
    raw_bytes: bytes
    headers: dict[str, str]
    fetch_tier: str
    error: str = ""


class _TransientHttpError(RuntimeError):
    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code


def _build_ssl_context() -> ssl.SSLContext:
    ca = detect_muse_environment().sentinel_ca_bundle
    if ca and Path(ca).is_file():
        return ssl.create_default_context(cafile=ca)
    return ssl.create_default_context()


_MAX_CONTENT_ENCODINGS = 3


def _decompress_bounded(raw: bytes, wbits: int, max_bytes: int) -> bytes:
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
        chunk = decomp.decompress(mv[off : off + step], remaining)
        out.extend(chunk)
        if decomp.unconsumed_tail:
            hit_cap = True
            break
    # Never invoke decomp.flush() when unconsumed_tail is non-empty: flush() ignores length caps.
    if not hit_cap and len(out) < max_bytes and not decomp.unconsumed_tail:
        tail = decomp.flush()
        out.extend(tail[: max_bytes - len(out)])
    return bytes(out)


def _decompress_body(raw: bytes, content_encoding: str, *, max_bytes: int = 10 * 1024 * 1024) -> bytes:
    if not raw or not content_encoding:
        return raw[:max_bytes]
    encodings = [e.strip().lower() for e in content_encoding.split(",") if e.strip()]
    cap = max(1024, int(max_bytes))
    if len(encodings) > _MAX_CONTENT_ENCODINGS:
        raise ValueError(f"EXCESSIVE_CONTENT_ENCODING_DEPTH:{len(encodings)}")
    data = raw
    for enc in reversed(encodings):
        if enc in ("identity", ""):
            continue
        try:
            if enc in ("gzip", "x-gzip"):
                data = _decompress_bounded(data, 16 + zlib.MAX_WBITS, cap)
            elif enc == "deflate":
                try:
                    data = _decompress_bounded(data, zlib.MAX_WBITS, cap)
                except zlib.error:
                    data = _decompress_bounded(data, -zlib.MAX_WBITS, cap)
        except (zlib.error, OSError, EOFError):
            return raw[:cap]
    return data[:cap]


def _decode_response_text(raw_bytes: bytes, content_type: str) -> str:
    m = _CHARSET_RE.search(content_type or "")
    if m:
        candidate = m.group(1).strip()
        try:
            codecs.lookup(candidate)
            return raw_bytes.decode(candidate, errors="replace")
        except LookupError:
            pass
    return raw_bytes.decode("utf-8", errors="replace")


def _validate_output_artifact_path(path_str: str | None) -> str | None:
    if not path_str:
        return None
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in path_str):
        raise ValueError("CONTROL_CHAR_IN_OUTPUT_PATH")
    p = Path(path_str)
    if p.is_symlink():
        raise ValueError(f"REFUSING_SYMLINK_OUTPUT:{path_str}")
    if p.parent.is_symlink():
        raise ValueError(f"REFUSING_SYMLINK_OUTPUT_PARENT:{p.parent}")
    if p.exists() and not p.is_file():
        raise ValueError(f"REFUSING_NON_REGULAR_OUTPUT:{path_str}")
    return str(p)


def _run_subprocess_bounded(
    cmd: list[str],
    *,
    stdin_bytes: bytes | None = None,
    max_stdout_bytes: int,
    max_stderr_bytes: int = 16_384,
    timeout_sec: float = 30.0,
) -> tuple[int, bytes, bytes]:
    """Run a child process with strict stdout/stderr memory caps and total wall-clock timeout."""
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    out_buf = bytearray()
    err_buf = bytearray()
    deadline = time.monotonic() + max(0.5, float(timeout_sec))
    try:
        if proc.stdin is not None and stdin_bytes is not None:
            try:
                proc.stdin.write(stdin_bytes)
            except BrokenPipeError:
                pass
            finally:
                proc.stdin.close()
        fds: dict[int, tuple[Any, bytearray, int]] = {}
        if proc.stdout is not None:
            os.set_blocking(proc.stdout.fileno(), False)
            fds[proc.stdout.fileno()] = (proc.stdout, out_buf, max(1024, int(max_stdout_bytes)))
        if proc.stderr is not None:
            os.set_blocking(proc.stderr.fileno(), False)
            fds[proc.stderr.fileno()] = (proc.stderr, err_buf, max(1024, int(max_stderr_bytes)))
        truncated_stdout = False
        while fds:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                proc.kill()
                raise TimeoutError(f"SUBPROCESS_TIMEOUT:{timeout_sec}s")
            ready, _, _ = select.select(list(fds.keys()), [], [], min(0.25, remaining))
            for fd in ready:
                stream, buf, cap = fds[fd]
                try:
                    chunk = os.read(fd, 65_536)
                except BlockingIOError:
                    continue
                if not chunk:
                    stream.close()
                    del fds[fd]
                    continue
                room = cap - len(buf)
                if room > 0:
                    buf.extend(chunk[:room])
                if len(buf) >= cap and stream is proc.stdout:
                    truncated_stdout = True
                    proc.kill()
                    for s, _, _ in list(fds.values()):
                        try:
                            s.close()
                        except OSError:
                            pass
                    fds.clear()
                    break
        if truncated_stdout:
            proc.wait(timeout=5)
            return -9, bytes(out_buf), b"STDOUT_CAP_EXCEEDED"
        remaining = max(0.1, deadline - time.monotonic())
        rc = proc.wait(timeout=remaining)
        return rc, bytes(out_buf), bytes(err_buf)
    except Exception:
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=5)
        except Exception:  # noqa: BLE001
            pass
        raise
    finally:
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None and not stream.closed:
                try:
                    stream.close()
                except OSError:
                    pass


def detect_chromium_binary() -> str | None:
    """Prefer Meta Muse VM's preinstalled `/opt/meta-chromium/chrome`, then system Chromium."""
    candidates = (
        "/opt/meta-chromium/chrome",
        shutil.which("chromium"),
        shutil.which("chromium-browser"),
        shutil.which("google-chrome"),
    )
    for c in candidates:
        if c and Path(c).is_file():
            return c
    return None


def is_playwright_available(cfg: PluginConfig) -> tuple[bool, str | None]:
    """Check whether Playwright is importable in current Python or `.venv-browser`."""
    venv_dir = cfg.home_dir / ".venv-browser"
    venv_py = venv_dir / "bin" / "python"
    if venv_py.is_file() and os.access(venv_py, os.X_OK):
        has_pkg = any(venv_dir.glob("lib/python*/site-packages/playwright/__init__.py"))
        if has_pkg:
            return True, str(venv_py)
    try:
        import playwright  # noqa: F401

        return True, None
    except ImportError:
        return False, None


class HybridBrowserEngine:
    """Unified 3-tier browsing controller with persistent 0700 profile & strict safety guards."""

    def __init__(
        self,
        cfg: PluginConfig,
        cache: PageCacheStore,
        circuit_breaker: DomainCircuitBreaker,
        telemetry: TelemetryLogger,
        *,
        resolver: Callable[[str, int], Iterable[str]] | None = None,
    ) -> None:
        self._cfg = cfg
        self._cache = cache
        self._cb = circuit_breaker
        self._telemetry = telemetry
        self._resolver = resolver

    def open_url(
        self,
        url: str,
        *,
        mode: str | None = None,
        budget: str | None = None,
        max_chars: int | None = None,
        cursor: int = 0,
        full_dom: bool = False,
        allow_local_host: bool = False,
    ) -> dict[str, Any]:
        t0 = time.monotonic()
        effective_mode = (mode or self._cfg.browser_mode or "auto").lower()
        effective_budget = budget or self._cfg.default_budget

        # 1. Fail-closed SSRF & egress validation (Q3:A)
        try:
            validated = validate_url_and_resolve(
                url,
                allow_local_host=allow_local_host,
                resolver=self._resolver,
            )
        except SSRFBlockedError as exc:
            self._telemetry.log("open_blocked_ssrf", url=url, reason=exc.reason)
            return {
                "ok": False,
                "status": "SSRF_BLOCKED",
                "error": exc.reason,
                "url": url,
            }

        # 2. Per-domain circuit breaker check (Q10:A)
        try:
            self._cb.check(validated.hostname)
        except CircuitOpenError as exc:
            self._telemetry.log("open_circuit_open", url=url, domain=validated.hostname)
            return {
                "ok": False,
                "status": "CIRCUIT_OPEN",
                "error": str(exc),
                "url": url,
            }

        outcome: FetchOutcome | None = None
        doc: ExtractedDocument | None = None
        escalated_from_http = False

        # 3. Tier 1: Fast HTTP/TLS retrieval (unless explicit --mode browser)
        if effective_mode in {"auto", "http"}:
            outcome = self._fetch_tier1_http(validated, allow_local_host=allow_local_host)
            if not outcome.ok and outcome.error.startswith("SSRF_REDIRECT_BLOCKED:"):
                self._telemetry.log("open_blocked_ssrf_redirect", url=validated.url, reason=outcome.error)
                return {
                    "ok": False,
                    "status": "SSRF_BLOCKED",
                    "error": outcome.error,
                    "status_code": outcome.status_code,
                    "url": validated.url,
                }
            if outcome.ok:
                ctype = outcome.content_type.lower()
                url_path_low = urllib.parse.urlsplit(outcome.final_url).path.lower()
                is_pdf_payload = (
                    200 <= outcome.status_code < 300
                    and (
                        "application/pdf" in ctype
                        or outcome.raw_bytes.lstrip()[:5] == b"%PDF-"
                        or (url_path_low.endswith(".pdf") and "text/html" not in ctype)
                    )
                )
                # Always check CAPTCHA / auth walls before PDF routing (prevents .pdf 401/403 bypass)
                if not is_pdf_payload:
                    raw_text = _decode_response_text(outcome.raw_bytes, outcome.content_type)
                    handoff = detect_human_handoff(
                        status_code=outcome.status_code,
                        url=outcome.final_url,
                        title="",
                        raw_html_or_text=raw_text,
                        headers=outcome.headers,
                    )
                    if handoff.required:
                        self._telemetry.log(
                            "open_human_handoff",
                            url=outcome.final_url,
                            category=handoff.category,
                            tier="http",
                        )
                        return {
                            "ok": False,
                            "status": "HUMAN_HANDOFF_REQUIRED",
                            "category": handoff.category,
                            "reason": handoff.reason,
                            "guidance_ja": handoff.guidance_ja,
                            "url": outcome.final_url,
                            "status_code": outcome.status_code,
                        }
                    doc = extract_html(raw_text, outcome.final_url, full_dom=full_dom)
                    if effective_mode == "auto" and doc.needs_js_rendering:
                        escalated_from_http = True
                else:
                    doc = extract_pdf_bytes(outcome.raw_bytes, outcome.final_url)
            elif effective_mode == "http" or outcome.status_code in (401, 404):
                if outcome.status_code not in (401, 404):
                    self._cb.record_failure(validated.hostname)
                return {
                    "ok": False,
                    "status": "FETCH_FAILED",
                    "error": outcome.error,
                    "status_code": outcome.status_code,
                    "url": outcome.final_url,
                }

        # 4. Tier 2: Real Chromium browser rendering (explicit browser mode OR SPA escalation OR Tier-1 non-4xx error)
        need_browser = (
            effective_mode == "browser"
            or escalated_from_http
            or (effective_mode == "auto" and (outcome is None or (not outcome.ok and outcome.status_code not in (401, 404))))
        )
        if need_browser:
            ok_ram, avail_mb = has_headroom_for_browser(self._cfg.min_available_ram_mb_for_browser)
            if not ok_ram:
                # Graceful OOM protection on 8 GiB no-swap Muse VM (Q10:A)
                self._telemetry.log("browser_skipped_low_ram", available_ram_mb=avail_mb, url=validated.url)
                if doc is None:
                    return {
                        "ok": False,
                        "status": "LOW_MEMORY_DEGRADED",
                        "error": f"MemAvailable={avail_mb} MiB < {self._cfg.min_available_ram_mb_for_browser} MiB (no-swap OOM guard)",
                        "url": validated.url,
                    }
            else:
                br_outcome = self._fetch_tier2_chromium(validated, allow_local_host=allow_local_host)
                if not br_outcome.ok and br_outcome.error.startswith("SSRF_BLOCKED:"):
                    self._telemetry.log("open_blocked_ssrf_browser", url=validated.url, reason=br_outcome.error)
                    return {
                        "ok": False,
                        "status": "SSRF_BLOCKED",
                        "error": br_outcome.error,
                        "url": validated.url,
                    }
                if br_outcome.ok:
                    try:
                        validate_url_and_resolve(
                            br_outcome.final_url,
                            allow_local_host=allow_local_host,
                            resolver=self._resolver,
                        )
                    except SSRFBlockedError as exc:
                        self._telemetry.log("open_blocked_ssrf_browser_final", url=br_outcome.final_url, reason=exc.reason)
                        return {
                            "ok": False,
                            "status": "SSRF_BLOCKED",
                            "error": f"SSRF_REDIRECT_BLOCKED:{exc.reason}",
                            "url": validated.url,
                        }
                    raw_html = _decode_response_text(br_outcome.raw_bytes, br_outcome.content_type)
                    handoff = detect_human_handoff(
                        status_code=br_outcome.status_code,
                        url=br_outcome.final_url,
                        title="",
                        raw_html_or_text=raw_html,
                        headers=br_outcome.headers,
                    )
                    if handoff.required:
                        self._telemetry.log(
                            "open_human_handoff",
                            url=br_outcome.final_url,
                            category=handoff.category,
                            tier=br_outcome.fetch_tier,
                        )
                        return {
                            "ok": False,
                            "status": "HUMAN_HANDOFF_REQUIRED",
                            "category": handoff.category,
                            "reason": handoff.reason,
                            "guidance_ja": handoff.guidance_ja,
                            "url": br_outcome.final_url,
                            "status_code": br_outcome.status_code,
                        }
                    outcome = br_outcome
                    doc = extract_html(raw_html, br_outcome.final_url, full_dom=full_dom)
                elif doc is None:
                    self._cb.record_failure(validated.hostname)
                    return {
                        "ok": False,
                        "status": "BROWSER_FETCH_FAILED",
                        "error": br_outcome.error,
                        "url": validated.url,
                    }

        if outcome is None or doc is None:
            return {
                "ok": False,
                "status": "FETCH_FAILED",
                "error": outcome.error if outcome else "NO_FETCH_RESULT",
                "status_code": outcome.status_code if outcome else 0,
                "url": validated.url,
            }
        self._cb.record_success(validated.hostname)

        cached = self._cache.put_page(
            url=outcome.final_url,
            fetch_tier=outcome.fetch_tier,
            status_code=outcome.status_code,
            doc=doc,
        )
        tab_info = self._cache.open_tab(cached)
        sliced = slice_page_lossless(
            cached,
            cursor=cursor,
            budget=effective_budget,
            max_chars=max_chars,
            view="text",
        )
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        self._telemetry.log(
            "open_ok",
            url=outcome.final_url,
            tier=outcome.fetch_tier,
            status_code=outcome.status_code,
            total_chars=len(doc.markdown),
            hidden_stripped=doc.hidden_nodes_stripped,
            injection_warnings=len(doc.injection_warnings),
            elapsed_ms=elapsed_ms,
        )
        return {
            "ok": True,
            "status": "OK",
            "tab": tab_info,
            "escalated_from_http": escalated_from_http,
            "elapsed_ms": elapsed_ms,
            **sliced,
        }

    def _fetch_tier1_http(self, validated: ValidatedUrl, *, allow_local_host: bool) -> FetchOutcome:
        url = validated.url

        def _once() -> FetchOutcome:
            opener, _ = build_safe_opener(
                validated,
                ssl_context=_build_ssl_context(),
                max_redirects=self._cfg.max_redirects,
                allow_local_host=allow_local_host,
                resolver=self._resolver,
                bypass_proxy=allow_local_host,
            )
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": self._cfg.user_agent,
                    "Accept": "text/html,application/xhtml+xml,application/pdf,application/json;q=0.9,*/*;q=0.8",
                    "Accept-Language": f"{self._cfg.default_lang},en;q=0.8",
                    "Accept-Encoding": "gzip, deflate",
                },
                method="GET",
            )
            try:
                with opener.open(req, timeout=self._cfg.http_timeout_sec) as resp:
                    status = int(getattr(resp, "status", 200))
                    final_url = str(resp.geturl() or url)
                    hdrs = {k.lower(): v for k, v in resp.headers.items()}
                    raw = read_response_bounded(
                        resp,
                        max_bytes=self._cfg.max_response_bytes,
                        timeout_sec=self._cfg.http_timeout_sec,
                    )
                    body = _decompress_body(
                        raw,
                        hdrs.get("content-encoding", ""),
                        max_bytes=self._cfg.max_response_bytes,
                    )
                    return FetchOutcome(
                        ok=True,
                        status_code=status,
                        final_url=final_url,
                        content_type=hdrs.get("content-type", "text/html"),
                        raw_bytes=body,
                        headers=hdrs,
                        fetch_tier="http",
                    )
            except urllib.error.HTTPError as exc:
                status = int(exc.code)
                final_url = str(exc.geturl() or url)
                hdrs = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
                body = b""
                try:
                    raw_err = read_response_bounded(
                        exc,
                        max_bytes=min(262_144, self._cfg.max_response_bytes),
                        timeout_sec=min(5.0, float(self._cfg.http_timeout_sec)),
                    )
                    body = _decompress_body(
                        raw_err,
                        hdrs.get("content-encoding", ""),
                        max_bytes=min(262_144, self._cfg.max_response_bytes),
                    )
                except Exception:  # noqa: BLE001
                    pass
                finally:
                    try:
                        exc.close()
                    except Exception:  # noqa: BLE001
                        pass
                # Check CAPTCHA/auth handoff BEFORE treating 403/429 as transient retry
                handoff = detect_human_handoff(
                    status_code=status,
                    url=final_url,
                    title="",
                    raw_html_or_text=_decode_response_text(body, hdrs.get("content-type", "")),
                    headers=hdrs,
                )
                if handoff.required:
                    return FetchOutcome(
                        ok=True,
                        status_code=status,
                        final_url=final_url,
                        content_type=hdrs.get("content-type", "text/html"),
                        raw_bytes=body,
                        headers=hdrs,
                        fetch_tier="http",
                    )
                if status in (429, 502, 503, 504):
                    raise _TransientHttpError(status, f"HTTP_{status}") from exc
                return FetchOutcome(
                    ok=False,
                    status_code=status,
                    final_url=final_url,
                    content_type=hdrs.get("content-type", ""),
                    raw_bytes=body,
                    headers=hdrs,
                    fetch_tier="http",
                    error=f"HTTP_{status}",
                )

        try:
            return retry_with_backoff(
                _once,
                is_retryable=lambda e: isinstance(e, (_TransientHttpError, TimeoutError, urllib.error.URLError))
                and not isinstance(e, SSRFBlockedError),
                max_attempts=3,
            )
        except SSRFBlockedError as exc:
            return FetchOutcome(False, 0, url, "", b"", {}, "http", error=f"SSRF_REDIRECT_BLOCKED:{exc.reason}")
        except Exception as exc:  # noqa: BLE001
            return FetchOutcome(False, 0, url, "", b"", {}, "http", error=str(exc)[:240])

    def _fetch_tier2_chromium(
        self,
        validated: ValidatedUrl,
        *,
        allow_local_host: bool = False,
        steps: list[dict[str, Any]] | None = None,
        screenshot_path: str | None = None,
        pdf_path: str | None = None,
    ) -> FetchOutcome:
        url = validated.url
        self._cfg.ensure_secure_dirs()
        pw_ok, venv_py = is_playwright_available(self._cfg)
        chrome_bin = detect_chromium_binary()

        # Priority 1: Playwright (1.65.2) driving /opt/meta-chromium/chrome with persistent 0700 profile
        if pw_ok:
            runner = self._run_playwright_worker(
                url=url,
                venv_py=venv_py,
                chrome_bin=chrome_bin,
                allow_local_host=allow_local_host,
                steps=steps or [],
                screenshot_path=screenshot_path,
                pdf_path=pdf_path,
            )
            if runner.ok or runner.error.startswith("SSRF_BLOCKED:") or steps or screenshot_path or pdf_path:
                return runner

        # Priority 2: Zero-Playwright fallback using Muse VM's bundled `/opt/meta-chromium/chrome --headless=new`
        if chrome_bin:
            return self._run_direct_chromium(
                validated=validated,
                chrome_bin=chrome_bin,
                allow_local_host=allow_local_host,
                screenshot_path=screenshot_path,
                pdf_path=pdf_path,
            )

        return FetchOutcome(
            ok=False,
            status_code=0,
            final_url=url,
            content_type="",
            raw_bytes=b"",
            headers={},
            fetch_tier="chromium",
            error="NO_CHROMIUM_OR_PLAYWRIGHT_AVAILABLE",
        )

    def _run_playwright_worker(
        self,
        *,
        url: str,
        venv_py: str | None,
        chrome_bin: str | None,
        allow_local_host: bool,
        steps: list[dict[str, Any]],
        screenshot_path: str | None,
        pdf_path: str | None,
    ) -> FetchOutcome:
        """Invoke Playwright inside isolated subprocess so Chromium memory is reclaimed immediately."""
        muse_env = detect_muse_environment()
        worker_payload = {
            "url": url,
            "plugin_root": str(Path(__file__).resolve().parent.parent),
            "chrome_bin": chrome_bin,
            "profile_dir": str(self._cfg.profile_dir) if self._cfg.persistent_profile else "",
            "timeout_ms": self._cfg.browser_timeout_sec * 1000,
            "proxy_url": None if allow_local_host else muse_env.sentinel_proxy_url,
            "sentinel_synthetic_dns": bool(muse_env.sentinel_synthetic_dns),
            "allow_local_host": bool(allow_local_host),
            "block_trackers": self._cfg.block_trackers_and_media,
            "blocked_patterns": list(BLOCKED_TRACKER_PATTERNS),
            "max_response_bytes": self._cfg.max_response_bytes,
            "user_agent": self._cfg.user_agent,
            "steps": steps,
            "screenshot_path": screenshot_path,
            "pdf_path": pdf_path,
        }
        helper_code = _PLAYWRIGHT_SUBPROCESS_SCRIPT
        py_exec = venv_py or shutil.which("python3") or "python3"
        try:
            rc, stdout, stderr = _run_subprocess_bounded(
                [py_exec, "-c", helper_code],
                stdin_bytes=json.dumps(worker_payload).encode("utf-8"),
                max_stdout_bytes=self._cfg.max_response_bytes + 131_072,
                timeout_sec=self._cfg.browser_timeout_sec + 15,
            )
            if rc != 0:
                err_txt = stderr.decode("utf-8", errors="replace").strip()[-300:]
                return FetchOutcome(False, 0, url, "", b"", {}, "playwright", error=f"PW_EXIT_{rc}:{err_txt}")
            res = json.loads(stdout.decode("utf-8", errors="replace"))
            if not res.get("ok"):
                return FetchOutcome(
                    False,
                    int(res.get("status_code", 0)),
                    str(res.get("final_url", url)),
                    "",
                    b"",
                    {},
                    "playwright",
                    error=str(res.get("error", "PW_UNKNOWN")),
                )
            html_bytes = str(res.get("html", "")).encode("utf-8", errors="replace")[: self._cfg.max_response_bytes]
            return FetchOutcome(
                ok=True,
                status_code=int(res.get("status_code", 200)),
                final_url=str(res.get("final_url", url)),
                content_type="text/html; charset=utf-8",
                raw_bytes=html_bytes,
                headers={k.lower(): str(v) for k, v in (res.get("headers") or {}).items()},
                fetch_tier="playwright",
            )
        except Exception as exc:  # noqa: BLE001
            return FetchOutcome(False, 0, url, "", b"", {}, "playwright", error=str(exc)[:240])

    def _run_direct_chromium(
        self,
        *,
        validated: ValidatedUrl,
        chrome_bin: str,
        allow_local_host: bool = False,
        screenshot_path: str | None = None,
        pdf_path: str | None = None,
    ) -> FetchOutcome:
        url = validated.url
        muse_env = detect_muse_environment()
        args = [
            chrome_bin,
            "--headless=new",
            "--disable-gpu",
            "--disable-dev-shm-usage",
            "--no-first-run",
            "--disable-background-networking",
            "--disable-extensions",
            "--disable-file-system",
            "--block-new-web-contents",
            "--window-size=1280,800",
        ]
        if self._cfg.persistent_profile:
            args.append(f"--user-data-dir={self._cfg.profile_dir}")
        if muse_env.sentinel_proxy_url and not allow_local_host:
            args.append(f"--proxy-server={muse_env.sentinel_proxy_url}")
        elif not allow_local_host and validated.resolved_ips and ":" not in validated.hostname:
            # Pin validated hostname -> validated IP to block DNS rebinding when running without proxy
            args.append(f"--host-resolver-rules=MAP * ~NOTFOUND, MAP {validated.hostname} {validated.resolved_ips[0]}")
        if screenshot_path:
            args.append(f"--screenshot={screenshot_path}")
        elif pdf_path:
            args.append(f"--print-to-pdf={pdf_path}")
        else:
            args.append("--dump-dom")
        args.extend(["--", url])
        try:
            rc, stdout, stderr = _run_subprocess_bounded(
                args,
                max_stdout_bytes=self._cfg.max_response_bytes,
                timeout_sec=self._cfg.browser_timeout_sec,
            )
            if rc != 0:
                err = stderr.decode("utf-8", errors="replace").strip()[-240:]
                return FetchOutcome(False, 0, url, "", b"", {}, "chromium_direct", error=f"CHROME_EXIT_{rc}:{err}")
            raw = stdout[: self._cfg.max_response_bytes]
            return FetchOutcome(
                ok=True,
                status_code=200,
                final_url=url,
                content_type="text/html; charset=utf-8",
                raw_bytes=raw,
                headers={},
                fetch_tier="chromium_direct",
            )
        except Exception as exc:  # noqa: BLE001
            return FetchOutcome(False, 0, url, "", b"", {}, "chromium_direct", error=str(exc)[:240])

    def act_on_page(
        self,
        url: str,
        *,
        steps: list[dict[str, Any]],
        screenshot_path: str | None = None,
        pdf_path: str | None = None,
        budget: str | None = None,
        allow_local_host: bool = False,
    ) -> dict[str, Any]:
        """Run bounded interactive browser steps (click/scroll/wait/fill) with SSRF & CAPTCHA guards."""
        try:
            validated = validate_url_and_resolve(url, allow_local_host=allow_local_host, resolver=self._resolver)
        except SSRFBlockedError as exc:
            return {"ok": False, "status": "SSRF_BLOCKED", "error": exc.reason, "url": url}

        try:
            self._cb.check(validated.hostname)
        except CircuitOpenError as exc:
            return {"ok": False, "status": "CIRCUIT_OPEN", "error": str(exc), "url": validated.url}

        if not isinstance(steps, list) or len(steps) > _MAX_ACT_STEPS:
            return {
                "ok": False,
                "status": "INVALID_STEPS",
                "error": f"STEPS_MUST_BE_LIST_MAX_{_MAX_ACT_STEPS}",
                "url": validated.url,
            }
        if any(not isinstance(st, dict) for st in steps):
            return {
                "ok": False,
                "status": "INVALID_STEPS",
                "error": "EACH_STEP_MUST_BE_OBJECT",
                "url": validated.url,
            }
        try:
            safe_screenshot = _validate_output_artifact_path(screenshot_path)
            safe_pdf = _validate_output_artifact_path(pdf_path)
        except ValueError as exc:
            return {"ok": False, "status": "INVALID_OUTPUT_PATH", "error": str(exc), "url": validated.url}

        ok_ram, avail_mb = has_headroom_for_browser(self._cfg.min_available_ram_mb_for_browser)
        if not ok_ram:
            return {
                "ok": False,
                "status": "LOW_MEMORY_DEGRADED",
                "error": f"MemAvailable={avail_mb} MiB < {self._cfg.min_available_ram_mb_for_browser} MiB",
            }

        outcome = self._fetch_tier2_chromium(
            validated,
            allow_local_host=allow_local_host,
            steps=steps,
            screenshot_path=safe_screenshot,
            pdf_path=safe_pdf,
        )
        if not outcome.ok:
            if outcome.error.startswith("SSRF_BLOCKED:"):
                return {"ok": False, "status": "SSRF_BLOCKED", "error": outcome.error, "url": validated.url}
            self._cb.record_failure(validated.hostname)
            return {"ok": False, "status": "ACT_FAILED", "error": outcome.error, "url": validated.url}

        try:
            validate_url_and_resolve(outcome.final_url, allow_local_host=allow_local_host, resolver=self._resolver)
        except SSRFBlockedError as exc:
            return {
                "ok": False,
                "status": "SSRF_BLOCKED",
                "error": f"SSRF_REDIRECT_BLOCKED:{exc.reason}",
                "url": validated.url,
            }

        self._cb.record_success(validated.hostname)
        raw_html = _decode_response_text(outcome.raw_bytes, outcome.content_type)
        handoff = detect_human_handoff(
            status_code=outcome.status_code,
            url=outcome.final_url,
            title="",
            raw_html_or_text=raw_html,
            headers=outcome.headers,
        )
        if handoff.required:
            return {
                "ok": False,
                "status": "HUMAN_HANDOFF_REQUIRED",
                "category": handoff.category,
                "reason": handoff.reason,
                "guidance_ja": handoff.guidance_ja,
                "url": outcome.final_url,
            }

        doc = extract_html(raw_html, outcome.final_url)
        cached = self._cache.put_page(
            url=outcome.final_url,
            fetch_tier=outcome.fetch_tier,
            status_code=outcome.status_code,
            doc=doc,
        )
        sliced = slice_page_lossless(cached, budget=budget or self._cfg.default_budget)
        return {
            "ok": True,
            "status": "OK",
            "screenshot_path": safe_screenshot,
            "pdf_path": safe_pdf,
            **sliced,
        }


_PLAYWRIGHT_SUBPROCESS_SCRIPT = r"""
import json, sys
from playwright.sync_api import sync_playwright

cfg = json.loads(sys.stdin.read())
plugin_root = cfg.get("plugin_root") or ""
if plugin_root and plugin_root not in sys.path:
    sys.path.insert(0, plugin_root)

from muse_browser_plugin.security import SSRFBlockedError, validate_url_and_resolve

url = cfg["url"]
timeout_ms = int(cfg["timeout_ms"])
blocked = tuple(cfg.get("blocked_patterns") or [])
block_trackers = bool(cfg.get("block_trackers", True))
allow_local_host = bool(cfg.get("allow_local_host", False))
sentinel_synthetic_dns = bool(cfg.get("sentinel_synthetic_dns", False))
max_response_bytes = max(65536, int(cfg.get("max_response_bytes") or 10 * 1024 * 1024))
profile_dir = cfg.get("profile_dir") or ""
chrome_bin = cfg.get("chrome_bin") or None
proxy_url = cfg.get("proxy_url") or None

launch_args = [
    "--disable-gpu",
    "--disable-dev-shm-usage",
    "--no-first-run",
    "--disable-background-networking",
    "--disable-extensions",
    "--disable-file-system",
]
launch_kwargs = {
    "headless": True,
    "args": launch_args,
}
if chrome_bin:
    launch_kwargs["executable_path"] = chrome_bin
if proxy_url:
    launch_kwargs["proxy"] = {"server": proxy_url}

def is_ssrf_url(raw_url):
    if not isinstance(raw_url, str):
        return True
    cleaned = raw_url.strip()
    if cleaned.lower() == "about:blank":
        return False
    try:
        validate_url_and_resolve(
            cleaned,
            allow_local_host=allow_local_host,
            sentinel_synthetic_dns=sentinel_synthetic_dns,
        )
        return False
    except (SSRFBlockedError, ValueError, OSError):
        return True

def should_abort(req):
    u = req.url.lower()
    if is_ssrf_url(req.url):
        return True
    if block_trackers:
        if req.resource_type in ("media", "font"):
            return True
        if any(p in u for p in blocked):
            return True
    return False

try:
    with sync_playwright() as p:
        ctx = None
        browser = None
        try:
            if profile_dir:
                ctx = p.chromium.launch_persistent_context(
                    profile_dir,
                    viewport={"width": 1280, "height": 800},
                    user_agent=cfg.get("user_agent"),
                    **launch_kwargs,
                )
                page = ctx.pages[0] if ctx.pages else ctx.new_page()
            else:
                browser = p.chromium.launch(**launch_kwargs)
                ctx = browser.new_context(
                    viewport={"width": 1280, "height": 800},
                    user_agent=cfg.get("user_agent"),
                )
                page = ctx.new_page()

            # Intercept across ALL pages, popups, frames, and workers in the context
            ctx.route("**/*", lambda route: route.abort() if should_abort(route.request) else route.continue_())
            resp = page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
            try:
                page.wait_for_load_state("networkidle", timeout=min(5000, timeout_ms))
            except Exception:
                pass

            for step in (cfg.get("steps") or [])[:25]:
                if not isinstance(step, dict):
                    continue
                act = str(step.get("action", "")).lower()
                if act == "wait":
                    try:
                        ms = int(step.get("ms", 500))
                    except (TypeError, ValueError):
                        ms = 500
                    page.wait_for_timeout(min(10000, max(50, ms)))
                elif act == "scroll":
                    try:
                        dy = int(step.get("y", 600))
                    except (TypeError, ValueError):
                        dy = 600
                    page.mouse.wheel(0, max(-10000, min(10000, dy)))
                    page.wait_for_timeout(300)
                elif act == "click" and step.get("selector"):
                    page.locator(str(step["selector"])).first.click(timeout=min(8000, timeout_ms))
                elif act == "fill" and step.get("selector"):
                    page.locator(str(step["selector"])).first.fill(str(step.get("value", "")), timeout=min(8000, timeout_ms))

            final_url = page.url
            if is_ssrf_url(final_url):
                print(json.dumps({"ok": False, "error": "SSRF_BLOCKED:FINAL_URL", "final_url": final_url}))
            else:
                if cfg.get("screenshot_path"):
                    page.screenshot(path=str(cfg["screenshot_path"]), full_page=False)
                if cfg.get("pdf_path"):
                    page.pdf(path=str(cfg["pdf_path"]))

                html_out = page.content()
                if len(html_out.encode("utf-8", errors="replace")) > max_response_bytes:
                    html_out = html_out.encode("utf-8", errors="replace")[:max_response_bytes].decode("utf-8", errors="ignore")
                status_code = resp.status if resp else 200
                hdrs = dict(resp.headers) if resp else {}
                print(json.dumps({
                    "ok": True,
                    "status_code": status_code,
                    "final_url": final_url,
                    "headers": hdrs,
                    "html": html_out,
                }))
        finally:
            if ctx is not None:
                try:
                    ctx.close()
                except Exception:
                    pass
            if browser is not None:
                try:
                    browser.close()
                except Exception:
                    pass
except Exception as exc:
    print(json.dumps({"ok": False, "error": str(exc)[:300]}))
"""
