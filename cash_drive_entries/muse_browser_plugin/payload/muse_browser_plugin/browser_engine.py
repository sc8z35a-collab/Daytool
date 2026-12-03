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
    SafeRedirectHandler,
    detect_human_handoff,
    detect_muse_environment,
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


def _decompress_bounded(raw: bytes, wbits: int, max_bytes: int) -> bytes:
    decomp = zlib.decompressobj(wbits)
    out = bytearray()
    mv = memoryview(raw)
    step = 65_536
    for off in range(0, len(mv), step):
        remaining = max_bytes - len(out)
        if remaining <= 0:
            break
        chunk = decomp.decompress(mv[off : off + step], remaining)
        out.extend(chunk)
        if decomp.unconsumed_tail:
            break
    if len(out) < max_bytes:
        tail = decomp.flush(max_bytes - len(out))
        out.extend(tail[: max_bytes - len(out)])
    return bytes(out)


def _decompress_body(raw: bytes, content_encoding: str, *, max_bytes: int = 10 * 1024 * 1024) -> bytes:
    if not raw or not content_encoding:
        return raw[:max_bytes]
    encodings = [e.strip().lower() for e in content_encoding.split(",") if e.strip()]
    data = raw
    cap = max(1024, int(max_bytes))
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
    p = Path(path_str)
    if p.is_symlink():
        raise ValueError(f"REFUSING_SYMLINK_OUTPUT:{path_str}")
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in path_str):
        raise ValueError("CONTROL_CHAR_IN_OUTPUT_PATH")
    return str(p)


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
            outcome = self._fetch_tier1_http(validated.url, allow_local_host=allow_local_host)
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
                if "application/pdf" in ctype or outcome.final_url.lower().endswith(".pdf"):
                    doc = extract_pdf_bytes(outcome.raw_bytes, outcome.final_url)
                else:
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
                br_outcome = self._fetch_tier2_chromium(validated.url, allow_local_host=allow_local_host)
                if br_outcome.ok:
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

    def _fetch_tier1_http(self, url: str, *, allow_local_host: bool) -> FetchOutcome:
        def _once() -> FetchOutcome:
            redir = SafeRedirectHandler(
                max_redirects=self._cfg.max_redirects,
                allow_local_host=allow_local_host,
                resolver=self._resolver,
            )
            handlers: list[Any] = [
                redir,
                urllib.request.HTTPSHandler(context=_build_ssl_context()),
            ]
            if allow_local_host:
                handlers.append(urllib.request.ProxyHandler({}))
            opener = urllib.request.build_opener(*handlers)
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
                    raw = resp.read(self._cfg.max_response_bytes + 1)
                    if len(raw) > self._cfg.max_response_bytes:
                        raw = raw[: self._cfg.max_response_bytes]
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
                    raw_err = exc.read(min(262_144, self._cfg.max_response_bytes))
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
        url: str,
        *,
        allow_local_host: bool = False,
        steps: list[dict[str, Any]] | None = None,
        screenshot_path: str | None = None,
        pdf_path: str | None = None,
    ) -> FetchOutcome:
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
            if runner.ok or steps or screenshot_path or pdf_path:
                return runner

        # Priority 2: Zero-Playwright fallback using Muse VM's bundled `/opt/meta-chromium/chrome --headless=new`
        if chrome_bin:
            return self._run_direct_chromium(
                url=url,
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
            "chrome_bin": chrome_bin,
            "profile_dir": str(self._cfg.profile_dir) if self._cfg.persistent_profile else "",
            "timeout_ms": self._cfg.browser_timeout_sec * 1000,
            "proxy_url": None if allow_local_host else muse_env.sentinel_proxy_url,
            "allow_local_host": bool(allow_local_host),
            "block_trackers": self._cfg.block_trackers_and_media,
            "blocked_patterns": list(BLOCKED_TRACKER_PATTERNS),
            "user_agent": self._cfg.user_agent,
            "steps": steps,
            "screenshot_path": screenshot_path,
            "pdf_path": pdf_path,
        }
        helper_code = _PLAYWRIGHT_SUBPROCESS_SCRIPT
        py_exec = venv_py or shutil.which("python3") or "python3"
        try:
            proc = subprocess.run(
                [py_exec, "-c", helper_code],
                input=json.dumps(worker_payload).encode("utf-8"),
                capture_output=True,
                timeout=self._cfg.browser_timeout_sec + 15,
                check=False,
            )
            if proc.returncode != 0:
                err_txt = proc.stderr.decode("utf-8", errors="replace").strip()[-300:]
                return FetchOutcome(False, 0, url, "", b"", {}, "playwright", error=f"PW_EXIT_{proc.returncode}:{err_txt}")
            res = json.loads(proc.stdout.decode("utf-8", errors="replace"))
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
        url: str,
        chrome_bin: str,
        allow_local_host: bool = False,
        screenshot_path: str | None = None,
        pdf_path: str | None = None,
    ) -> FetchOutcome:
        muse_env = detect_muse_environment()
        args = [
            chrome_bin,
            "--headless=new",
            "--disable-gpu",
            "--disable-dev-shm-usage",
            "--no-first-run",
            "--disable-background-networking",
            "--disable-extensions",
            "--window-size=1280,800",
        ]
        if self._cfg.persistent_profile:
            args.append(f"--user-data-dir={self._cfg.profile_dir}")
        if muse_env.sentinel_proxy_url and not allow_local_host:
            args.append(f"--proxy-server={muse_env.sentinel_proxy_url}")
        if screenshot_path:
            args.append(f"--screenshot={screenshot_path}")
        elif pdf_path:
            args.append(f"--print-to-pdf={pdf_path}")
        else:
            args.append("--dump-dom")
        args.append(url)
        try:
            proc = subprocess.run(
                args,
                capture_output=True,
                timeout=self._cfg.browser_timeout_sec,
                check=False,
            )
            if proc.returncode != 0 and not proc.stdout:
                err = proc.stderr.decode("utf-8", errors="replace").strip()[-240:]
                return FetchOutcome(False, 0, url, "", b"", {}, "chromium_direct", error=f"CHROME_EXIT_{proc.returncode}:{err}")
            raw = proc.stdout[: self._cfg.max_response_bytes]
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
            validated.url,
            allow_local_host=allow_local_host,
            steps=steps,
            screenshot_path=safe_screenshot,
            pdf_path=safe_pdf,
        )
        if not outcome.ok:
            self._cb.record_failure(validated.hostname)
            return {"ok": False, "status": "ACT_FAILED", "error": outcome.error, "url": validated.url}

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
import ipaddress, json, socket, sys, urllib.parse
from playwright.sync_api import sync_playwright

cfg = json.loads(sys.stdin.read())
url = cfg["url"]
timeout_ms = int(cfg["timeout_ms"])
blocked = tuple(cfg.get("blocked_patterns") or [])
block_trackers = bool(cfg.get("block_trackers", True))
allow_local_host = bool(cfg.get("allow_local_host", False))
profile_dir = cfg.get("profile_dir") or ""
chrome_bin = cfg.get("chrome_bin") or None
proxy_url = cfg.get("proxy_url") or None

FORBIDDEN_HOSTS = {
    "localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback",
    "hatch-egress-proxy", "metadata.google.internal", "metadata",
    "instance-data", "metadata.azure.internal",
}
FORBIDDEN_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa", ".cashdrive.invalid", ".invalid")
SENTINEL_NET = ipaddress.ip_network("198.18.0.0/15")
CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
NAT64_NET = ipaddress.ip_network("64:ff9b::/96")

launch_args = [
    "--disable-gpu",
    "--disable-dev-shm-usage",
    "--no-first-run",
    "--disable-background-networking",
    "--disable-extensions",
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
    try:
        p = urllib.parse.urlsplit(raw_url)
    except ValueError:
        return True
    sch = p.scheme.lower()
    if sch in ("about", "blob"):
        return False
    if sch not in ("http", "https"):
        return True
    if "\\" in p.netloc or p.username is not None or p.password is not None:
        return True
    host = (p.hostname or "").strip().lower().rstrip(".")
    if not host:
        return True
    if host in FORBIDDEN_HOSTS or any(host.endswith(sfx) for sfx in FORBIDDEN_SUFFIXES):
        if allow_local_host and host in ("localhost", "127.0.0.1", "::1"):
            return False
        return True
    try:
        ip = ipaddress.ip_address(host.split("%", 1)[0])
        if isinstance(ip, ipaddress.IPv6Address):
            if ip.ipv4_mapped is not None:
                ip = ip.ipv4_mapped
            elif ip in NAT64_NET:
                return True
        if allow_local_host and ip.is_loopback:
            return False
        if isinstance(ip, ipaddress.IPv4Address) and (ip in SENTINEL_NET or ip in CGNAT_NET):
            return True
        if (not ip.is_global) or ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_unspecified:
            return True
    except ValueError:
        pass
    return False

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
        if profile_dir:
            ctx = p.chromium.launch_persistent_context(
                profile_dir,
                viewport={"width": 1280, "height": 800},
                user_agent=cfg.get("user_agent"),
                **launch_kwargs,
            )
            page = ctx.pages[0] if ctx.pages else ctx.new_page()
            browser = None
        else:
            browser = p.chromium.launch(**launch_kwargs)
            ctx = browser.new_context(
                viewport={"width": 1280, "height": 800},
                user_agent=cfg.get("user_agent"),
            )
            page = ctx.new_page()

        page.route("**/*", lambda route: route.abort() if should_abort(route.request) else route.continue_())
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
                page.wait_for_timeout(min(10000, max(50, int(step.get("ms", 500)))))
            elif act == "scroll":
                page.mouse.wheel(0, int(step.get("y", 600)))
                page.wait_for_timeout(300)
            elif act == "click" and step.get("selector"):
                page.locator(str(step["selector"])).first.click(timeout=min(8000, timeout_ms))
            elif act == "fill" and step.get("selector"):
                page.locator(str(step["selector"])).first.fill(str(step.get("value", "")), timeout=min(8000, timeout_ms))

        if cfg.get("screenshot_path"):
            page.screenshot(path=str(cfg["screenshot_path"]), full_page=False)
        if cfg.get("pdf_path"):
            page.pdf(path=str(cfg["pdf_path"]))

        html_out = page.content()
        final_url = page.url
        status_code = resp.status if resp else 200
        hdrs = dict(resp.headers) if resp else {}
        ctx.close()
        if browser is not None:
            browser.close()
        print(json.dumps({
            "ok": True,
            "status_code": status_code,
            "final_url": final_url,
            "headers": hdrs,
            "html": html_out,
        }))
except Exception as exc:
    print(json.dumps({"ok": False, "error": str(exc)[:300]}))
"""
