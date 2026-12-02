#!/usr/bin/env python3
"""1200 FIX Project — Agent D Cycle 1 Regression Tests ([D-001]..[D-055], [D-097]..[D-100])."""

from __future__ import annotations

import gzip
import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.request
import wave
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
PAYLOAD_DIR = REPO_ROOT / "cash_drive_entries" / "muse_browser_plugin" / "payload"
TOOLS_DIR = REPO_ROOT / "tools"
sys.path.insert(0, str(PAYLOAD_DIR))
sys.path.insert(0, str(TOOLS_DIR))
sys.path.insert(0, str(TOOLS_DIR / "muse_browser_plugin"))

import gen_manifest  # noqa: E402
import harun_call_builder  # noqa: E402
from muse_browser_plugin.browser_engine import (  # noqa: E402
    HybridBrowserEngine,
    _decode_response_text,
    _decompress_body,
    _validate_output_artifact_path,
)
from muse_browser_plugin.cache import PageCacheStore, search_in_page, slice_page_lossless  # noqa: E402
from muse_browser_plugin.cli import verify_manifest_sha256  # noqa: E402
from muse_browser_plugin.config import PluginConfig  # noqa: E402
from muse_browser_plugin.extractor import ExtractedDocument, extract_html  # noqa: E402
from muse_browser_plugin.resilience import DomainCircuitBreaker, retry_with_backoff  # noqa: E402
from muse_browser_plugin.search_engine import (  # noqa: E402
    SearchHit,
    _DuckDuckGoHTMLParser,
    _scrub_engine_error,
    canonicalize_url,
    query_arxiv,
    rrf_fuse,
)
from muse_browser_plugin.security import (  # noqa: E402
    SSRFBlockedError,
    SafeRedirectHandler,
    _has_sentinel_nameserver,
    _is_sentinel_proxy_url,
    detect_human_handoff,
    ensure_loopback_no_proxy,
    sanitize_untrusted_text,
    validate_url_and_resolve,
    wrap_untrusted_content,
)
from muse_browser_plugin.telemetry import TelemetryLogger, _scrub_fields  # noqa: E402


class Cycle1SecurityAndConfigRegressionTests(unittest.TestCase):
    def test_ipv6_transition_and_alternate_ipv4_ssrf_blocked(self) -> None:
        # [D-004..D-008] NAT64 / IPv4-translated / IPv4-compat / 6to4 / Teredo / alternate IPv4 literals
        blocked_urls = [
            "http://[64:ff9b::127.0.0.1]/secret",
            "http://[64:ff9b:1::10.0.0.1]/secret",
            "http://[::ffff:0:127.0.0.1]/secret",
            "http://[::127.0.0.1]/secret",
            "http://[2002:7f00:0001::1]/secret",
            "http://[2001:0000:4136:e378:8000:63bf:80ff:fffe]/secret",
            "http://0x7f000001/",
            "http://2130706433/",
            "http://0177.0.0.1/",
            "http://127.1/",
            "https://example.com:0/",  # [D-006] port 0
            "https://evil.com\\@example.com/",  # [D-007] backslash netloc
        ]
        for url in blocked_urls:
            with self.subTest(url=url):
                with self.assertRaises(SSRFBlockedError):
                    validate_url_and_resolve(url)

    def test_sentinel_parsing_and_no_proxy_merge(self) -> None:
        # [D-002] exact nameserver & proxy hostname
        self.assertFalse(_has_sentinel_nameserver("nameserver 198.19.0.10\n"))
        self.assertFalse(_has_sentinel_nameserver("# nameserver 198.19.0.1\n"))
        self.assertTrue(_has_sentinel_nameserver("nameserver 198.19.0.1 # sentinel\n"))
        self.assertFalse(_is_sentinel_proxy_url("http://198.19.0.10:8080"))
        self.assertTrue(_is_sentinel_proxy_url("http://198.19.0.1:8080"))

        # [D-003] merge NO_PROXY & no_proxy without dropping existing entries
        env = {"NO_PROXY": "corp.local", "no_proxy": "internal.example"}
        merged = ensure_loopback_no_proxy(env)
        for token in ("corp.local", "internal.example", "localhost", "127.0.0.1", "::1"):
            self.assertIn(token, merged["NO_PROXY"])
        self.assertEqual(merged["NO_PROXY"], merged["no_proxy"])

    def test_safe_redirect_handler_strips_sensitive_headers_cross_origin(self) -> None:
        # [D-010] cross-origin redirect must strip Authorization / Cookie / Proxy-Authorization
        handler = SafeRedirectHandler(allow_local_host=True)
        req = urllib.request.Request(
            "http://127.0.0.1:8001/start",
            headers={
                "Authorization": "Bearer super-secret",
                "Cookie": "sid=abc",
                "Proxy-Authorization": "Basic xyz",
                "Accept": "text/html",
            },
        )
        new_req = handler.redirect_request(req, None, 302, "Found", {}, "http://127.0.0.1:8002/next")
        self.assertIsNotNone(new_req)
        header_keys = {k.lower() for k, _ in new_req.header_items()}
        self.assertNotIn("authorization", header_keys)
        self.assertNotIn("cookie", header_keys)
        self.assertNotIn("proxy-authorization", header_keys)

    def test_unicode_sanitization_nonce_wrapping_and_tail_handoff(self) -> None:
        # [D-011] soft hyphen & variation selectors removed
        cleaned, _, stripped = sanitize_untrusted_text("he\u00adlo\ufe0fworld")
        self.assertEqual(cleaned, "heloworld")
        self.assertGreaterEqual(stripped, 2)

        # [D-012] angle brackets stripped from source_url and invalid nonce replaced with fresh hex nonce
        wrapped, tok = wrap_untrusted_content("body", source_url='https://ex.com/"><b>', nonce="deadbeef12345678")
        self.assertNotIn("<b>", wrapped)
        self.assertEqual(tok, "deadbeef12345678")
        wrapped_bad, tok_bad = wrap_untrusted_content("body", source_url="https://ex.com", nonce="bad nonce!")
        self.assertNotEqual(tok_bad, "bad nonce!")
        self.assertNotIn("bad nonce!", wrapped_bad)
        self.assertEqual(len(tok_bad), 24)

        # [D-013] captcha marker beyond old 16 KiB slice & tail scan on >64 KiB + 429 login wall detection
        mid_html = ("a" * 20_000) + '<div class="g-recaptcha"></div>'
        handoff_mid = detect_human_handoff(
            status_code=200, url="https://example.com", title="", raw_html_or_text=mid_html
        )
        self.assertTrue(handoff_mid.required)
        self.assertEqual(handoff_mid.category, "captcha")

        tail_html = ("a" * 80_000) + '<div class="g-recaptcha"></div>'
        handoff_tail = detect_human_handoff(
            status_code=403, url="https://example.com", title="", raw_html_or_text=tail_html
        )
        self.assertTrue(handoff_tail.required)
        self.assertEqual(handoff_tail.category, "captcha")

        rate_limit_login = detect_human_handoff(
            status_code=429,
            url="https://example.com/login",
            title="Sign in",
            raw_html_or_text="<form><input type='password'>Sign in to continue</form>",
        )
        self.assertTrue(rate_limit_login.required)
        self.assertEqual(rate_limit_login.category, "auth_wall")

    def test_config_parsing_and_symlink_dir_rejection(self) -> None:
        # [D-014][D-015] bool clamping, string "false", and CRLF header neutralization
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.json"
            cfg_path.write_text(
                json.dumps(
                    {
                        "max_concurrent_tabs": True,
                        "http_timeout_sec": -50,
                        "searxng_auto_start": "false",
                        "default_lang": "en-US\r\nX-Injected: 1",
                        "user_agent": "Agent\x00Bad\nHeader",
                    }
                ),
                encoding="utf-8",
            )
            cfg = PluginConfig.load(cfg_path)
            self.assertEqual(cfg.max_concurrent_tabs, 2)  # bool rejected -> default 2
            self.assertGreaterEqual(cfg.http_timeout_sec, 3)
            self.assertFalse(cfg.searxng_auto_start)
            self.assertNotIn("\r", cfg.default_lang)
            self.assertNotIn("\n", cfg.default_lang)
            self.assertNotIn("\x00", cfg.user_agent)

            # [D-016] symlink refusal in ensure_secure_dirs
            real_target = Path(tmp) / "real_target"
            real_target.mkdir()
            home_dir = Path(tmp) / "home"
            home_dir.mkdir()
            (home_dir / "data").symlink_to(real_target)
            with mock.patch.dict(os.environ, {"MUSE_BROWSER_PLUGIN_HOME": str(home_dir)}):
                with self.assertRaises(OSError):
                    cfg.ensure_secure_dirs()


class Cycle1ResilienceTelemetryCacheExtractorTests(unittest.TestCase):
    def test_circuit_breaker_no_resource_warning_and_backoff_bounds(self) -> None:
        # [D-017][D-018][D-019] deterministic SQLite close & non-negative backoff
        with tempfile.TemporaryDirectory() as tmp:
            cb = DomainCircuitBreaker(Path(tmp) / "cb.sqlite3", failure_threshold=2, cooldown_sec=60)
            cb.check("")  # empty domain safe no-op
            cb.record_failure("example.com")
            status = cb.record_failure("example.com")
            self.assertTrue(status.is_open)
            self.assertEqual([s.domain for s in cb.list_open()], ["example.com"])

        attempts = {"n": 0}
        sleeps: list[float] = []

        def flaky() -> str:
            attempts["n"] += 1
            if attempts["n"] < 2:
                raise RuntimeError("transient")
            return "ok"

        res = retry_with_backoff(
            flaky,
            is_retryable=lambda e: isinstance(e, RuntimeError),
            max_attempts=2,
            base_delay_sec=-5.0,
            max_delay_sec=float("nan"),
            sleeper=sleeps.append,
        )
        self.assertEqual(res, "ok")
        self.assertTrue(all(s >= 0.0 for s in sleeps))

    def test_telemetry_recursive_scrub_and_symlink_refusal(self) -> None:
        # [D-020][D-021][D-022][D-023]
        scrubbed = _scrub_fields(
            {
                "items": ["https://alice:hunter2@api.example.com/v1?api_key=XYZ&q=ok"],
                "nested": [{"token": "secret-val", "safe": 123}],
            },
            redact_queries=False,
        )
        dumped = json.dumps(scrubbed)
        self.assertNotIn("hunter2", dumped)
        self.assertNotIn("XYZ", dumped)
        self.assertNotIn("secret-val", dumped)

        with tempfile.TemporaryDirectory() as tmp:
            victim = Path(tmp) / "victim.txt"
            victim.write_text("original", encoding="utf-8")
            log_link = Path(tmp) / "events.jsonl"
            log_link.symlink_to(victim)
            logger = TelemetryLogger(log_link)
            logger.log("evt", obj=object())  # must not overwrite symlink target or raise
            self.assertEqual(victim.read_text(encoding="utf-8"), "original")

    def test_cache_eviction_corrupt_json_and_search_offsets(self) -> None:
        # [D-024]..[D-029]
        with tempfile.TemporaryDirectory() as tmp:
            store = PageCacheStore(Path(tmp) / "cache.sqlite3", max_cache_mb=16, max_tabs=2)
            store._max_bytes = 900_000
            big_doc1 = ExtractedDocument(
                title="P1",
                markdown="First paragraph.\n\n" + ("A" * 600_000),
                outline=[{"level": 1, "text": "H" * 200} for _ in range(20)],
                links=[{"text": f"L{i}", "href": f"https://example.com/{i}"} for i in range(5)],
                tables=[],
                code_blocks=[],
                injection_warnings=[],
                hidden_nodes_stripped=0,
                unicode_chars_stripped=0,
            )
            p1 = store.put_page(url="https://example.com/1", fetch_tier="http", status_code=200, doc=big_doc1)
            store.open_tab(p1)

            big_doc2 = ExtractedDocument(
                title="P2",
                markdown="Alpha one.\n\nAlpha one.\n\n" + ("B" * 600_000),
                outline=[{"level": 1, "text": "X" * 300} for _ in range(20)],
                links=[{"text": "A", "href": "https://example.com/a"}],
                tables=[],
                code_blocks=[],
                injection_warnings=[],
                hidden_nodes_stripped=0,
                unicode_chars_stripped=0,
            )
            p2 = store.put_page(url="https://example.com/2", fetch_tier="http", status_code=200, doc=big_doc2)
            # Newly inserted p2 must survive LRU eviction, and orphaned tab for evicted p1 must be cleaned
            self.assertIsNotNone(store.get_page(p2.page_id))
            self.assertIsNone(store.get_page(p1.page_id))
            self.assertEqual(store.list_tabs(), [])

            page = store.get_page(p2.page_id)
            assert page is not None
            # Bounded JSON item slicing for outline
            outline_slice = slice_page_lossless(page, view="outline", cursor=0, max_chars=500)
            self.assertTrue(outline_slice["has_more"])
            inner_lines = outline_slice["content"].splitlines()[1:-1]
            inner_body = "\n".join(inner_lines)
            self.assertLessEqual(len(inner_body), 500)
            json.loads(inner_body)  # must remain valid JSON!

            # Normalized cursor for negative values in links view
            links_slice = slice_page_lossless(page, view="links", cursor=-10, max_chars=2000)
            self.assertEqual(links_slice["cursor"], 0)

            # Distinct paragraph offsets even when duplicate paragraphs exist
            search_res = search_in_page(page, "Alpha one", max_matches=10)
            self.assertTrue(search_res["ok"])
            self.assertEqual(len(search_res["matches"]), 2)
            cursors = sorted(m["cursor"] for m in search_res["matches"])
            self.assertGreater(cursors[1], cursors[0])

            # Empty / overly long regex rejected cleanly
            empty_res = search_in_page(page, "", is_regex=True)
            self.assertFalse(empty_res["ok"])
            self.assertEqual(empty_res["error"], "EMPTY_REGEX_PATTERN")
            long_res = search_in_page(page, "a" * 600, is_regex=True)
            self.assertFalse(long_res["ok"])
            self.assertTrue(long_res["error"].startswith("REGEX_TOO_LONG:"))

    def test_extractor_hidden_dom_stack_css_comments_links_and_fences(self) -> None:
        # [D-030]..[D-034]
        html = """
        <html><head><title>T</title></head><body>
          <div style="/*x*/display:none!important">
            <span>Hidden1</span>
            <p>Unclosed hidden
          </div>
          <p>VisibleAfterHidden</p>
          <p style="visibility: collapse">HiddenCollapse</p>
          <a href="JAVASCRIPT:alert(1)">BadLink</a>
          <a href="https://example.com/a(b)">Good[Link]</a>
          <pre>```python\nprint(1)\n```</pre>
        </body></html>
        """
        doc = extract_html(html, base_url="https://example.com")
        self.assertIn("VisibleAfterHidden", doc.markdown)
        self.assertNotIn("Hidden1", doc.markdown)
        self.assertNotIn("HiddenCollapse", doc.markdown)
        self.assertNotIn("JAVASCRIPT:", doc.markdown)
        self.assertEqual(len(doc.links), 1)
        self.assertIn("````", doc.markdown)  # dynamic 4-backtick fence wraps inner ```


class Cycle1BrowserEngineSearchAndBuilderTests(unittest.TestCase):
    def test_browser_engine_decompression_bomb_charset_and_404_auto(self) -> None:
        # [D-036] gzip decompression bomb capped strictly at max_bytes (no OOM!)
        bomb = gzip.compress(b"A" * 50_000)
        out = _decompress_body(bomb, "gzip", max_bytes=1024)
        self.assertLessEqual(len(out), 1024)

        # [D-038] charset respected
        sjis = "テスト".encode("shift_jis")
        self.assertEqual(_decode_response_text(sjis, "text/html; charset=shift_jis"), "テスト")

        # [D-042] symlink output artifact rejected
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "target.png"
            target.write_bytes(b"x")
            link = Path(tmp) / "shot.png"
            link.symlink_to(target)
            with self.assertRaises(ValueError):
                _validate_output_artifact_path(str(link))

        # [D-039] HTTP 404 in auto mode must NOT raise AssertionError
        class NotFoundHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                body = b"<html><body><h1>Missing Page</h1></body></html>"
                self.send_response(404)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, fmt: str, *args: object) -> None:
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), NotFoundHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                with mock.patch.dict(os.environ, {"MUSE_BROWSER_PLUGIN_HOME": tmp}):
                    cfg = PluginConfig(browser_mode="auto")
                    cfg.ensure_secure_dirs()
                    cache = PageCacheStore(cfg.cache_db_path)
                    cb = DomainCircuitBreaker(cfg.data_dir / "cb.sqlite3")
                    telemetry = TelemetryLogger(cfg.log_path)
                    engine = HybridBrowserEngine(cfg, cache, cb, telemetry)
                    res = engine.open_url(
                        f"http://127.0.0.1:{server.server_port}/missing",
                        mode="auto",
                        allow_local_host=True,
                    )
                    self.assertEqual(res["status_code"], 404)
                    self.assertFalse(res["ok"])
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_search_engine_canonicalize_rrf_arxiv_xxe_ddg_and_secret_scrub(self) -> None:
        # [D-045] default port stripping & per-engine dedup
        self.assertEqual(canonicalize_url("https://Example.COM:443/a?utm_source=x"), "https://example.com/a")
        self.assertEqual(canonicalize_url("http://example.com:80/a"), "http://example.com/a")
        fused = rrf_fuse(
            {
                "eng1": [
                    SearchHit(title="A", url="https://example.com/p", snippet="s", engine="eng1", rank=1),
                    SearchHit(title="A dup", url="https://example.com:443/p", snippet="s", engine="eng1", rank=2),
                    SearchHit(title="Bad", url="JAVASCRIPT:alert(1)", snippet="x", engine="eng1", rank=3),
                ]
            }
        )
        self.assertEqual(len(fused), 1)
        self.assertEqual(fused[0].engines, ["eng1"])

        # [D-046] arXiv XML DTD/ENTITY rejected
        with self.assertRaises(ValueError):
            query_arxiv("test", timeout=2.0, fetcher=lambda url, timeout: (200, "<!DOCTYPE x><feed/>"))

        # [D-047] DDG HTML parser linear extraction
        parser = _DuckDuckGoHTMLParser()
        parser.feed(
            '<a class="result__a" href="https://example.com/1">Title 1</a><a class="result__snippet">Snip 1</a>'
        )
        parser.close()
        self.assertEqual(len(parser.results), 1)
        href, title, snippet = parser.results[0]
        self.assertEqual(href, "https://example.com/1")
        self.assertEqual(title, "Title 1")
        self.assertEqual(snippet, "Snip 1")

        # [D-049] BYOK secret scrubbing in engine error strings
        scrubbed = _scrub_engine_error("HTTP 401 token=SECRET_API_KEY_12345", ("SECRET_API_KEY_12345",))
        self.assertNotIn("SECRET_API_KEY_12345", scrubbed)

    def test_manifest_symlink_duplicate_and_gen_manifest_atomic(self) -> None:
        # [D-050][D-055]
        with tempfile.TemporaryDirectory() as tmp:
            payload = Path(tmp) / "payload"
            payload.mkdir()
            (payload / "a.py").write_text("x = 1\n", encoding="utf-8")
            text = gen_manifest.compute_manifest_text(payload)
            (payload / "MANIFEST.sha256").write_text(text, encoding="utf-8")
            res = verify_manifest_sha256(payload)
            self.assertTrue(res["verified"], res)

            # Duplicate entry in manifest must fail
            manifest = payload / "MANIFEST.sha256"
            line = manifest.read_text(encoding="utf-8").strip()
            manifest.write_text(f"{line}\n{line}\n", encoding="utf-8")
            res_dup = verify_manifest_sha256(payload)
            self.assertFalse(res_dup["verified"])
            self.assertTrue(any("duplicate" in e.lower() for e in res_dup["mismatches"]))

            # Symlink payload dir rejected by gen_manifest
            sym_payload = Path(tmp) / "sym_payload"
            sym_payload.symlink_to(payload)
            with self.assertRaises(ValueError):
                gen_manifest.compute_manifest_text(sym_payload)

    def test_install_sh_special_path_quoting(self) -> None:
        # [D-052][D-053][D-054] install.sh handles spaces & quote chars without code injection
        install_sh = PAYLOAD_DIR / "install.sh"
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "dir with 'quote' and space"
            env = os.environ.copy()
            env["HOME"] = tmp
            env["MUSE_BROWSER_PLUGIN_HOME"] = str(dest)
            proc = subprocess.run(
                [
                    "bash",
                    str(install_sh),
                    "--install-dir",
                    str(dest),
                    "--no-external",
                ],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            launcher = Path(tmp) / ".local" / "bin" / "muse-browse"
            self.assertTrue(launcher.is_file())
            doc = subprocess.run(
                [str(launcher), "doctor", "--json"],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(doc.returncode, 0, doc.stderr)
            parsed = json.loads(doc.stdout)
            self.assertTrue(parsed["ok"])

    def test_harun_call_builder_hardening(self) -> None:
        # [D-097][D-098][D-099][D-100]
        with tempfile.TemporaryDirectory() as tmp:
            wav_path = Path(tmp) / "out.wav"
            with self.assertRaises(ValueError):
                harun_call_builder._write_pcm_wav(wav_path, [0.0, 0.5], [0.0], 24000)

            harun_call_builder._write_pcm_wav(wav_path, [float("nan"), float("inf"), -0.5, 0.5], None, 24000)
            with wave.open(str(wav_path), "rb") as wf:
                self.assertEqual(wf.getnframes(), 4)

            # Invalid clip_id traversal rejected
            with self.assertRaises(ValueError):
                harun_call_builder._validate_clip_id("../evil")
            with self.assertRaises(ValueError):
                harun_call_builder._validate_clip_id("sub/clip")

            # Atomic writer refuses symlinks
            real = Path(tmp) / "real.bin"
            real.write_bytes(b"orig")
            link = Path(tmp) / "link.bin"
            link.symlink_to(real)
            with self.assertRaises(ValueError):
                harun_call_builder._write_bytes_atomic(link, b"new")
            self.assertEqual(real.read_bytes(), b"orig")

            # Atomic writer writes cleanly
            out_file = Path(tmp) / "gen.bin"
            harun_call_builder._write_bytes_atomic(out_file, b"hello")
            self.assertEqual(out_file.read_bytes(), b"hello")

        # VoxelCanvas bytepack roundtrip & reversed box coordinates & uint8 clamping
        canvas = harun_call_builder.VoxelCanvas()
        canvas.box(2, 2, 2, 0, 0, 0, (300, -10, 128), metal=300, part=0)
        self.assertGreater(len(canvas.voxels), 0)
        sample_cell = next(iter(canvas.voxels.values()))
        self.assertEqual(sample_cell[0:4], (255, 0, 128, 255))
        raw = b"harun-call-bytepack-test-payload"
        png = harun_call_builder.encode_png_rgb_bytepack(raw)
        self.assertEqual(harun_call_builder.decode_png_rgb_bytepack(png), raw)


if __name__ == "__main__":
    unittest.main(verbosity=2)
