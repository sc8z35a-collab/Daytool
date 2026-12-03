"""Command-line interface (`muse-browse`) for Meta Muse Secure VM (Q11:A, Q12:A, Q18:A)."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import shutil
import stat
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .browser_engine import HybridBrowserEngine, detect_chromium_binary, is_playwright_available
from .cache import PageCacheStore, search_in_page, slice_page_lossless
from .config import BUDGET_PRESETS, PluginConfig
from .resilience import DomainCircuitBreaker
from .search_engine import MetaSearchOrchestrator
from .security import detect_muse_environment
from .telemetry import TelemetryLogger

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_MAX_MANIFEST_BYTES = 1024 * 1024
_MAX_STEPS_JSON_CHARS = 65_536


def verify_manifest_sha256(install_root: Path) -> dict[str, Any]:
    """Verify every payload file against MANIFEST.sha256 (Q5:A fail-closed integrity)."""
    if install_root.is_symlink():
        return {"verified": False, "error": f"SYMLINK_ROOT:{install_root}", "checked": 0, "mismatches": ["symlink_root"]}
    manifest_path = install_root / "MANIFEST.sha256"
    if not manifest_path.is_file() or manifest_path.is_symlink():
        return {"verified": False, "error": f"MANIFEST_MISSING:{manifest_path}", "checked": 0, "mismatches": ["manifest_missing"]}
    try:
        open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(manifest_path), open_flags)
        with os.fdopen(fd, "rb") as fh:
            manifest_bytes = fh.read(_MAX_MANIFEST_BYTES + 1)
        if len(manifest_bytes) > _MAX_MANIFEST_BYTES:
            return {"verified": False, "error": "MANIFEST_TOO_LARGE", "checked": 0, "mismatches": ["manifest_too_large"]}
        manifest_text = manifest_bytes.decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return {"verified": False, "error": f"MANIFEST_READ_ERROR:{exc}", "checked": 0, "mismatches": ["manifest_unreadable"]}

    root_resolved = install_root.resolve()
    mismatches: list[str] = []
    seen_rels: set[str] = set()
    checked = 0
    for raw_line in manifest_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            mismatches.append(f"malformed:{line}")
            continue
        expected_sha, rel = parts[0].lower(), parts[1].lstrip("*").strip()
        if not _SHA256_HEX_RE.fullmatch(expected_sha):
            mismatches.append(f"invalid_sha256:{rel}")
            continue
        if not rel or "\\" in rel or rel.startswith("/") or any(ord(c) < 0x20 or ord(c) == 0x7F for c in rel):
            mismatches.append(f"path_escape:{rel}")
            continue
        rel_parts = Path(rel).parts
        if any(part == ".." for part in rel_parts):
            mismatches.append(f"path_escape:{rel}")
            continue
        # Check every intermediate component & leaf for symlinks (blocks dir-symlink bypass)
        cur = install_root
        has_symlink = False
        for part in rel_parts:
            if part in ("", "."):
                continue
            cur = cur / part
            if cur.is_symlink():
                has_symlink = True
                break
        if has_symlink:
            mismatches.append(f"symlink_forbidden:{rel}")
            continue
        raw_target = install_root / rel
        target = raw_target.resolve()
        try:
            canon_rel = target.relative_to(root_resolved).as_posix()
        except ValueError:
            mismatches.append(f"path_escape:{rel}")
            continue
        if canon_rel in seen_rels:
            mismatches.append(f"duplicate:{rel}")
            continue
        seen_rels.add(canon_rel)
        try:
            st = raw_target.lstat()
        except OSError:
            mismatches.append(f"missing:{rel}")
            continue
        if not stat.S_ISREG(st.st_mode):
            mismatches.append(f"missing:{rel}")
            continue
        actual_sha = hashlib.sha256(target.read_bytes()).hexdigest().lower()
        checked += 1
        if not hmac.compare_digest(actual_sha, expected_sha):
            mismatches.append(f"mismatch:{rel}")

    # Fail closed if any unverified or symlinked Python code file exists inside muse_browser_plugin/
    pkg_dir = install_root / "muse_browser_plugin"
    if pkg_dir.is_symlink():
        mismatches.append("symlink_forbidden:muse_browser_plugin")
    elif pkg_dir.is_dir():
        for walk_root, dirs, files in os.walk(pkg_dir, followlinks=False):
            walk_path = Path(walk_root)
            for d in list(dirs):
                dp = walk_path / d
                if dp.is_symlink():
                    mismatches.append(f"symlink_forbidden:{dp.relative_to(install_root).as_posix()}")
                    dirs.remove(d)
                elif d == "__pycache__":
                    dirs.remove(d)
            for fn in sorted(files):
                if fn.endswith(".pyc"):
                    continue
                fp = walk_path / fn
                rel_posix = fp.relative_to(install_root).as_posix()
                if fp.is_symlink():
                    mismatches.append(f"symlink_forbidden:{rel_posix}")
                    continue
                if fn.endswith(".py") and rel_posix not in seen_rels:
                    mismatches.append(f"unverified_code_file:{rel_posix}")

    return {
        "verified": len(mismatches) == 0 and checked > 0,
        "checked": checked,
        "mismatches": mismatches,
    }


def _profile_status(cfg: PluginConfig) -> dict[str, Any]:
    pdir = cfg.profile_dir
    exists = pdir.is_dir() and not pdir.is_symlink()
    mode_octal = oct(os.stat(pdir).st_mode & 0o777) if exists else "none"
    total_bytes = 0
    file_count = 0
    if exists:
        for root, _, files in os.walk(pdir, followlinks=False):
            for fn in files:
                fp = Path(root) / fn
                if fp.is_symlink():
                    continue
                try:
                    total_bytes += fp.stat().st_size
                    file_count += 1
                except OSError:
                    pass
    return {
        "persistent_profile": cfg.persistent_profile,
        "path": str(pdir),
        "exists": exists,
        "permissions": mode_octal,
        "file_count": file_count,
        "size_bytes": total_bytes,
    }


def _clear_profile(cfg: PluginConfig) -> dict[str, Any]:
    pdir = cfg.profile_dir
    if pdir.is_symlink():
        pdir.unlink(missing_ok=True)
    elif pdir.is_dir():
        shutil.rmtree(pdir, ignore_errors=True)
    cfg.ensure_secure_dirs()
    return {"ok": True, "cleared": True, **_profile_status(cfg)}


def run_doctor(cfg: PluginConfig) -> dict[str, Any]:
    """Comprehensive self-diagnostics for Muse Secure VM compatibility & security posture (Q12:A)."""
    cfg.ensure_secure_dirs()
    env_info = detect_muse_environment()
    install_root = Path(__file__).resolve().parent.parent
    manifest_check = verify_manifest_sha256(install_root)
    pw_ok, pw_py = is_playwright_available(cfg)
    chrome_bin = detect_chromium_binary()
    cb = DomainCircuitBreaker(
        cfg.cache_db_path,
        failure_threshold=cfg.circuit_breaker_threshold,
        cooldown_sec=cfg.circuit_breaker_cooldown_sec,
    )
    cache = PageCacheStore(cfg.cache_db_path, max_cache_mb=cfg.max_cache_mb, max_tabs=cfg.max_concurrent_tabs)
    telemetry = TelemetryLogger(cfg.log_path, redact_queries=cfg.redact_queries_in_logs)
    orch = MetaSearchOrchestrator(cfg, telemetry)
    byok_configured = [
        name
        for name, env_var in (
            ("brave", "MUSE_BRAVE_API_KEY"),
            ("google_cse", "MUSE_GOOGLE_CSE_KEY"),
            ("kagi", "MUSE_KAGI_API_KEY"),
            ("tavily", "MUSE_TAVILY_API_KEY"),
            ("serper", "MUSE_SERPER_API_KEY"),
        )
        if os.environ.get(env_var, "").strip()
    ]
    report = {
        "ok": bool(manifest_check["verified"]),
        "plugin_version": __version__,
        "manifest_integrity": manifest_check,
        "muse_vm": {
            "is_muse_vm": env_info.is_muse_vm,
            "has_hatch_home": env_info.has_hatch_home,
            "cpu_count": env_info.cpu_count,
            "total_ram_mb": env_info.total_ram_mb,
            "available_ram_mb": env_info.available_ram_mb,
            "swap_total_mb": env_info.swap_total_mb,
            "sentinel_proxy_detected": bool(env_info.sentinel_proxy_url),
            "sentinel_ca_bundle_detected": bool(env_info.sentinel_ca_bundle),
            "sentinel_synthetic_dns_mode": env_info.sentinel_synthetic_dns,
        },
        "browser_stack": {
            "bundled_chromium": chrome_bin,
            "playwright_available": pw_ok,
            "playwright_python": pw_py,
            "ram_headroom_ok": env_info.available_ram_mb == 0
            or env_info.available_ram_mb >= cfg.min_available_ram_mb_for_browser,
            "profile": _profile_status(cfg),
        },
        "search_stack": {
            "mode": cfg.search_mode,
            "searxng": orch.searxng.status(),
            "builtin_engines": ["duckduckgo", "wikipedia", "github", "hackernews", "arxiv"],
            "byok_configured": byok_configured,
        },
        "cache": cache.stats(),
        "open_circuit_breakers": [
            {"domain": c.domain, "failures": c.consecutive_failures, "opened_until": c.opened_until}
            for c in cb.list_open()
        ],
        "config": cfg.to_dict(),
    }
    telemetry.log("doctor", manifest_ok=manifest_check["verified"], available_ram_mb=env_info.available_ram_mb)
    return report


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="muse-browse",
        description="MUSE Browser plugin — Real metasearch & hybrid Chromium CLI for Meta Muse Secure VM",
    )
    p.add_argument("--config", type=Path, default=None, help="Optional path to config.json")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp_search = sub.add_parser("search", help="Run multi-engine RRF metasearch")
    sp_search.add_argument("query")
    sp_search.add_argument("--category", default="general", choices=["general", "news", "it", "science", "images", "files"])
    sp_search.add_argument("--lang", default=None)
    sp_search.add_argument("--time", dest="time_range", default="", choices=["", "day", "week", "month", "year"])
    sp_search.add_argument("--page", type=int, default=1)
    sp_search.add_argument("--limit", type=int, default=10)
    sp_search.add_argument("--engines", default=None, choices=["auto", "searxng", "builtin", "byok"])

    sp_open = sub.add_parser("open", help="Open URL via hybrid HTTP -> Chromium pipeline")
    sp_open.add_argument("url")
    sp_open.add_argument("--mode", default=None, choices=["auto", "http", "browser"])
    sp_open.add_argument("--budget", default=None, choices=sorted(BUDGET_PRESETS.keys()))
    sp_open.add_argument("--max-chars", type=int, default=None)
    sp_open.add_argument("--cursor", type=int, default=0)
    sp_open.add_argument("--full-dom", action="store_true")
    sp_open.add_argument("--allow-local-host", action="store_true", help="Explicit opt-in for 127.0.0.1/localhost dev server")

    sp_read = sub.add_parser("read", help="Read cached page slice, outline, links, tables, or code")
    sp_read.add_argument("page_id")
    sp_read.add_argument("--cursor", type=int, default=0)
    sp_read.add_argument("--section", type=int, default=None)
    sp_read.add_argument("--budget", default="standard", choices=sorted(BUDGET_PRESETS.keys()))
    sp_read.add_argument("--max-chars", type=int, default=None)
    sp_read.add_argument("--view", default="text", choices=["text", "outline", "links", "tables", "code"])

    sp_find = sub.add_parser("find", help="Search inside a cached page (BM25 keyword or regex)")
    sp_find.add_argument("page_id")
    sp_find.add_argument("pattern")
    sp_find.add_argument("--regex", action="store_true")
    sp_find.add_argument("--context", type=int, default=1)

    sp_act = sub.add_parser("act", help="Run safe interactive Chromium steps (stops at CAPTCHA/auth)")
    sp_act.add_argument("url")
    sp_act.add_argument("--steps-json", default="[]")
    sp_act.add_argument("--screenshot", default=None)
    sp_act.add_argument("--pdf", default=None)
    sp_act.add_argument("--budget", default=None, choices=sorted(BUDGET_PRESETS.keys()))
    sp_act.add_argument("--allow-local-host", action="store_true")

    sp_tabs = sub.add_parser("tabs", help="Manage persistent multi-tab session store")
    sp_tabs.add_argument("action", choices=["list", "open", "close", "clear"])
    sp_tabs.add_argument("target", nargs="?", default=None)

    sp_sx = sub.add_parser("searxng", help="Control local user-space SearXNG daemon")
    sp_sx.add_argument("action", choices=["status", "start", "stop"])

    sp_prof = sub.add_parser("profile", help="Inspect or wipe persistent 0700 browser profile (Q4:B)")
    sp_prof.add_argument("action", choices=["status", "clear"])

    sp_doc = sub.add_parser("doctor", help="Run Muse Secure VM & SHA-256 self-diagnostics")
    sp_doc.add_argument("--json", action="store_true", help="Emit JSON output (default)")

    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    cfg = PluginConfig.load(args.config)
    cfg.ensure_secure_dirs()
    telemetry = TelemetryLogger(cfg.log_path, redact_queries=cfg.redact_queries_in_logs)
    cache = PageCacheStore(cfg.cache_db_path, max_cache_mb=cfg.max_cache_mb, max_tabs=cfg.max_concurrent_tabs)
    cb = DomainCircuitBreaker(
        cfg.cache_db_path,
        failure_threshold=cfg.circuit_breaker_threshold,
        cooldown_sec=cfg.circuit_breaker_cooldown_sec,
    )

    out: dict[str, Any]
    if args.cmd == "search":
        orch = MetaSearchOrchestrator(cfg, telemetry)
        out = orch.search(
            args.query,
            category=args.category,
            lang=args.lang,
            time_range=args.time_range,
            page=max(1, min(100, args.page)),
            limit=max(1, min(50, args.limit)),
            engines_mode=args.engines,
        )
    elif args.cmd == "open":
        engine = HybridBrowserEngine(cfg, cache, cb, telemetry)
        out = engine.open_url(
            args.url,
            mode=args.mode,
            budget=args.budget,
            max_chars=args.max_chars,
            cursor=max(0, args.cursor),
            full_dom=args.full_dom,
            allow_local_host=args.allow_local_host,
        )
    elif args.cmd == "read":
        page = cache.get_page(args.page_id)
        if page is None:
            out = {"ok": False, "error": f"PAGE_NOT_FOUND:{args.page_id}"}
        else:
            out = {
                "ok": True,
                **slice_page_lossless(
                    page,
                    cursor=max(0, args.cursor),
                    section=args.section,
                    budget=args.budget,
                    max_chars=args.max_chars,
                    view=args.view,
                ),
            }
    elif args.cmd == "find":
        page = cache.get_page(args.page_id)
        if page is None:
            out = {"ok": False, "error": f"PAGE_NOT_FOUND:{args.page_id}"}
        else:
            out = search_in_page(
                page,
                args.pattern,
                is_regex=args.regex,
                context_paragraphs=max(0, min(10, args.context)),
            )
    elif args.cmd == "act":
        try:
            if len(args.steps_json) > _MAX_STEPS_JSON_CHARS:
                raise ValueError(f"steps-json exceeds {_MAX_STEPS_JSON_CHARS} chars")
            steps = json.loads(args.steps_json)
            if not isinstance(steps, list):
                raise ValueError("steps-json must be a JSON list")
        except (ValueError, RecursionError) as exc:
            out = {"ok": False, "error": f"INVALID_STEPS_JSON:{exc}"}
        else:
            engine = HybridBrowserEngine(cfg, cache, cb, telemetry)
            out = engine.act_on_page(
                args.url,
                steps=steps,
                screenshot_path=args.screenshot,
                pdf_path=args.pdf,
                budget=args.budget,
                allow_local_host=args.allow_local_host,
            )
    elif args.cmd == "tabs":
        if args.action == "list":
            out = {"ok": True, "tabs": cache.list_tabs(), "max_tabs": cfg.max_concurrent_tabs}
        elif args.action == "open":
            if not args.target:
                out = {"ok": False, "error": "URL_REQUIRED"}
            else:
                engine = HybridBrowserEngine(cfg, cache, cb, telemetry)
                out = engine.open_url(args.target)
        elif args.action == "close":
            out = {"ok": True, "closed": cache.close_tab(args.target or "")}
        else:
            out = {"ok": True, "cleared_count": cache.clear_tabs()}
    elif args.cmd == "searxng":
        orch = MetaSearchOrchestrator(cfg, telemetry)
        if args.action == "status":
            out = {"ok": True, **orch.searxng.status()}
        elif args.action == "start":
            out = orch.searxng.start()
        else:
            out = orch.searxng.stop()
    elif args.cmd == "profile":
        if args.action == "status":
            out = {"ok": True, **_profile_status(cfg)}
        else:
            out = _clear_profile(cfg)
    else:
        out = run_doctor(cfg)

    sys.stdout.write(json.dumps(out, ensure_ascii=False, indent=2) + "\n")
    return 0 if out.get("ok", False) else 1
