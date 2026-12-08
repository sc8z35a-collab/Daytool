"""Muse Secure VM hardware-aware configuration loader & validator.

Defaults are calibrated to the 2026-12-01 Meta Muse Secure VM baseline:
- 2 vCPUs (AMD EPYC 9D25), 8 GiB RAM with NO swap, 100 GiB persistent `/home/hatch`
- Persistent isolated browser profile (`0700`) under plugin data dir (Q4:B)
- Strict concurrency & memory ceilings to prevent OOM kills (Q10:A)
"""

from __future__ import annotations

import json
import math
import os
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

_MAX_CONFIG_BYTES = 262_144

BUDGET_PRESETS: dict[str, int] = {
    "compact": 4_000,
    "standard": 12_000,
    "deep": 32_000,
}

VALID_SEARCH_MODES = {"auto", "searxng", "builtin", "byok"}
VALID_BROWSER_MODES = {"auto", "http", "browser"}


def default_plugin_home() -> Path:
    env_home = os.environ.get("MUSE_BROWSER_PLUGIN_HOME", "").strip()
    if env_home:
        return Path(env_home).expanduser().resolve()
    hatch_home = Path("/home/hatch/workspace/muse-browser-plugin")
    if Path("/home/hatch").is_dir() and os.access("/home/hatch", os.W_OK):
        return hatch_home
    return (Path.home() / ".muse-browser-plugin").resolve()


@dataclass
class PluginConfig:
    search_mode: str = "auto"
    browser_mode: str = "auto"
    default_budget: str = "standard"
    default_lang: str = "ja-JP"
    max_concurrent_tabs: int = 2
    http_timeout_sec: int = 15
    browser_timeout_sec: int = 30
    max_response_bytes: int = 10 * 1024 * 1024  # 10 MiB hard cap
    max_cache_mb: int = 512
    min_available_ram_mb_for_browser: int = 1024  # 8 GiB no-swap OOM guard
    idle_shutdown_sec: int = 180
    searxng_port: int = 18888
    searxng_auto_start: bool = True
    persistent_profile: bool = True  # Q4:B persistent isolated 0700 profile
    redact_queries_in_logs: bool = False
    block_trackers_and_media: bool = True
    circuit_breaker_threshold: int = 3
    circuit_breaker_cooldown_sec: int = 60
    max_redirects: int = 5
    user_agent: str = (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36"
    )

    @property
    def home_dir(self) -> Path:
        return default_plugin_home()

    @property
    def data_dir(self) -> Path:
        return self.home_dir / "data"

    @property
    def cache_db_path(self) -> Path:
        return self.data_dir / "cache.sqlite3"

    @property
    def profile_dir(self) -> Path:
        return self.data_dir / "browser_profile"

    @property
    def log_path(self) -> Path:
        return self.data_dir / "diagnostics.jsonl"

    @property
    def searxng_base_url(self) -> str:
        return f"http://127.0.0.1:{self.searxng_port}"

    def ensure_secure_dirs(self) -> None:
        self.home_dir.mkdir(parents=True, exist_ok=True)
        for target in (self.data_dir, self.profile_dir):
            if target.is_symlink():
                raise OSError(f"Refusing symlinked secure directory: {target}")
            target.mkdir(mode=0o700, parents=True, exist_ok=True)
            if target.is_symlink():
                raise OSError(f"Refusing symlinked secure directory: {target}")
            try:
                os.chmod(target, 0o700)
            except OSError:
                pass

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def load(cls, path: Path | None = None) -> "PluginConfig":
        cfg_path = path or (default_plugin_home() / "config.json")
        raw: dict[str, Any] = {}
        if cfg_path.is_file() and not cfg_path.is_symlink():
            try:
                open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                fd = os.open(str(cfg_path), open_flags)
                with os.fdopen(fd, "rb") as fh:
                    raw_bytes = fh.read(_MAX_CONFIG_BYTES + 1)
                if len(raw_bytes) <= _MAX_CONFIG_BYTES:
                    loaded = json.loads(raw_bytes.decode("utf-8"))
                    if isinstance(loaded, dict):
                        raw = loaded
            except (OSError, ValueError):
                raw = {}

        search_mode = str(raw.get("search_mode") or "auto").strip().lower()
        if search_mode not in VALID_SEARCH_MODES:
            search_mode = "auto"

        browser_mode = str(raw.get("browser_mode") or "auto").strip().lower()
        if browser_mode not in VALID_BROWSER_MODES:
            browser_mode = "auto"

        default_budget = str(raw.get("default_budget") or "standard").strip().lower()
        if default_budget not in BUDGET_PRESETS:
            default_budget = "standard"

        max_tabs = _clamp_int(raw.get("max_concurrent_tabs"), 2, 1, 3)
        http_timeout = _clamp_int(raw.get("http_timeout_sec"), 15, 3, 45)
        browser_timeout = _clamp_int(raw.get("browser_timeout_sec"), 30, 5, 60)
        max_resp = _clamp_int(raw.get("max_response_bytes"), 10 * 1024 * 1024, 65_536, 25 * 1024 * 1024)
        max_cache_mb = _clamp_int(raw.get("max_cache_mb"), 512, 16, 4096)
        min_ram = _clamp_int(raw.get("min_available_ram_mb_for_browser"), 1024, 256, 4096)
        idle_sec = _clamp_int(raw.get("idle_shutdown_sec"), 180, 30, 1800)
        sx_port = _clamp_int(raw.get("searxng_port"), 18888, 1024, 65535)
        cb_thresh = _clamp_int(raw.get("circuit_breaker_threshold"), 3, 2, 10)
        cb_cool = _clamp_int(raw.get("circuit_breaker_cooldown_sec"), 60, 10, 600)
        max_redir = _clamp_int(raw.get("max_redirects"), 5, 0, 10)

        default_lang = _clean_header_token(raw.get("default_lang"), "ja-JP", max_len=32)
        default_ua = cls.user_agent
        user_agent = _clean_header_token(raw.get("user_agent"), default_ua, max_len=256)

        return cls(
            search_mode=search_mode,
            browser_mode=browser_mode,
            default_budget=default_budget,
            default_lang=default_lang,
            max_concurrent_tabs=max_tabs,
            http_timeout_sec=http_timeout,
            browser_timeout_sec=browser_timeout,
            max_response_bytes=max_resp,
            max_cache_mb=max_cache_mb,
            min_available_ram_mb_for_browser=min_ram,
            idle_shutdown_sec=idle_sec,
            searxng_port=sx_port,
            searxng_auto_start=_parse_bool(raw.get("searxng_auto_start"), True),
            persistent_profile=_parse_bool(raw.get("persistent_profile"), True),
            redact_queries_in_logs=_parse_bool(raw.get("redact_queries_in_logs"), False),
            block_trackers_and_media=_parse_bool(raw.get("block_trackers_and_media"), True),
            circuit_breaker_threshold=cb_thresh,
            circuit_breaker_cooldown_sec=cb_cool,
            max_redirects=max_redir,
            user_agent=user_agent,
        )


def _clamp_int(value: Any, default: int, lo: int, hi: int) -> int:
    if value is None or isinstance(value, bool):
        return max(lo, min(hi, default))
    if isinstance(value, float) and not math.isfinite(value):
        return max(lo, min(hi, default))
    try:
        n = int(value)
    except (TypeError, ValueError, OverflowError):
        return max(lo, min(hi, default))
    return max(lo, min(hi, n))


def _parse_bool(value: Any, default: bool) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        low = value.strip().lower()
        if low in {"true", "1", "yes", "on"}:
            return True
        if low in {"false", "0", "no", "off"}:
            return False
    return default


def _clean_header_token(value: Any, default: str, *, max_len: int) -> str:
    if not isinstance(value, str):
        return default
    cleaned = "".join(ch for ch in value.strip() if 0x20 <= ord(ch) <= 0x7E)
    if not cleaned:
        return default
    return cleaned[:max_len]
