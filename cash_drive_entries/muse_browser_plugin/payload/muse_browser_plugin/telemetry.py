"""Structured JSONL observability & zero-credential diagnostic logger (Q12:A)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
import urllib.parse
from pathlib import Path
from typing import Any

MAX_LOG_BYTES = 5 * 1024 * 1024  # 5 MiB single-file cap before rotation
_MAX_SCRUB_DEPTH = 16
_SECRET_KEYS = frozenset({"api_key", "apikey", "token", "authorization", "cookie", "password", "secret"})
_URL_SECRET_PARAMS = frozenset(
    {"key", "api_key", "apikey", "token", "access_token", "auth", "secret", "password", "passwd", "sig", "signature"}
)
_EMBEDDED_URL_RE = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]{0,15}://[^\s\"'<>)\]]+")
_BEARER_TOKEN_RE = re.compile(r"(?i)\b((?:Bearer|Bot|Token)\s+)[A-Za-z0-9._~+/=-]{6,}")


def _redact_token(value: str) -> str:
    digest = hashlib.sha256(value.encode("utf-8", errors="ignore")).hexdigest()[:12]
    return f"sha256:{digest}"


def _scrub_single_url(raw_url: str) -> str:
    try:
        parsed = urllib.parse.urlsplit(raw_url)
    except ValueError:
        return raw_url
    if not parsed.scheme:
        return raw_url
    netloc = parsed.netloc
    if "@" in netloc:
        netloc = "[REDACTED_CRED]@" + netloc.rsplit("@", 1)[1]
    query = parsed.query
    if query:
        pairs = urllib.parse.parse_qsl(query, keep_blank_values=True)
        scrubbed_pairs = [
            (k, "[REDACTED]" if (k.lower() in _URL_SECRET_PARAMS or any(sk in k.lower() for sk in _SECRET_KEYS)) else v)
            for k, v in pairs
        ]
        query = urllib.parse.urlencode(scrubbed_pairs)
    return urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path, query, parsed.fragment))


def _scrub_url_credentials(raw_text: str) -> str:
    if not isinstance(raw_text, str):
        return str(raw_text)
    scrubbed = _EMBEDDED_URL_RE.sub(lambda m: _scrub_single_url(m.group(0)), raw_text)
    scrubbed = _BEARER_TOKEN_RE.sub(r"\1[REDACTED_SECRET]", scrubbed)
    return scrubbed


def _scrub_value(value: Any, *, redact_queries: bool, _depth: int = 0) -> Any:
    if _depth >= _MAX_SCRUB_DEPTH:
        return "[TRUNCATED_DEPTH]"
    if isinstance(value, dict):
        return _scrub_fields(value, redact_queries=redact_queries, _depth=_depth + 1)
    if isinstance(value, (list, tuple)):
        return [_scrub_value(item, redact_queries=redact_queries, _depth=_depth + 1) for item in value[:256]]
    if isinstance(value, str):
        return _scrub_url_credentials(value)
    return value


def _scrub_fields(payload: dict[str, Any], *, redact_queries: bool, _depth: int = 0) -> dict[str, Any]:
    if _depth >= _MAX_SCRUB_DEPTH:
        return {"_truncated": True}
    out: dict[str, Any] = {}
    for k, v in payload.items():
        ks = str(k)
        kl = ks.lower()
        if any(sk in kl for sk in _SECRET_KEYS):
            out[ks] = "[REDACTED_SECRET]"
        elif redact_queries and kl in {"query", "url", "final_url", "pattern"} and isinstance(v, str) and v:
            out[ks] = _redact_token(v)
        elif kl in {"url", "final_url"} and isinstance(v, str) and v:
            out[ks] = _scrub_url_credentials(v)
        else:
            out[ks] = _scrub_value(v, redact_queries=redact_queries, _depth=_depth + 1)
    return out


class TelemetryLogger:
    """Append-only structured JSONL logger with automatic size rotation & 0600 permissions."""

    def __init__(self, log_path: Path, *, redact_queries: bool = False) -> None:
        self._path = log_path
        self._redact_queries = redact_queries

    def log(self, event: str, **fields: Any) -> None:
        try:
            if self._path.parent.is_symlink():
                return
            self._path.parent.mkdir(parents=True, exist_ok=True)
            if self._path.is_symlink():
                return
            if self._path.is_file() and self._path.stat().st_size >= MAX_LOG_BYTES:
                rotated = self._path.with_suffix(".jsonl.1")
                if not rotated.is_symlink():
                    try:
                        self._path.replace(rotated)
                    except OSError:
                        pass
            record = {
                "ts": round(time.time(), 3),
                "event": event,
                **_scrub_fields(fields, redact_queries=self._redact_queries),
            }
            line = json.dumps(record, ensure_ascii=False, separators=(",", ":"), default=str) + "\n"
            raw_bytes = line.encode("utf-8", errors="replace")
            flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(str(self._path), flags, 0o600)
            try:
                try:
                    os.fchmod(fd, 0o600)
                except OSError:
                    pass
                view = memoryview(raw_bytes)
                written = 0
                while written < len(raw_bytes):
                    n = os.write(fd, view[written:])
                    if n <= 0:
                        break
                    written += n
            finally:
                os.close(fd)
        except (OSError, TypeError, ValueError, RecursionError):
            pass

    def recent(self, limit: int = 20) -> list[dict[str, Any]]:
        if not self._path.is_file() or self._path.is_symlink():
            return []
        try:
            open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(str(self._path), open_flags)
            with os.fdopen(fd, "rb") as fh:
                try:
                    size = os.fstat(fh.fileno()).st_size
                    if size > MAX_LOG_BYTES:
                        fh.seek(size - MAX_LOG_BYTES)
                except OSError:
                    pass
                raw_text = fh.read(MAX_LOG_BYTES + 1).decode("utf-8", errors="replace")
            lines = raw_text.splitlines()
            out: list[dict[str, Any]] = []
            for raw in lines[-max(1, limit) :]:
                try:
                    parsed = json.loads(raw)
                    if isinstance(parsed, dict):
                        out.append(parsed)
                except ValueError:
                    continue
            return out
        except OSError:
            return []
