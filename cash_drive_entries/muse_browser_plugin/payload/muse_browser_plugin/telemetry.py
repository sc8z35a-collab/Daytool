"""Structured JSONL observability & zero-credential diagnostic logger (Q12:A)."""

from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path
from typing import Any

MAX_LOG_BYTES = 5 * 1024 * 1024  # 5 MiB single-file cap before rotation
_SECRET_KEYS = frozenset({"api_key", "apikey", "token", "authorization", "cookie", "password", "secret"})


def _redact_token(value: str) -> str:
    digest = hashlib.sha256(value.encode("utf-8", errors="ignore")).hexdigest()[:12]
    return f"sha256:{digest}"


def _scrub_fields(payload: dict[str, Any], *, redact_queries: bool) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in payload.items():
        kl = k.lower()
        if any(sk in kl for sk in _SECRET_KEYS):
            out[k] = "[REDACTED_SECRET]"
        elif redact_queries and kl in {"query", "url", "final_url", "pattern"} and isinstance(v, str) and v:
            out[k] = _redact_token(v)
        elif isinstance(v, dict):
            out[k] = _scrub_fields(v, redact_queries=redact_queries)
        else:
            out[k] = v
    return out


class TelemetryLogger:
    """Append-only structured JSONL logger with automatic size rotation & 0600 permissions."""

    def __init__(self, log_path: Path, *, redact_queries: bool = False) -> None:
        self._path = log_path
        self._redact_queries = redact_queries

    def log(self, event: str, **fields: Any) -> None:
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            if self._path.is_file() and self._path.stat().st_size >= MAX_LOG_BYTES:
                rotated = self._path.with_suffix(".jsonl.1")
                try:
                    self._path.replace(rotated)
                except OSError:
                    pass
            record = {
                "ts": round(time.time(), 3),
                "event": event,
                **_scrub_fields(fields, redact_queries=self._redact_queries),
            }
            line = json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
            fd = os.open(str(self._path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.write(fd, line.encode("utf-8"))
            finally:
                os.close(fd)
        except OSError:
            pass

    def recent(self, limit: int = 20) -> list[dict[str, Any]]:
        if not self._path.is_file():
            return []
        try:
            lines = self._path.read_text(encoding="utf-8", errors="replace").splitlines()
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
