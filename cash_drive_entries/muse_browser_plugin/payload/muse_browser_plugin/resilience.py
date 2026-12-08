"""Resilience, circuit breaker, exponential backoff with jitter, and OOM guard (Q10:A).

Designed for Meta Muse Secure VM's 2 vCPU / 8 GiB RAM (no swap) envelope.
"""

from __future__ import annotations

import contextlib
import math
import os
import random
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterator, TypeVar

from .security import read_meminfo_mb

T = TypeVar("T")


class CircuitOpenError(RuntimeError):
    """Raised when a domain circuit breaker is open."""

    def __init__(self, domain: str, retry_after_sec: float) -> None:
        super().__init__(f"CIRCUIT_OPEN:{domain} (retry after {retry_after_sec:.1f}s)")
        self.domain = domain
        self.retry_after_sec = retry_after_sec


@dataclass(frozen=True)
class CircuitStatus:
    domain: str
    consecutive_failures: int
    opened_until: float
    is_open: bool


class DomainCircuitBreaker:
    """SQLite-persisted per-domain circuit breaker."""

    def __init__(
        self,
        db_path: Path,
        *,
        failure_threshold: int = 3,
        cooldown_sec: int = 60,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._db_path = db_path
        safe_thresh = (
            int(failure_threshold)
            if isinstance(failure_threshold, (int, float))
            and not isinstance(failure_threshold, bool)
            and math.isfinite(failure_threshold)
            else 3
        )
        safe_cooldown = (
            int(cooldown_sec)
            if isinstance(cooldown_sec, (int, float))
            and not isinstance(cooldown_sec, bool)
            and math.isfinite(cooldown_sec)
            else 60
        )
        self._threshold = max(1, safe_thresh)
        self._cooldown_sec = max(5, safe_cooldown)
        self._clock = clock or time.time
        self._init_schema()

    @contextlib.contextmanager
    def _connect(self, *, immediate: bool = False) -> Iterator[sqlite3.Connection]:
        if self._db_path.parent.is_symlink():
            raise OSError(f"Refusing symlinked circuit-breaker directory: {self._db_path.parent}")
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        sidecars = (
            self._db_path,
            Path(f"{self._db_path}-wal"),
            Path(f"{self._db_path}-shm"),
        )
        for p in sidecars:
            if p.is_symlink():
                raise OSError(f"Refusing symlinked circuit-breaker database file: {p}")
        conn = sqlite3.connect(str(self._db_path), timeout=5.0, isolation_level=None if immediate else "")
        try:
            conn.execute("PRAGMA busy_timeout=5000;")
            conn.execute("PRAGMA journal_mode=WAL;")
            for p in sidecars:
                try:
                    if p.exists() and not p.is_symlink():
                        os.chmod(p, 0o600)
                except OSError:
                    pass
            if immediate:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    yield conn
                    conn.execute("COMMIT")
                except Exception:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK")
                    raise
            else:
                with conn:
                    yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS circuit_breakers (
                    domain TEXT PRIMARY KEY,
                    failures INTEGER NOT NULL DEFAULT 0,
                    opened_until REAL NOT NULL DEFAULT 0,
                    updated_at REAL NOT NULL DEFAULT 0
                )
                """
            )

    def check(self, domain: str) -> None:
        now = self._clock()
        dom = domain.lower().strip()
        if not dom:
            return
        with self._connect() as conn:
            row = conn.execute(
                "SELECT failures, opened_until FROM circuit_breakers WHERE domain = ?",
                (dom,),
            ).fetchone()
            if row and float(row[1]) > now:
                raise CircuitOpenError(dom, float(row[1]) - now)

    def record_success(self, domain: str) -> None:
        now = self._clock()
        dom = domain.lower().strip()
        if not dom:
            return
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO circuit_breakers(domain, failures, opened_until, updated_at)
                VALUES (?, 0, 0, ?)
                ON CONFLICT(domain) DO UPDATE SET failures = 0, opened_until = 0, updated_at = excluded.updated_at
                """,
                (dom, now),
            )

    def record_failure(self, domain: str) -> CircuitStatus:
        now = self._clock()
        dom = domain.lower().strip()
        if not dom:
            return CircuitStatus(domain="", consecutive_failures=0, opened_until=0.0, is_open=False)
        with self._connect(immediate=True) as conn:
            row = conn.execute(
                "SELECT failures, opened_until FROM circuit_breakers WHERE domain = ?",
                (dom,),
            ).fetchone()
            failures = (int(row[0]) if row else 0) + 1
            opened_until = (now + self._cooldown_sec) if failures >= self._threshold else 0.0
            conn.execute(
                """
                INSERT INTO circuit_breakers(domain, failures, opened_until, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(domain) DO UPDATE SET
                    failures = excluded.failures,
                    opened_until = excluded.opened_until,
                    updated_at = excluded.updated_at
                """,
                (dom, failures, opened_until, now),
            )
        return CircuitStatus(
            domain=dom,
            consecutive_failures=failures,
            opened_until=opened_until,
            is_open=opened_until > now,
        )

    def list_open(self) -> list[CircuitStatus]:
        now = self._clock()
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT domain, failures, opened_until FROM circuit_breakers WHERE opened_until > ? ORDER BY opened_until DESC",
                (now,),
            ).fetchall()
        return [
            CircuitStatus(
                domain=str(r[0]),
                consecutive_failures=int(r[1]),
                opened_until=float(r[2]),
                is_open=True,
            )
            for r in rows
        ]


def retry_with_backoff(
    fn: Callable[[], T],
    *,
    is_retryable: Callable[[Exception], bool],
    max_attempts: int = 3,
    base_delay_sec: float = 0.5,
    max_delay_sec: float = 4.0,
    sleeper: Callable[[float], None] | None = None,
) -> T:
    """Exponential backoff with full jitter for transient network/5xx errors."""
    sleep = sleeper or time.sleep
    attempts = max(1, int(max_attempts))
    safe_base = base_delay_sec if (math.isfinite(base_delay_sec) and base_delay_sec >= 0.0) else 0.5
    safe_max = max_delay_sec if (math.isfinite(max_delay_sec) and max_delay_sec >= 0.0) else 4.0
    last_exc: Exception | None = None
    for attempt in range(attempts):
        try:
            return fn()
        except Exception as exc:  # noqa: BLE001
            last_exc = exc
            if attempt + 1 >= attempts or not is_retryable(exc):
                raise
            cap = min(safe_max, safe_base * (2 ** min(attempt, 30)))
            delay = max(0.0, cap * random.uniform(0.5, 1.0))
            sleep(delay)
    assert last_exc is not None
    raise last_exc


def has_headroom_for_browser(min_available_ram_mb: int) -> tuple[bool, int]:
    """Check /proc/meminfo MemAvailable before spawning Chromium on no-swap Muse VM."""
    _, avail_mb, _ = read_meminfo_mb()
    if avail_mb <= 0:
        # Non-Linux or unreadable /proc/meminfo: allow conservatively
        return True, avail_mb
    return avail_mb >= min_available_ram_mb, avail_mb
