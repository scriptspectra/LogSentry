"""Durable SQLite outbox and retrying HTTP delivery for monitored collectors."""

import json
import logging
import os
import sqlite3
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

_LOGGER = logging.getLogger(__name__)
_KINDS = {"events", "alerts"}


@dataclass(frozen=True, slots=True)
class DeliverySettings:
    """Collector-side transport settings that do not require API DB secrets."""

    outbox_batch_size: int = 100
    outbox_max_pending: int = 100_000
    delivery_timeout_seconds: float = 5.0
    delivery_retry_max_seconds: int = 300
    heartbeat_interval_seconds: float = 60.0

    def __post_init__(self) -> None:
        if (
            self.outbox_batch_size < 1
            or self.outbox_max_pending < 1
            or self.delivery_retry_max_seconds < 1
            or self.delivery_timeout_seconds <= 0
            or self.heartbeat_interval_seconds <= 0
        ):
            raise ValueError("backend delivery limits and timeout must be positive")

    @classmethod
    def from_env(cls) -> "DeliverySettings":
        """Read only delivery configuration needed by a collector process."""
        try:
            return cls(
                outbox_batch_size=int(os.getenv("LOGSENTRY_OUTBOX_BATCH_SIZE", "100")),
                outbox_max_pending=int(
                    os.getenv("LOGSENTRY_OUTBOX_MAX_PENDING", "100000")
                ),
                delivery_timeout_seconds=float(
                    os.getenv("LOGSENTRY_DELIVERY_TIMEOUT_SECONDS", "5")
                ),
                delivery_retry_max_seconds=int(
                    os.getenv("LOGSENTRY_DELIVERY_RETRY_MAX_SECONDS", "300")
                ),
                heartbeat_interval_seconds=float(
                    os.getenv("LOGSENTRY_HEARTBEAT_INTERVAL_SECONDS", "60")
                ),
            )
        except ValueError as exc:
            raise ValueError("invalid backend delivery environment setting") from exc


class OutboxFullError(RuntimeError):
    """Raised rather than dropping a record when the durable queue is full."""


class DurableOutbox:
    """SQLite-backed FIFO that survives collector process restarts."""

    def __init__(self, path: str | Path, *, max_pending: int = 100_000) -> None:
        self.path = Path(path)
        if max_pending < 1:
            raise ValueError("max_pending must be positive")
        self.max_pending = max_pending
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as connection:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS delivery_outbox (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    kind TEXT NOT NULL CHECK (kind IN ('events', 'alerts')),
                    payload TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    next_attempt_at REAL NOT NULL DEFAULT 0,
                    last_error TEXT,
                    created_at REAL NOT NULL
                )
                """
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS ix_outbox_due "
                "ON delivery_outbox(next_attempt_at, id)"
            )
        os.chmod(self.path, 0o600)

    def enqueue(self, kind: str, payload: dict[str, object]) -> int:
        """Durably append one JSON-compatible event or alert before delivery."""
        if kind not in _KINDS:
            raise ValueError(f"unsupported outbox record kind: {kind}")
        encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=True)
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            pending = connection.execute(
                "SELECT COUNT(*) FROM delivery_outbox"
            ).fetchone()[0]
            if pending >= self.max_pending:
                connection.rollback()
                raise OutboxFullError(
                    f"durable delivery queue is full ({self.max_pending} records)"
                )
            cursor = connection.execute(
                "INSERT INTO delivery_outbox(kind, payload, created_at) "
                "VALUES (?, ?, ?)",
                (kind, encoded, time.time()),
            )
            connection.commit()
            return int(cursor.lastrowid)

    def due_batch(self, limit: int) -> list[tuple[int, str, dict[str, object]]]:
        """Fetch the oldest currently due batch, preserving type and FIFO order."""
        with self._connect() as connection:
            first = connection.execute(
                "SELECT kind FROM delivery_outbox "
                "WHERE next_attempt_at <= ? ORDER BY id LIMIT 1",
                (time.time(),),
            ).fetchone()
            if first is None:
                return []
            rows = connection.execute(
                "SELECT id, kind, payload FROM delivery_outbox "
                "WHERE kind = ? AND next_attempt_at <= ? "
                "ORDER BY id LIMIT ?",
                (first[0], time.time(), limit),
            ).fetchall()
        return [
            (int(record_id), kind, json.loads(payload))
            for record_id, kind, payload in rows
        ]

    def acknowledge(self, ids: list[int]) -> None:
        """Remove only records confirmed by the backend."""
        if not ids:
            return
        placeholders = ",".join("?" for _ in ids)
        with self._connect() as connection:
            connection.execute(
                f"DELETE FROM delivery_outbox WHERE id IN ({placeholders})", ids
            )

    def defer(self, ids: list[int], safe_error: str, delay_seconds: float) -> None:
        """Retain failed records and schedule their next retry."""
        if not ids:
            return
        placeholders = ",".join("?" for _ in ids)
        with self._connect() as connection:
            connection.execute(
                "UPDATE delivery_outbox "
                "SET attempts = attempts + 1, next_attempt_at = ?, last_error = ? "
                f"WHERE id IN ({placeholders})",
                (time.time() + delay_seconds, safe_error, *ids),
            )

    def pending_count(self) -> int:
        """Return the number of records awaiting confirmed delivery."""
        with self._connect() as connection:
            return int(
                connection.execute("SELECT COUNT(*) FROM delivery_outbox").fetchone()[0]
            )

    def _connect(self) -> sqlite3.Connection:
        """Open an independent connection suitable for the worker thread."""
        connection = sqlite3.connect(self.path, timeout=10)
        connection.execute("PRAGMA synchronous=FULL")
        return connection


class DeliveryWorker:
    """Background batch sender that leaves unconfirmed data in the outbox."""

    def __init__(
        self,
        outbox: DurableOutbox,
        *,
        backend_url: str,
        collector_token: str,
        settings: DeliverySettings,
        sender: Callable[[str, str, list[dict[str, object]], str, float], None]
        | None = None,
        heartbeat_sender: Callable[[str, str, float], None] | None = None,
    ) -> None:
        if not backend_url.startswith(("https://", "http://")):
            raise ValueError("backend_url must use http:// or https://")
        if not collector_token:
            raise ValueError(
                "collector token is required when backend delivery is enabled"
            )
        self.outbox = outbox
        self.backend_url = backend_url.rstrip("/")
        self.collector_token = collector_token
        self.settings = settings
        self.sender = sender or _send_batch
        self.heartbeat_sender = heartbeat_sender or _send_heartbeat
        self._stop = threading.Event()
        self._thread = threading.Thread(
            target=self._run, name="logsentry-backend-delivery", daemon=True
        )

    def start(self) -> None:
        """Start retrying previously queued and newly queued records."""
        self._thread.start()

    def stop(self, timeout: float = 6.0) -> None:
        """Stop the worker; pending records remain durable for the next run."""
        self._stop.set()
        self._thread.join(timeout=timeout)

    def _run(self) -> None:
        """Deliver FIFO batches until shutdown, retaining every failed batch."""
        next_heartbeat_at = 0.0
        while not self._stop.is_set():
            now = time.monotonic()
            if now >= next_heartbeat_at:
                try:
                    self.heartbeat_sender(
                        self.backend_url,
                        self.collector_token,
                        self.settings.delivery_timeout_seconds,
                    )
                except Exception as exc:
                    _LOGGER.warning(
                        "collector heartbeat failed: %s",
                        _safe_error(exc),
                    )
                next_heartbeat_at = (
                    time.monotonic() + self.settings.heartbeat_interval_seconds
                )

            batch = self.outbox.due_batch(self.settings.outbox_batch_size)
            if not batch:
                self._stop.wait(
                    min(0.25, max(0.01, next_heartbeat_at - time.monotonic()))
                )
                continue
            ids = [row[0] for row in batch]
            kind = batch[0][1]
            payloads = [row[2] for row in batch]
            try:
                self.sender(
                    self.backend_url,
                    kind,
                    payloads,
                    self.collector_token,
                    self.settings.delivery_timeout_seconds,
                )
            except Exception as exc:
                safe_error, delay = self._retry_details(ids[0], exc)
                self.outbox.defer(ids, safe_error, delay)
                _LOGGER.error(
                    "backend delivery failed for %d %s record(s); "
                    "retained in outbox: %s",
                    len(ids),
                    kind,
                    safe_error,
                )
                self._stop.wait(min(delay, 1.0))
            else:
                self.outbox.acknowledge(ids)

    def _retry_details(self, record_id: int, error: Exception) -> tuple[str, float]:
        """Use capped exponential backoff and avoid persisting response bodies."""
        safe_error = _safe_error(error)
        with self.outbox._connect() as connection:
            row = connection.execute(
                "SELECT attempts FROM delivery_outbox WHERE id = ?", (record_id,)
            ).fetchone()
        attempts = (int(row[0]) + 1) if row else 1
        delay = min(2 ** min(attempts, 16), self.settings.delivery_retry_max_seconds)
        return safe_error, float(delay)


def _send_batch(
    backend_url: str,
    kind: str,
    records: list[dict[str, object]],
    collector_token: str,
    timeout: float,
) -> None:
    """POST one typed batch and require a complete backend receipt."""
    request = Request(
        f"{backend_url}/api/v1/collectors/{kind}/batch",
        data=json.dumps({kind: records}, separators=(",", ":")).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {collector_token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )
    with urlopen(request, timeout=timeout) as response:
        receipt = json.loads(response.read())
    if receipt.get("received") != len(records) or receipt.get(
        "inserted", 0
    ) + receipt.get("duplicates", 0) != len(records):
        raise RuntimeError("backend returned an incomplete ingestion receipt")


def _send_heartbeat(backend_url: str, collector_token: str, timeout: float) -> None:
    """Report a live collector independently of whether it has events to send."""
    request = Request(
        f"{backend_url}/api/v1/collectors/heartbeat",
        data=b"{}",
        headers={
            "Authorization": f"Bearer {collector_token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )
    with urlopen(request, timeout=timeout):
        pass


def _safe_error(error: Exception) -> str:
    """Describe delivery errors without exposing response bodies or credentials."""
    if isinstance(error, HTTPError):
        return f"HTTP status {error.code}"
    if isinstance(error, URLError):
        return "backend connection failed"
    return type(error).__name__
