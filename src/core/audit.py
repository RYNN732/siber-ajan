"""SQLite-backed tamper-evident audit logger with UTC timestamps and SHA-256 hash chain."""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

GENESIS_HASH = "GENESIS"


class AuditEvent(BaseModel):
    """Structured representation of an audit log entry."""

    id: int | None = None
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    agent_name: str
    action: str
    target: str
    status: str
    details: str = ""
    prev_hash: str = ""
    entry_hash: str = ""


class AuditLogger:
    """Persists agent actions to SQLite with a tamper-evident SHA-256 hash chain."""

    _write_locks: dict[str, threading.Lock] = {}
    _locks_guard = threading.Lock()

    def __init__(self, db_path: str | Path = "logs/audit.db") -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = self._get_lock_for_path(self.db_path)
        self._init_db()

    @classmethod
    def _get_lock_for_path(cls, path: Path) -> threading.Lock:
        key = str(path.resolve())
        with cls._locks_guard:
            lock = cls._write_locks.get(key)
            if lock is None:
                lock = threading.Lock()
                cls._write_locks[key] = lock
            return lock

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                with conn:
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS audit_logs (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            timestamp TEXT NOT NULL,
                            agent_name TEXT NOT NULL,
                            action TEXT NOT NULL,
                            target TEXT NOT NULL,
                            status TEXT NOT NULL,
                            details TEXT NOT NULL,
                            prev_hash TEXT NOT NULL DEFAULT '',
                            entry_hash TEXT NOT NULL DEFAULT ''
                        )
                        """
                    )
                    existing_cols = {
                        str(row["name"]).lower()
                        for row in conn.execute("PRAGMA table_info(audit_logs)").fetchall()
                    }
                    if "prev_hash" not in existing_cols:
                        conn.execute(
                            "ALTER TABLE audit_logs ADD COLUMN prev_hash TEXT NOT NULL DEFAULT ''"
                        )
                    if "entry_hash" not in existing_cols:
                        conn.execute(
                            "ALTER TABLE audit_logs ADD COLUMN entry_hash TEXT NOT NULL DEFAULT ''"
                        )
            finally:
                conn.close()

    @staticmethod
    def _serialize_details(details: Any) -> str:
        if details is None:
            return ""
        if isinstance(details, str):
            return details
        return json.dumps(details, ensure_ascii=False)

    @staticmethod
    def compute_entry_hash(
        *,
        prev_hash: str,
        timestamp: str,
        agent_name: str,
        action: str,
        target: str,
        status: str,
        details: str,
    ) -> str:
        """Compute canonical SHA-256 hash linking an audit record to prev_hash."""
        canonical = json.dumps(
            [prev_hash, timestamp, agent_name, action, target, status, details],
            ensure_ascii=False,
            separators=(",", ":"),
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def log_event(
        self,
        agent_name: str,
        action: str,
        target: str,
        status: str,
        details: Any = "",
    ) -> int:
        """Record a single audit event linked cryptographically to the previous event."""
        timestamp = datetime.now(timezone.utc).isoformat()
        serialized_details = self._serialize_details(details)

        with self._lock:
            conn = self._connect()
            try:
                with conn:
                    last_row = conn.execute(
                        "SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1"
                    ).fetchone()
                    prev_hash = (
                        str(last_row["entry_hash"])
                        if (last_row is not None and last_row["entry_hash"])
                        else GENESIS_HASH
                    )
                    entry_hash = self.compute_entry_hash(
                        prev_hash=prev_hash,
                        timestamp=timestamp,
                        agent_name=agent_name,
                        action=action,
                        target=target,
                        status=status,
                        details=serialized_details,
                    )
                    cursor = conn.execute(
                        """
                        INSERT INTO audit_logs (
                            timestamp, agent_name, action, target, status, details,
                            prev_hash, entry_hash
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            timestamp,
                            agent_name,
                            action,
                            target,
                            status,
                            serialized_details,
                            prev_hash,
                            entry_hash,
                        ),
                    )
                    return int(cursor.lastrowid)
            finally:
                conn.close()

    def verify_chain(self) -> dict[str, Any]:
        """Verify integrity of the entire audit hash chain from first record to last."""
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT id, timestamp, agent_name, action, target, status, details,
                       prev_hash, entry_hash
                FROM audit_logs
                ORDER BY id ASC
                """
            ).fetchall()
        finally:
            conn.close()

        expected_prev = GENESIS_HASH
        checked = 0

        for row in rows:
            checked += 1
            rec_id = int(row["id"])
            stored_prev = str(row["prev_hash"] or "")
            stored_hash = str(row["entry_hash"] or "")

            if not stored_prev or not stored_hash:
                return {
                    "valid": False,
                    "checked_records": checked,
                    "broken_at_id": rec_id,
                }

            if not hmac.compare_digest(stored_prev, expected_prev):
                return {
                    "valid": False,
                    "checked_records": checked,
                    "broken_at_id": rec_id,
                }

            recomputed = self.compute_entry_hash(
                prev_hash=stored_prev,
                timestamp=str(row["timestamp"]),
                agent_name=str(row["agent_name"]),
                action=str(row["action"]),
                target=str(row["target"]),
                status=str(row["status"]),
                details=str(row["details"]),
            )
            if not hmac.compare_digest(stored_hash, recomputed):
                return {
                    "valid": False,
                    "checked_records": checked,
                    "broken_at_id": rec_id,
                }

            expected_prev = stored_hash

        return {
            "valid": True,
            "checked_records": checked,
            "broken_at_id": None,
        }

    def get_events(
        self,
        limit: int = 100,
        target: str | None = None,
        status: str | None = None,
    ) -> list[AuditEvent]:
        """Query recorded audit events ordered from newest to oldest."""
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT id, timestamp, agent_name, action, target, status, details,
                       prev_hash, entry_hash
                FROM audit_logs
                WHERE (? IS NULL OR target = ?)
                  AND (? IS NULL OR status = ?)
                ORDER BY id DESC
                LIMIT ?
                """,
                (target, target, status, status, limit),
            ).fetchall()
            return [AuditEvent(**dict(row)) for row in rows]
        finally:
            conn.close()

    def get_total_tokens_logged(self) -> int:
        """Sum total_tokens across all logged LLM calls (`action = 'llm_chat'`)."""
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT details
                FROM audit_logs
                WHERE action = 'llm_chat' AND status = 'COMPLETED'
                """
            ).fetchall()
            total = 0
            for row in rows:
                raw_details = row["details"]
                if not raw_details:
                    continue
                try:
                    parsed = json.loads(raw_details)
                except (TypeError, json.JSONDecodeError):
                    continue
                if isinstance(parsed, dict):
                    val = parsed.get("total_tokens", 0)
                    if isinstance(val, int) and not isinstance(val, bool):
                        total += val
            return total
        finally:
            conn.close()
