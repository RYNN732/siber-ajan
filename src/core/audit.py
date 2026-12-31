"""SQLite-backed audit logger with UTC timestamps."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field


class AuditEvent(BaseModel):
    """Structured representation of an audit log entry."""

    id: int | None = None
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    agent_name: str
    action: str
    target: str
    status: str
    details: str = ""


class AuditLogger:
    """Persists agent actions to a local SQLite database with UTC timestamps."""

    def __init__(self, db_path: str | Path = "logs/audit.db") -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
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
                        details TEXT NOT NULL
                    )
                    """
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

    def log_event(
        self,
        agent_name: str,
        action: str,
        target: str,
        status: str,
        details: Any = "",
    ) -> int:
        """Record a single audit event with a UTC ISO-8601 timestamp."""
        timestamp = datetime.now(timezone.utc).isoformat()
        serialized_details = self._serialize_details(details)

        conn = self._connect()
        try:
            with conn:
                cursor = conn.execute(
                    """
                    INSERT INTO audit_logs (timestamp, agent_name, action, target, status, details)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (timestamp, agent_name, action, target, status, serialized_details),
                )
                return int(cursor.lastrowid)
        finally:
            conn.close()

    def get_events(
        self,
        limit: int = 100,
        target: str | None = None,
        status: str | None = None,
    ) -> list[AuditEvent]:
        """Query recorded audit events ordered from newest to oldest."""
        clauses: list[str] = []
        params: list[Any] = []

        if target is not None:
            clauses.append("target = ?")
            params.append(target)
        if status is not None:
            clauses.append("status = ?")
            params.append(status)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)

        conn = self._connect()
        try:
            rows = conn.execute(
                f"""
                SELECT id, timestamp, agent_name, action, target, status, details
                FROM audit_logs
                {where_sql}
                ORDER BY id DESC
                LIMIT ?
                """,
                params,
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
