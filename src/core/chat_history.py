"""SQLite-backed chat history store for the SecurityAdvisorAgent."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field


class ChatMessage(BaseModel):
    """Single message turn persisted in logs/chat_history.db."""

    id: Optional[int] = None
    session_id: str = "default"
    role: Literal["user", "assistant"]
    message: str
    tool_output: str = ""
    model: str = ""
    total_tokens: int = 0
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class ChatHistoryStore:
    """Persists and queries advisor chat turns in SQLite."""

    def __init__(self, db_path: str | Path = "logs/chat_history.db") -> None:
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
                    CREATE TABLE IF NOT EXISTS chat_history (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        session_id TEXT NOT NULL,
                        role TEXT NOT NULL,
                        message TEXT NOT NULL,
                        tool_output TEXT NOT NULL,
                        model TEXT NOT NULL,
                        total_tokens INTEGER NOT NULL DEFAULT 0,
                        created_at TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_chat_session_id
                    ON chat_history (session_id, id)
                    """
                )
        finally:
            conn.close()

    def add_message(
        self,
        *,
        session_id: str,
        role: Literal["user", "assistant"],
        message: str,
        tool_output: str = "",
        model: str = "",
        total_tokens: int = 0,
    ) -> int:
        """Persist a single user or assistant chat turn."""
        now_utc = datetime.now(timezone.utc).isoformat()
        conn = self._connect()
        try:
            with conn:
                cursor = conn.execute(
                    """
                    INSERT INTO chat_history (
                        session_id, role, message, tool_output, model, total_tokens, created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        session_id,
                        role,
                        message,
                        tool_output,
                        model,
                        int(total_tokens),
                        now_utc,
                    ),
                )
                return int(cursor.lastrowid)
        finally:
            conn.close()

    def get_history(
        self,
        session_id: str | None = None,
        limit: int = 50,
    ) -> list[ChatMessage]:
        """Return chat history messages in chronological order (oldest -> newest)."""
        conn = self._connect()
        try:
            if session_id:
                rows = conn.execute(
                    """
                    SELECT * FROM (
                        SELECT id, session_id, role, message, tool_output, model, total_tokens, created_at
                        FROM chat_history
                        WHERE session_id = ?
                        ORDER BY id DESC
                        LIMIT ?
                    ) sub
                    ORDER BY id ASC
                    """,
                    (session_id, int(limit)),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM (
                        SELECT id, session_id, role, message, tool_output, model, total_tokens, created_at
                        FROM chat_history
                        ORDER BY id DESC
                        LIMIT ?
                    ) sub
                    ORDER BY id ASC
                    """,
                    (int(limit),),
                ).fetchall()
            return [ChatMessage(**dict(row)) for row in rows]
        finally:
            conn.close()

    def list_sessions(self, limit: int = 20) -> list[dict[str, Any]]:
        """Return a summary of recent chat sessions."""
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT session_id, COUNT(*) AS message_count, MAX(created_at) AS last_activity
                FROM chat_history
                GROUP BY session_id
                ORDER BY last_activity DESC
                LIMIT ?
                """,
                (int(limit),),
            ).fetchall()
            return [dict(row) for row in rows]
        finally:
            conn.close()

    def clear_session(self, session_id: str) -> int:
        """Delete all persisted turns for ``session_id`` and return deleted row count."""
        clean_id = (session_id or "").strip()
        if not clean_id:
            return 0
        conn = self._connect()
        try:
            with conn:
                cursor = conn.execute(
                    "DELETE FROM chat_history WHERE session_id = ?",
                    (clean_id,),
                )
                return int(cursor.rowcount)
        finally:
            conn.close()
