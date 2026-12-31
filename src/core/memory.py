"""SQLite + FTS5 local memory and controlled knowledge base."""

from __future__ import annotations

import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal, Optional

from pydantic import BaseModel, Field

_FTS_TOKEN_RE = re.compile(r"[A-Za-z0-9_çğıöşüÇĞİÖŞÜ]+")


class MemoryEntry(BaseModel):
    """Structured record stored in the local security knowledge base."""

    id: Optional[int] = None
    category: Literal["finding", "remediation", "note", "report_summary", "methodology"]
    target: str
    rule_id: Optional[str] = None
    content: str
    source: str
    trust_score: float = Field(default=0.8, ge=0.0, le=1.0)
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class KnowledgeBase:
    """SQLite + FTS5 backed local knowledge base with deduplication and trust filtering."""

    def __init__(self, db_path: str | Path = "logs/memory.db") -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._fts_enabled = False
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
                    CREATE TABLE IF NOT EXISTS memory_entries (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        category TEXT NOT NULL,
                        target TEXT NOT NULL,
                        rule_id TEXT,
                        content TEXT NOT NULL,
                        source TEXT NOT NULL,
                        trust_score REAL NOT NULL,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_memory_target_rule_cat
                    ON memory_entries (target, rule_id, category)
                    """
                )
                try:
                    conn.execute(
                        """
                        CREATE VIRTUAL TABLE IF NOT EXISTS memory_entries_fts
                        USING fts5(
                            entry_id UNINDEXED,
                            target,
                            rule_id,
                            content,
                            source
                        )
                        """
                    )
                    self._fts_enabled = True
                except sqlite3.OperationalError:
                    self._fts_enabled = False
        finally:
            conn.close()

    @staticmethod
    def _row_to_entry(row: sqlite3.Row) -> MemoryEntry:
        return MemoryEntry(
            id=row["id"],
            category=row["category"],
            target=row["target"],
            rule_id=row["rule_id"],
            content=row["content"],
            source=row["source"],
            trust_score=float(row["trust_score"]),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def add_entry(self, entry: MemoryEntry) -> int:
        """Insert a new memory entry, or update in-place if target+rule_id+category already exists."""
        now_utc = datetime.now(timezone.utc).isoformat()
        conn = self._connect()
        try:
            with conn:
                if entry.rule_id is None:
                    existing = conn.execute(
                        """
                        SELECT id FROM memory_entries
                        WHERE target = ? AND rule_id IS NULL AND category = ?
                        LIMIT 1
                        """,
                        (entry.target, entry.category),
                    ).fetchone()
                else:
                    existing = conn.execute(
                        """
                        SELECT id FROM memory_entries
                        WHERE target = ? AND rule_id = ? AND category = ?
                        LIMIT 1
                        """,
                        (entry.target, entry.rule_id, entry.category),
                    ).fetchone()

                if existing is not None:
                    entry_id = int(existing["id"])
                    conn.execute(
                        """
                        UPDATE memory_entries
                        SET content = ?, source = ?, trust_score = ?, updated_at = ?
                        WHERE id = ?
                        """,
                        (
                            entry.content,
                            entry.source,
                            float(entry.trust_score),
                            now_utc,
                            entry_id,
                        ),
                    )
                    if self._fts_enabled:
                        conn.execute(
                            "DELETE FROM memory_entries_fts WHERE entry_id = ?",
                            (entry_id,),
                        )
                        conn.execute(
                            """
                            INSERT INTO memory_entries_fts (entry_id, target, rule_id, content, source)
                            VALUES (?, ?, ?, ?, ?)
                            """,
                            (
                                entry_id,
                                entry.target,
                                entry.rule_id or "",
                                entry.content,
                                entry.source,
                            ),
                        )
                    return entry_id

                created_ts = entry.created_at or now_utc
                updated_ts = entry.updated_at or now_utc
                cursor = conn.execute(
                    """
                    INSERT INTO memory_entries (
                        category, target, rule_id, content, source,
                        trust_score, created_at, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        entry.category,
                        entry.target,
                        entry.rule_id,
                        entry.content,
                        entry.source,
                        float(entry.trust_score),
                        created_ts,
                        updated_ts,
                    ),
                )
                entry_id = int(cursor.lastrowid)

                if self._fts_enabled:
                    conn.execute(
                        """
                        INSERT INTO memory_entries_fts (entry_id, target, rule_id, content, source)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (
                            entry_id,
                            entry.target,
                            entry.rule_id or "",
                            entry.content,
                            entry.source,
                        ),
                    )
                return entry_id
        finally:
            conn.close()

    @staticmethod
    def _build_fts_query(query: str) -> str:
        tokens = _FTS_TOKEN_RE.findall(query)
        if not tokens:
            return ""
        return " AND ".join(f'"{token}"*' for token in tokens)

    def search(
        self,
        query: str,
        limit: int = 5,
        min_trust: float = 0.5,
    ) -> list[MemoryEntry]:
        """Search stored knowledge using FTS5 (with safe LIKE fallback) filtered by min_trust."""
        cleaned = query.strip()
        if not cleaned:
            return []

        conn = self._connect()
        try:
            rows: list[sqlite3.Row] = []

            if self._fts_enabled:
                fts_expr = self._build_fts_query(cleaned)
                if fts_expr:
                    try:
                        rows = conn.execute(
                            """
                            SELECT m.*
                            FROM memory_entries_fts AS f
                            JOIN memory_entries AS m ON m.id = CAST(f.entry_id AS INTEGER)
                            WHERE memory_entries_fts MATCH ?
                              AND m.trust_score >= ?
                            ORDER BY m.trust_score DESC, bm25(memory_entries_fts), m.updated_at DESC
                            LIMIT ?
                            """,
                            (fts_expr, float(min_trust), int(limit)),
                        ).fetchall()
                    except sqlite3.OperationalError:
                        rows = []

            if not rows:
                like_pattern = f"%{cleaned}%"
                rows = conn.execute(
                    """
                    SELECT *
                    FROM memory_entries
                    WHERE trust_score >= ?
                      AND (
                          target LIKE ?
                          OR COALESCE(rule_id, '') LIKE ?
                          OR content LIKE ?
                          OR source LIKE ?
                          OR category LIKE ?
                      )
                    ORDER BY trust_score DESC, updated_at DESC, id DESC
                    LIMIT ?
                    """,
                    (
                        float(min_trust),
                        like_pattern,
                        like_pattern,
                        like_pattern,
                        like_pattern,
                        like_pattern,
                        int(limit),
                    ),
                ).fetchall()

            return [self._row_to_entry(row) for row in rows]
        finally:
            conn.close()

    def get_target_history(self, target: str, limit: int = 10) -> list[MemoryEntry]:
        """Return previous memory records for a specific target ordered from newest to oldest."""
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT *
                FROM memory_entries
                WHERE target = ?
                ORDER BY updated_at DESC, id DESC
                LIMIT ?
                """,
                (target, int(limit)),
            ).fetchall()
            return [self._row_to_entry(row) for row in rows]
        finally:
            conn.close()

    def count_entries(self) -> int:
        """Return total number of stored entries in the knowledge base."""
        conn = self._connect()
        try:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM memory_entries").fetchone()
            return int(row["cnt"]) if row is not None else 0
        finally:
            conn.close()

    def list_recent(self, limit: int = 20, min_trust: float = 0.0) -> list[MemoryEntry]:
        """List recent knowledge base entries filtered by minimum trust score."""
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT *
                FROM memory_entries
                WHERE trust_score >= ?
                ORDER BY updated_at DESC, id DESC
                LIMIT ?
                """,
                (float(min_trust), int(limit)),
            ).fetchall()
            return [self._row_to_entry(row) for row in rows]
        finally:
            conn.close()
