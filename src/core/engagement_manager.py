"""Persistent SQLite Engagement Manager for organizing pentest engagements and evidence outputs.

All SQL queries are strictly parameterized and all stored text fields pass through
``SecurityGuard.redact_secrets()`` before persistence.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import sqlite3
from typing import Any

from src.core.audit import AuditLogger
from src.core.security_guard import SecurityGuard

VALID_ENGAGEMENT_STATUSES: frozenset[str] = frozenset({"active", "closed"})


class EngagementError(ValueError):
    """Raised when engagement or evidence input fails validation."""


class EngagementManager:
    """SQLite-backed engagement & evidence store with ON DELETE CASCADE and secret redaction."""

    def __init__(
        self,
        db_path: str | Path = "logs/engagements.db",
        *,
        audit_logger: AuditLogger | None = None,
        security_guard: SecurityGuard | None = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.audit_logger = audit_logger
        self.security_guard = security_guard or SecurityGuard()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS engagements (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    target TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'closed')),
                    notes TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS engagement_evidences (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    engagement_id INTEGER NOT NULL,
                    tool TEXT NOT NULL,
                    target TEXT NOT NULL,
                    command TEXT NOT NULL DEFAULT '',
                    output TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (engagement_id) REFERENCES engagements(id) ON DELETE CASCADE
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_engagement_evidences_eng_id
                ON engagement_evidences (engagement_id)
                """
            )
            conn.commit()

    @staticmethod
    def _utc_now() -> str:
        return datetime.now(timezone.utc).isoformat()

    def _redact(self, value: Any) -> str:
        return self.security_guard.redact_secrets(str(value or "").strip())

    def _audit(
        self,
        action: str,
        target: str,
        status: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        if self.audit_logger is not None:
            self.audit_logger.log_event(
                agent_name="engagement_manager",
                action=action,
                target=target,
                status=status,
                details=details or {},
            )

    def list_engagements(self) -> list[dict[str, Any]]:
        """List all engagements along with their evidence counts (newest updated first)."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT
                    e.id,
                    e.name,
                    e.target,
                    e.status,
                    e.notes,
                    e.created_at,
                    e.updated_at,
                    COUNT(ev.id) AS evidence_count
                FROM engagements e
                LEFT JOIN engagement_evidences ev ON ev.engagement_id = e.id
                GROUP BY e.id
                ORDER BY e.updated_at DESC, e.id DESC
                """
            ).fetchall()

        return [
            {
                "id": int(row["id"]),
                "name": str(row["name"]),
                "target": str(row["target"]),
                "status": str(row["status"]),
                "notes": str(row["notes"]),
                "created_at": str(row["created_at"]),
                "updated_at": str(row["updated_at"]),
                "evidence_count": int(row["evidence_count"]),
            }
            for row in rows
        ]

    def create_engagement(
        self,
        *,
        name: str,
        target: str,
        notes: str = "",
        status: str = "active",
    ) -> dict[str, Any]:
        """Create a new persistent engagement after validating and redacting inputs."""
        safe_name = self._redact(name)[:160]
        safe_target = self._redact(target)[:255]
        safe_notes = self._redact(notes)[:4000]
        norm_status = str(status or "active").strip().lower()

        if not safe_name:
            raise EngagementError("Vaka adı boş olamaz.")
        if not safe_target:
            raise EngagementError("Hedef alanı boş olamaz.")
        if norm_status not in VALID_ENGAGEMENT_STATUSES:
            raise EngagementError("Geçersiz vaka durumu. İzin verilen değerler: active, closed.")

        now = self._utc_now()
        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO engagements (name, target, status, notes, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (safe_name, safe_target, norm_status, safe_notes, now, now),
            )
            engagement_id = int(cursor.lastrowid)
            conn.commit()

        self._audit(
            action="engagement_created",
            target=safe_target,
            status="COMPLETED",
            details={"engagement_id": engagement_id, "name": safe_name},
        )
        return {
            "id": engagement_id,
            "name": safe_name,
            "target": safe_target,
            "status": norm_status,
            "notes": safe_notes,
            "created_at": now,
            "updated_at": now,
            "evidence_count": 0,
        }

    def get_engagement(self, engagement_id: int) -> dict[str, Any] | None:
        """Return engagement details and its ordered list of evidences, or None if not found."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT id, name, target, status, notes, created_at, updated_at
                FROM engagements
                WHERE id = ?
                """,
                (int(engagement_id),),
            ).fetchone()
            if row is None:
                return None

            ev_rows = conn.execute(
                """
                SELECT id, engagement_id, tool, target, command, output, created_at
                FROM engagement_evidences
                WHERE engagement_id = ?
                ORDER BY id ASC
                """,
                (int(engagement_id),),
            ).fetchall()

        evidences = [
            {
                "id": int(ev["id"]),
                "engagement_id": int(ev["engagement_id"]),
                "tool": str(ev["tool"]),
                "target": str(ev["target"]),
                "command": str(ev["command"]),
                "output": str(ev["output"]),
                "created_at": str(ev["created_at"]),
            }
            for ev in ev_rows
        ]
        return {
            "id": int(row["id"]),
            "name": str(row["name"]),
            "target": str(row["target"]),
            "status": str(row["status"]),
            "notes": str(row["notes"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
            "evidence_count": len(evidences),
            "evidences": evidences,
        }

    def add_evidence(
        self,
        engagement_id: int,
        *,
        tool: str,
        target: str,
        command: str = "",
        output: str = "",
    ) -> dict[str, Any] | None:
        """Append a secret-redacted evidence item to an existing engagement."""
        safe_tool = self._redact(tool)[:100]
        safe_target = self._redact(target)[:255]
        safe_command = self._redact(command)[:1000]
        safe_output = self.security_guard.redact_secrets(str(output or ""))

        if not safe_tool:
            raise EngagementError("Araç (tool) adı boş olamaz.")
        if not safe_output.strip():
            raise EngagementError("Kanıt çıktısı (output) boş olamaz.")

        now = self._utc_now()
        with self._connect() as conn:
            exists = conn.execute(
                "SELECT id, target FROM engagements WHERE id = ?",
                (int(engagement_id),),
            ).fetchone()
            if exists is None:
                return None

            effective_target = safe_target or str(exists["target"])
            cursor = conn.execute(
                """
                INSERT INTO engagement_evidences
                    (engagement_id, tool, target, command, output, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    int(engagement_id),
                    safe_tool,
                    effective_target,
                    safe_command,
                    safe_output,
                    now,
                ),
            )
            evidence_id = int(cursor.lastrowid)
            conn.execute(
                "UPDATE engagements SET updated_at = ? WHERE id = ?",
                (now, int(engagement_id)),
            )
            conn.commit()

        self._audit(
            action="engagement_evidence_added",
            target=effective_target,
            status="COMPLETED",
            details={
                "engagement_id": int(engagement_id),
                "evidence_id": evidence_id,
                "tool": safe_tool,
            },
        )
        return {
            "id": evidence_id,
            "engagement_id": int(engagement_id),
            "tool": safe_tool,
            "target": effective_target,
            "command": safe_command,
            "output": safe_output,
            "created_at": now,
        }

    def delete_evidence(self, engagement_id: int, evidence_id: int) -> bool:
        """Delete a single evidence record scoped to the specified engagement."""
        now = self._utc_now()
        with self._connect() as conn:
            cursor = conn.execute(
                """
                DELETE FROM engagement_evidences
                WHERE id = ? AND engagement_id = ?
                """,
                (int(evidence_id), int(engagement_id)),
            )
            deleted = cursor.rowcount > 0
            if deleted:
                conn.execute(
                    "UPDATE engagements SET updated_at = ? WHERE id = ?",
                    (now, int(engagement_id)),
                )
            conn.commit()

        if deleted:
            self._audit(
                action="engagement_evidence_deleted",
                target=f"engagement:{engagement_id}",
                status="COMPLETED",
                details={
                    "engagement_id": int(engagement_id),
                    "evidence_id": int(evidence_id),
                },
            )
        return deleted

    def delete_engagement(self, engagement_id: int) -> bool:
        """Delete an engagement and cascade-delete all of its linked evidences."""
        with self._connect() as conn:
            cursor = conn.execute(
                "DELETE FROM engagements WHERE id = ?",
                (int(engagement_id),),
            )
            deleted = cursor.rowcount > 0
            conn.commit()

        if deleted:
            self._audit(
                action="engagement_deleted",
                target=f"engagement:{engagement_id}",
                status="COMPLETED",
                details={"engagement_id": int(engagement_id)},
            )
        return deleted

    def count_evidences(self, engagement_id: int | None = None) -> int:
        """Count total evidences (all engagements or a specific engagement)."""
        with self._connect() as conn:
            if engagement_id is None:
                row = conn.execute("SELECT COUNT(*) AS cnt FROM engagement_evidences").fetchone()
            else:
                row = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM engagement_evidences WHERE engagement_id = ?",
                    (int(engagement_id),),
                ).fetchone()
        return int(row["cnt"]) if row is not None else 0
