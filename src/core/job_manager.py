"""SQLite-backed asynchronous background job queue using ThreadPoolExecutor (max 2 workers)."""

from __future__ import annotations

import json
import secrets
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from pydantic import BaseModel, Field

from src.core.audit import AuditLogger
from src.core.notifier import SSRFBlockedError, WebhookNotifier
from src.core.security_guard import SecurityGuard


class JobRecord(BaseModel):
    """Persistent status record for a background security analysis job."""

    job_id: str
    mode: str
    target: str
    status: str  # queued | running | completed | failed
    created_at: str
    started_at: Optional[str] = None
    finished_at: Optional[str] = None
    report_name: Optional[str] = None
    summary: str = ""
    metrics: dict[str, Any] = Field(default_factory=dict)
    error: Optional[str] = None


class JobManager:
    """Executes analysis jobs asynchronously (max 2 workers) and persists status in SQLite."""

    def __init__(
        self,
        *,
        db_path: str | Path = "logs/jobs.db",
        audit_logger: AuditLogger | None = None,
        max_workers: int = 2,
    ) -> None:
        self.db_path = Path(db_path)
        self.audit_logger = audit_logger or AuditLogger(
            db_path=self.db_path.parent / "audit.db"
        )
        self._security_guard = SecurityGuard()
        self._max_workers = max(1, min(2, int(max_workers)))
        self._executor = ThreadPoolExecutor(
            max_workers=self._max_workers,
            thread_name_prefix="siber-job",
        )
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        conn = self._connect()
        try:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS jobs (
                    job_id TEXT PRIMARY KEY,
                    mode TEXT NOT NULL,
                    target TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    started_at TEXT,
                    finished_at TEXT,
                    report_name TEXT,
                    summary TEXT NOT NULL DEFAULT '',
                    metrics_json TEXT NOT NULL DEFAULT '{}',
                    error TEXT
                )
                """
            )
            conn.commit()
        finally:
            conn.close()

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> JobRecord:
        try:
            metrics = json.loads(row["metrics_json"] or "{}")
            if not isinstance(metrics, dict):
                metrics = {}
        except json.JSONDecodeError:
            metrics = {}
        return JobRecord(
            job_id=row["job_id"],
            mode=row["mode"],
            target=row["target"],
            status=row["status"],
            created_at=row["created_at"],
            started_at=row["started_at"],
            finished_at=row["finished_at"],
            report_name=row["report_name"],
            summary=row["summary"] or "",
            metrics=metrics,
            error=row["error"],
        )

    def submit_job(
        self,
        *,
        mode: str,
        target: str,
        runner: Callable[[], dict[str, Any]],
        notifier: WebhookNotifier | None = None,
    ) -> JobRecord:
        """Enqueue a background job and return its initial queued JobRecord immediately."""
        job_id = f"job_{secrets.token_hex(6)}"
        created_at = datetime.now(timezone.utc).isoformat()
        safe_target = self._security_guard.redact_secrets(target)

        conn = self._connect()
        try:
            conn.execute(
                """
                INSERT INTO jobs (job_id, mode, target, status, created_at, summary, metrics_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (job_id, mode, safe_target, "queued", created_at, "Görev kuyruğa alındı.", "{}"),
            )
            conn.commit()
        finally:
            conn.close()

        self.audit_logger.log_event(
            agent_name="job_manager",
            action="job_queued",
            target=safe_target,
            status="STARTED",
            details={"job_id": job_id, "mode": mode},
        )

        self._executor.submit(self._run_worker, job_id, mode, safe_target, runner, notifier)
        return self.get_job(job_id) or JobRecord(
            job_id=job_id,
            mode=mode,
            target=safe_target,
            status="queued",
            created_at=created_at,
        )

    def _run_worker(
        self,
        job_id: str,
        mode: str,
        safe_target: str,
        runner: Callable[[], dict[str, Any]],
        notifier: WebhookNotifier | None,
    ) -> None:
        started_at = datetime.now(timezone.utc).isoformat()
        self._update_job(
            job_id=job_id,
            status="running",
            started_at=started_at,
            summary="Analiz arka planda çalışıyor...",
        )

        try:
            result = runner()
            report_name = str(result.get("report_filename") or "") or None
            summary = self._security_guard.redact_secrets(
                str(result.get("summary") or "Analiz tamamlandı.")
            )
            risk_distribution = result.get("risk_distribution") or {
                "high": 0,
                "medium": 0,
                "low": 0,
            }
            metrics: dict[str, Any] = {
                "verified_count": int(result.get("verified_count", 0) or 0),
                "false_positive_count": int(result.get("false_positive_count", 0) or 0),
                "risk_distribution": risk_distribution,
                "executed_agents": list(result.get("executed_agents") or []),
                "json_report_filename": result.get("json_report_filename"),
            }

            if notifier is not None and notifier.enabled and notifier.meets_threshold(risk_distribution):
                try:
                    wh_res = notifier.send_alert(
                        target=safe_target,
                        summary=summary,
                        risk_distribution=risk_distribution,
                        report_name=report_name or "",
                        job_id=job_id,
                    )
                    metrics["webhook_notified"] = bool(wh_res.get("sent", False))
                except SSRFBlockedError:
                    metrics["webhook_notified"] = False
                    metrics["webhook_blocked"] = True
                except Exception:
                    metrics["webhook_notified"] = False

            finished_at = datetime.now(timezone.utc).isoformat()
            self._update_job(
                job_id=job_id,
                status="completed",
                finished_at=finished_at,
                report_name=report_name,
                summary=summary,
                metrics=metrics,
            )
            self.audit_logger.log_event(
                agent_name="job_manager",
                action="job_completed",
                target=safe_target,
                status="COMPLETED",
                details={
                    "job_id": job_id,
                    "mode": mode,
                    "report_name": report_name,
                    "verified_count": metrics["verified_count"],
                },
            )
        except Exception as exc:
            finished_at = datetime.now(timezone.utc).isoformat()
            err_msg = self._security_guard.redact_secrets(
                f"Görev yürütülürken hata oluştu ({type(exc).__name__})."
            )
            self._update_job(
                job_id=job_id,
                status="failed",
                finished_at=finished_at,
                summary=err_msg,
                error=err_msg,
            )
            self.audit_logger.log_event(
                agent_name="job_manager",
                action="job_failed",
                target=safe_target,
                status="FAILED",
                details={"job_id": job_id, "mode": mode, "error_type": type(exc).__name__},
            )

    def _update_job(
        self,
        *,
        job_id: str,
        status: str,
        started_at: str | None = None,
        finished_at: str | None = None,
        report_name: str | None = None,
        summary: str | None = None,
        metrics: dict[str, Any] | None = None,
        error: str | None = None,
    ) -> None:
        conn = self._connect()
        try:
            conn.execute(
                """
                UPDATE jobs
                SET status = ?,
                    started_at = COALESCE(?, started_at),
                    finished_at = COALESCE(?, finished_at),
                    report_name = COALESCE(?, report_name),
                    summary = COALESCE(?, summary),
                    metrics_json = COALESCE(?, metrics_json),
                    error = COALESCE(?, error)
                WHERE job_id = ?
                """,
                (
                    status,
                    started_at,
                    finished_at,
                    report_name,
                    summary,
                    json.dumps(metrics, ensure_ascii=False) if metrics is not None else None,
                    error,
                    job_id,
                ),
            )
            conn.commit()
        finally:
            conn.close()

    def get_job(self, job_id: str) -> JobRecord | None:
        conn = self._connect()
        try:
            row = conn.execute(
                """
                SELECT job_id, mode, target, status, created_at, started_at, finished_at,
                       report_name, summary, metrics_json, error
                FROM jobs
                WHERE job_id = ?
                """,
                (job_id,),
            ).fetchone()
            return self._row_to_record(row) if row is not None else None
        finally:
            conn.close()

    def list_jobs(self, limit: int = 50) -> list[JobRecord]:
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT job_id, mode, target, status, created_at, started_at, finished_at,
                       report_name, summary, metrics_json, error
                FROM jobs
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (max(1, min(200, int(limit))),),
            ).fetchall()
            return [self._row_to_record(row) for row in rows]
        finally:
            conn.close()

    def shutdown(self, wait: bool = False) -> None:
        self._executor.shutdown(wait=wait)
