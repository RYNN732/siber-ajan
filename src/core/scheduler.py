"""Lightweight SQLite-backed autonomous scan scheduler with regression diff alerting."""

from __future__ import annotations

import os
import secrets
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from dotenv import load_dotenv
from pydantic import BaseModel, Field

from src.core.audit import AuditLogger
from src.core.job_manager import JobManager, JobRecord
from src.core.notifier import SSRFBlockedError, WebhookNotifier
from src.core.security_guard import SecurityGuard
from src.reporting.diff_engine import ReportDiffEngine

TASK_TYPE_TO_MODE: dict[str, str] = {
    "full_audit": "full-audit",
    "full-audit": "full-audit",
    "sast": "scan-code",
    "scan-code": "scan-code",
    "sca": "audit-deps",
    "audit-deps": "audit-deps",
    "config": "audit-config",
    "audit-config": "audit-config",
    "cloud": "audit-cloud",
    "audit-cloud": "audit-cloud",
    "os": "audit-os",
    "audit-os": "audit-os",
    "forensics": "forensics",
}

MIN_INTERVAL_MINUTES = 5


def _parse_bool_env(raw: str | None, default: bool = False) -> bool:
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def normalize_task_type(raw_task_type: str) -> str:
    """Validate and map schedule task_type aliases to supported analysis modes."""
    cleaned = (raw_task_type or "").strip().lower()
    if cleaned not in TASK_TYPE_TO_MODE:
        allowed = ", ".join(sorted(TASK_TYPE_TO_MODE.keys()))
        raise ValueError(f"Desteklenmeyen görev türü: '{raw_task_type}'. İzin verilenler: {allowed}")
    return TASK_TYPE_TO_MODE[cleaned]


class ScheduleRecord(BaseModel):
    """Persistent configuration and execution state for a recurring security scan."""

    schedule_id: str
    name: str
    task_type: str
    target_path: str
    interval_minutes: int = Field(ge=MIN_INTERVAL_MINUTES)
    enabled: bool = True
    created_at: str
    last_run_at: Optional[str] = None
    next_run_at: Optional[str] = None
    last_job_id: Optional[str] = None
    last_report_name: Optional[str] = None


class ScanScheduler:
    """Manages recurring security scans via SQLite + threading.Event + JobManager."""

    def __init__(
        self,
        *,
        db_path: str | Path = "logs/schedules.db",
        job_manager: JobManager | None = None,
        audit_logger: AuditLogger | None = None,
        notifier: WebhookNotifier | None = None,
        reports_dir: str | Path = "reports",
        enabled: bool | None = None,
        poll_interval_seconds: float = 15.0,
        load_env: bool = True,
    ) -> None:
        if load_env:
            load_dotenv()

        self.db_path = Path(db_path)
        self.reports_dir = Path(reports_dir)
        self.audit_logger = audit_logger or AuditLogger(
            db_path=self.db_path.parent / "audit.db"
        )
        self.job_manager = job_manager or JobManager(
            db_path=self.db_path.parent / "jobs.db",
            audit_logger=self.audit_logger,
        )
        self.notifier = notifier
        self.enabled: bool = (
            enabled
            if enabled is not None
            else _parse_bool_env(os.getenv("SCHEDULER_ENABLED"), default=False)
        )
        self.poll_interval_seconds = max(1.0, float(poll_interval_seconds))
        self._security_guard = SecurityGuard()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._execute_callback: Callable[[ScheduleRecord], dict[str, Any]] | None = None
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
                CREATE TABLE IF NOT EXISTS schedules (
                    schedule_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    task_type TEXT NOT NULL,
                    target_path TEXT NOT NULL,
                    interval_minutes INTEGER NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    last_run_at TEXT,
                    next_run_at TEXT,
                    last_job_id TEXT,
                    last_report_name TEXT
                )
                """
            )
            conn.commit()
        finally:
            conn.close()

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> ScheduleRecord:
        return ScheduleRecord(
            schedule_id=row["schedule_id"],
            name=row["name"],
            task_type=row["task_type"],
            target_path=row["target_path"],
            interval_minutes=int(row["interval_minutes"]),
            enabled=bool(row["enabled"]),
            created_at=row["created_at"],
            last_run_at=row["last_run_at"],
            next_run_at=row["next_run_at"],
            last_job_id=row["last_job_id"],
            last_report_name=row["last_report_name"],
        )

    @staticmethod
    def validate_target_path(raw_path: str) -> str:
        """Validate local target_path safely (reject null bytes, traversal segments, missing paths)."""
        cleaned = (raw_path or "").strip()
        if not cleaned or "\x00" in cleaned or ".." in Path(cleaned).parts:
            raise ValueError("Geçersiz hedef yolu (path traversal engellendi).")
        candidate = Path(cleaned)
        if not candidate.exists():
            raise ValueError("Belirtilen yerel hedef yolu bulunamadı.")
        return cleaned

    def create_schedule(
        self,
        *,
        name: str,
        task_type: str,
        target_path: str,
        interval_minutes: int,
        enabled: bool = True,
    ) -> ScheduleRecord:
        clean_name = self._security_guard.redact_secrets((name or "").strip())
        if not clean_name:
            raise ValueError("Zamanlama adı boş olamaz.")

        if int(interval_minutes) < MIN_INTERVAL_MINUTES:
            raise ValueError(
                f"Tarama aralığı en az {MIN_INTERVAL_MINUTES} dakika olmalıdır."
            )

        norm_mode = normalize_task_type(task_type)
        safe_target = self.validate_target_path(target_path)

        now = datetime.now(timezone.utc)
        schedule_id = f"sch_{secrets.token_hex(6)}"
        created_at = now.isoformat()
        next_run_at = (now + timedelta(minutes=int(interval_minutes))).isoformat()

        conn = self._connect()
        try:
            conn.execute(
                """
                INSERT INTO schedules (
                    schedule_id, name, task_type, target_path,
                    interval_minutes, enabled, created_at, next_run_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    schedule_id,
                    clean_name,
                    norm_mode,
                    safe_target,
                    int(interval_minutes),
                    1 if enabled else 0,
                    created_at,
                    next_run_at,
                ),
            )
            conn.commit()
        finally:
            conn.close()

        self.audit_logger.log_event(
            agent_name="scan_scheduler",
            action="create_schedule",
            target=safe_target,
            status="COMPLETED",
            details={
                "schedule_id": schedule_id,
                "name": clean_name,
                "task_type": norm_mode,
                "interval_minutes": int(interval_minutes),
            },
        )
        record = self.get_schedule(schedule_id)
        assert record is not None
        return record

    def get_schedule(self, schedule_id: str) -> ScheduleRecord | None:
        conn = self._connect()
        try:
            row = conn.execute(
                """
                SELECT schedule_id, name, task_type, target_path, interval_minutes,
                       enabled, created_at, last_run_at, next_run_at, last_job_id, last_report_name
                FROM schedules
                WHERE schedule_id = ?
                """,
                (schedule_id,),
            ).fetchone()
            return self._row_to_record(row) if row is not None else None
        finally:
            conn.close()

    def list_schedules(self, limit: int = 100) -> list[ScheduleRecord]:
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT schedule_id, name, task_type, target_path, interval_minutes,
                       enabled, created_at, last_run_at, next_run_at, last_job_id, last_report_name
                FROM schedules
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (max(1, min(500, int(limit))),),
            ).fetchall()
            return [self._row_to_record(row) for row in rows]
        finally:
            conn.close()

    def delete_schedule(self, schedule_id: str) -> bool:
        existing = self.get_schedule(schedule_id)
        if existing is None:
            return False

        conn = self._connect()
        try:
            conn.execute("DELETE FROM schedules WHERE schedule_id = ?", (schedule_id,))
            conn.commit()
        finally:
            conn.close()

        self.audit_logger.log_event(
            agent_name="scan_scheduler",
            action="delete_schedule",
            target=existing.target_path,
            status="COMPLETED",
            details={"schedule_id": schedule_id, "name": existing.name},
        )
        return True

    def _update_execution_state(
        self,
        *,
        schedule_id: str,
        last_run_at: str,
        next_run_at: str,
        last_job_id: str | None = None,
        last_report_name: str | None = None,
    ) -> None:
        conn = self._connect()
        try:
            conn.execute(
                """
                UPDATE schedules
                SET last_run_at = ?,
                    next_run_at = ?,
                    last_job_id = COALESCE(?, last_job_id),
                    last_report_name = COALESCE(?, last_report_name)
                WHERE schedule_id = ?
                """,
                (last_run_at, next_run_at, last_job_id, last_report_name, schedule_id),
            )
            conn.commit()
        finally:
            conn.close()

    def _check_regression_and_alert(
        self,
        *,
        schedule: ScheduleRecord,
        previous_report: str | None,
        new_report: str | None,
        job_id: str,
        notifier: WebhookNotifier | None,
    ) -> dict[str, Any] | None:
        if not previous_report or not new_report or previous_report == new_report:
            return None

        prev_path = self.reports_dir / Path(previous_report).name
        new_path = self.reports_dir / Path(new_report).name
        if not (prev_path.is_file() and new_path.is_file()):
            return None

        diff_res = ReportDiffEngine(security_guard=self._security_guard).compare_files(
            prev_path, new_path
        )
        new_high = [
            f
            for f in diff_res.get("new", [])
            if str(f.get("severity", "")).lower() in {"high", "critical"}
        ]
        if new_high and notifier is not None and notifier.enabled:
            rule_ids = ", ".join(sorted({str(f.get("rule_id", "")) for f in new_high}))
            try:
                notifier.send_alert(
                    target=schedule.target_path,
                    summary=(
                        f"Regression / Yeni Kritik Bulgu ({schedule.name}): "
                        f"{len(new_high)} yeni High/Critical bulgu tespit edildi ({rule_ids})."
                    ),
                    risk_distribution={"high": len(new_high), "medium": 0, "low": 0},
                    report_name=new_report,
                    job_id=job_id,
                )
            except (SSRFBlockedError, Exception):
                pass
        return diff_res

    def trigger_schedule(
        self,
        schedule_id: str,
        *,
        execute_fn: Callable[[ScheduleRecord], dict[str, Any]],
        notifier: WebhookNotifier | None = None,
    ) -> tuple[ScheduleRecord, JobRecord]:
        """Enqueue a scheduled scan immediately via JobManager with post-run regression diff."""
        schedule = self.get_schedule(schedule_id)
        if schedule is None:
            raise KeyError(f"Zamanlama bulunamadı: {schedule_id}")

        previous_report = schedule.last_report_name
        active_notifier = notifier if notifier is not None else self.notifier
        holder: dict[str, str] = {}

        def _wrapped_runner() -> dict[str, Any]:
            result = execute_fn(schedule)
            new_report = str(result.get("report_filename") or "") or None
            now = datetime.now(timezone.utc)
            next_run = (now + timedelta(minutes=schedule.interval_minutes)).isoformat()
            self._update_execution_state(
                schedule_id=schedule.schedule_id,
                last_run_at=now.isoformat(),
                next_run_at=next_run,
                last_job_id=holder.get("job_id"),
                last_report_name=new_report,
            )
            self._check_regression_and_alert(
                schedule=schedule,
                previous_report=previous_report,
                new_report=new_report,
                job_id=holder.get("job_id", ""),
                notifier=active_notifier,
            )
            return result

        # Pass notifier=None to JobManager when previous_report exists? No: JobManager alerts
        # on general threshold while scheduler additionally alerts specifically on new regressions.
        job = self.job_manager.submit_job(
            mode=schedule.task_type,
            target=schedule.target_path,
            runner=_wrapped_runner,
            notifier=active_notifier if previous_report is None else None,
        )
        holder["job_id"] = job.job_id

        now = datetime.now(timezone.utc)
        self._update_execution_state(
            schedule_id=schedule.schedule_id,
            last_run_at=now.isoformat(),
            next_run_at=(now + timedelta(minutes=schedule.interval_minutes)).isoformat(),
            last_job_id=job.job_id,
        )
        self.audit_logger.log_event(
            agent_name="scan_scheduler",
            action="trigger_schedule",
            target=schedule.target_path,
            status="STARTED",
            details={"schedule_id": schedule.schedule_id, "job_id": job.job_id},
        )
        updated = self.get_schedule(schedule_id) or schedule
        return updated, job

    def run_due_schedules(
        self,
        execute_fn: Callable[[ScheduleRecord], dict[str, Any]],
    ) -> list[str]:
        """Trigger all enabled schedules whose next_run_at <= now (UTC)."""
        now_iso = datetime.now(timezone.utc).isoformat()
        triggered_ids: list[str] = []
        for sch in self.list_schedules(limit=200):
            if not sch.enabled:
                continue
            if sch.next_run_at and sch.next_run_at <= now_iso:
                try:
                    self.trigger_schedule(sch.schedule_id, execute_fn=execute_fn)
                    triggered_ids.append(sch.schedule_id)
                except Exception:
                    continue
        return triggered_ids

    def start(self, execute_fn: Callable[[ScheduleRecord], dict[str, Any]]) -> bool:
        """Start the daemon polling loop if SCHEDULER_ENABLED=true."""
        if not self.enabled:
            return False
        if self._thread is not None and self._thread.is_alive():
            return True

        self._execute_callback = execute_fn
        self._stop_event.clear()

        def _loop() -> None:
            while not self._stop_event.wait(self.poll_interval_seconds):
                if self._execute_callback is not None:
                    self.run_due_schedules(self._execute_callback)

        self._thread = threading.Thread(
            target=_loop,
            name="siber-scan-scheduler",
            daemon=True,
        )
        self._thread.start()
        return True

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)
