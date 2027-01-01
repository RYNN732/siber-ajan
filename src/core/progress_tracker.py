"""Thread-safe real-time progress tracker for multi-stage security report analysis.

Supports both lightweight polling (`GET /api/analyze/status/{job_id}`) and
Server-Sent Events (`GET /api/analyze/stream/{job_id}`) without external brokers.
"""

from __future__ import annotations

import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any, Callable, Iterator

ANALYSIS_STAGES: tuple[tuple[int, int, str], ...] = (
    (1, 15, "Dosya & XXE/Güvenlik Doğrulama"),
    (2, 35, "Importer Ajanı"),
    (3, 55, "Verification & False-Positive Eleme"),
    (4, 80, "Threat/Remediation & LLM Analizi"),
    (5, 95, "Quality Gate & Rapor Oluşturma"),
)
TOTAL_ANALYSIS_STAGES = len(ANALYSIS_STAGES)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class AnalysisProgressTracker:
    """Tracks live stage progress for background report analysis jobs."""

    def __init__(self, *, max_workers: int = 2, max_retained_jobs: int = 200) -> None:
        self._lock = threading.Lock()
        self._condition = threading.Condition(self._lock)
        self._jobs: dict[str, dict[str, Any]] = {}
        self._job_order: list[str] = []
        self._max_retained_jobs = max(10, int(max_retained_jobs))
        self._executor = ThreadPoolExecutor(
            max_workers=max(1, int(max_workers)),
            thread_name_prefix="siber-analyze",
        )

    def _prune_old_jobs_locked(self) -> None:
        while len(self._job_order) > self._max_retained_jobs:
            oldest_id = self._job_order[0]
            oldest = self._jobs.get(oldest_id)
            if oldest and oldest.get("status") in {"queued", "running"}:
                break
            self._job_order.pop(0)
            self._jobs.pop(oldest_id, None)

    def _snapshot_locked(self, job: dict[str, Any]) -> dict[str, Any]:
        started_mono = float(job.get("_started_mono") or time.monotonic())
        finished_mono = job.get("_finished_mono")
        end_mono = float(finished_mono) if finished_mono is not None else time.monotonic()
        elapsed = round(max(0.0, end_mono - started_mono), 2)
        return {
            "job_id": job["job_id"],
            "filename": job["filename"],
            "status": job["status"],
            "percent": int(job["percent"]),
            "stage_index": int(job["stage_index"]),
            "total_stages": int(job["total_stages"]),
            "stage_name": str(job["stage_name"]),
            "message": str(job["message"]),
            "started_at": job["started_at"],
            "updated_at": job["updated_at"],
            "finished_at": job.get("finished_at"),
            "elapsed_seconds": elapsed,
            "history": list(job.get("history", [])),
            "result": job.get("result"),
            "error": job.get("error"),
            "http_status": job.get("http_status"),
        }

    def create_job(self, *, filename: str) -> dict[str, Any]:
        """Register a new queued analysis job and return its initial snapshot."""
        job_id = f"anl-{uuid.uuid4().hex[:12]}"
        now_iso = _utc_now()
        now_mono = time.monotonic()
        initial_event = {
            "stage_index": 0,
            "stage_name": "Kuyrukta",
            "percent": 0,
            "message": "Rapor analizi başlatılıyor...",
            "timestamp": now_iso,
        }
        job: dict[str, Any] = {
            "job_id": job_id,
            "filename": filename,
            "status": "queued",
            "percent": 0,
            "stage_index": 0,
            "total_stages": TOTAL_ANALYSIS_STAGES,
            "stage_name": "Kuyrukta",
            "message": "Rapor analizi başlatılıyor...",
            "started_at": now_iso,
            "updated_at": now_iso,
            "finished_at": None,
            "_started_mono": now_mono,
            "_finished_mono": None,
            "_version": 1,
            "history": [initial_event],
            "result": None,
            "error": None,
            "http_status": None,
        }
        with self._condition:
            self._jobs[job_id] = job
            self._job_order.append(job_id)
            self._prune_old_jobs_locked()
            self._condition.notify_all()
            return self._snapshot_locked(job)

    def update_stage(
        self,
        job_id: str,
        *,
        stage_index: int,
        stage_name: str,
        percent: int,
        message: str,
    ) -> dict[str, Any] | None:
        """Advance a running job to a new stage and notify any SSE listeners."""
        now_iso = _utc_now()
        clamped_pct = max(0, min(99, int(percent)))
        with self._condition:
            job = self._jobs.get(job_id)
            if job is None or job["status"] in {"completed", "failed"}:
                return None
            job["status"] = "running"
            job["stage_index"] = int(stage_index)
            job["stage_name"] = str(stage_name)
            job["percent"] = clamped_pct
            job["message"] = str(message)
            job["updated_at"] = now_iso
            job["_version"] = int(job.get("_version", 0)) + 1
            job["history"].append(
                {
                    "stage_index": int(stage_index),
                    "stage_name": str(stage_name),
                    "percent": clamped_pct,
                    "message": str(message),
                    "timestamp": now_iso,
                }
            )
            self._condition.notify_all()
            return self._snapshot_locked(job)

    def complete_job(
        self,
        job_id: str,
        *,
        result: dict[str, Any],
        message: str = "Analiz başarıyla tamamlandı.",
    ) -> dict[str, Any] | None:
        """Mark a job completed with 100% progress and attach its result payload."""
        now_iso = _utc_now()
        now_mono = time.monotonic()
        with self._condition:
            job = self._jobs.get(job_id)
            if job is None:
                return None
            job["status"] = "completed"
            job["stage_index"] = TOTAL_ANALYSIS_STAGES
            job["stage_name"] = "Tamamlandı"
            job["percent"] = 100
            job["message"] = str(message)
            job["updated_at"] = now_iso
            job["finished_at"] = now_iso
            job["_finished_mono"] = now_mono
            job["result"] = result
            job["error"] = None
            job["http_status"] = 200
            job["_version"] = int(job.get("_version", 0)) + 1
            job["history"].append(
                {
                    "stage_index": TOTAL_ANALYSIS_STAGES,
                    "stage_name": "Tamamlandı",
                    "percent": 100,
                    "message": str(message),
                    "timestamp": now_iso,
                }
            )
            self._condition.notify_all()
            return self._snapshot_locked(job)

    def fail_job(
        self,
        job_id: str,
        *,
        error: str,
        http_status: int = 400,
    ) -> dict[str, Any] | None:
        """Mark a job failed with a sanitized user-facing error message."""
        now_iso = _utc_now()
        now_mono = time.monotonic()
        with self._condition:
            job = self._jobs.get(job_id)
            if job is None:
                return None
            job["status"] = "failed"
            job["stage_name"] = "Hata"
            job["message"] = str(error)
            job["updated_at"] = now_iso
            job["finished_at"] = now_iso
            job["_finished_mono"] = now_mono
            job["error"] = str(error)
            job["http_status"] = int(http_status)
            job["_version"] = int(job.get("_version", 0)) + 1
            job["history"].append(
                {
                    "stage_index": int(job.get("stage_index", 0)),
                    "stage_name": "Hata",
                    "percent": int(job.get("percent", 0)),
                    "message": str(error),
                    "timestamp": now_iso,
                }
            )
            self._condition.notify_all()
            return self._snapshot_locked(job)

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        """Return a thread-safe snapshot of a job, or None if not found."""
        with self._condition:
            job = self._jobs.get(job_id)
            if job is None:
                return None
            return self._snapshot_locked(job)

    def submit_job(
        self,
        *,
        filename: str,
        worker_fn: Callable[[str, Callable[[int, str, int, str], None]], dict[str, Any]],
        error_sanitizer: Callable[[Exception], tuple[str, int]] | None = None,
    ) -> dict[str, Any]:
        """Create a tracked job and run `worker_fn(job_id, progress_cb)` asynchronously."""
        initial = self.create_job(filename=filename)
        job_id = initial["job_id"]

        def _progress_cb(stage_index: int, stage_name: str, percent: int, message: str) -> None:
            self.update_stage(
                job_id,
                stage_index=stage_index,
                stage_name=stage_name,
                percent=percent,
                message=message,
            )

        def _runner() -> None:
            try:
                result = worker_fn(job_id, _progress_cb)
                gate = (result or {}).get("quality_gate") or {}
                gate_status = str(gate.get("status") or "").upper()
                done_msg = (
                    f"Analiz tamamlandı — Quality Gate: {gate_status}."
                    if gate_status in {"PASS", "FAIL"}
                    else "Rapor analizi başarıyla tamamlandı."
                )
                self.complete_job(job_id, result=result, message=done_msg)
            except Exception as exc:
                if error_sanitizer is not None:
                    safe_msg, status_code = error_sanitizer(exc)
                else:
                    safe_msg, status_code = ("Rapor analizi sırasında bir hata oluştu.", 500)
                self.fail_job(job_id, error=safe_msg, http_status=status_code)

        self._executor.submit(_runner)
        return initial

    def iter_updates(
        self,
        job_id: str,
        *,
        heartbeat_seconds: float = 0.5,
        max_duration_seconds: float = 300.0,
    ) -> Iterator[tuple[str, dict[str, Any] | None]]:
        """Yield `(event_type, snapshot)` pairs until the job finishes.

        `event_type` is one of:
          - `"progress"`: stage update (or initial state)
          - `"heartbeat"`: periodic keep-alive with updated elapsed_seconds
          - `"done"`: terminal completed state (includes full result)
          - `"error"`: terminal failed state (includes sanitized error)
        """
        deadline = time.monotonic() + max(5.0, float(max_duration_seconds))
        last_version = -1

        while True:
            with self._condition:
                job = self._jobs.get(job_id)
                if job is None:
                    return
                current_version = int(job.get("_version", 0))
                if current_version == last_version and job["status"] not in {
                    "completed",
                    "failed",
                }:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        return
                    self._condition.wait(timeout=min(heartbeat_seconds, remaining))
                    job = self._jobs.get(job_id)
                    if job is None:
                        return
                    current_version = int(job.get("_version", 0))

                snapshot = self._snapshot_locked(job)
                status = snapshot["status"]
                changed = current_version != last_version
                last_version = current_version

            if status == "completed":
                yield ("done", snapshot)
                return
            if status == "failed":
                yield ("error", snapshot)
                return
            if changed:
                yield ("progress", snapshot)
            else:
                yield ("heartbeat", snapshot)
