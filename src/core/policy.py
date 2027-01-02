"""Security Quality Gate (Policy-as-Code) and time-bound Suppression Engine."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from pydantic import BaseModel

from src.core.audit import AuditLogger
from src.core.security_guard import SecurityGuard
from src.reporting.diff_engine import ReportDiffEngine, _normalize_severity

# Report section listing checks that produced no result. Written by ReportingAgent and read
# back by evaluate_report_file, so re-evaluating a saved report cannot turn it into PASS.
COVERAGE_GAPS_HEADING = "### Eksik Kapsam Uyarısı"

DEFAULT_POLICY_MAX_HIGH = 0
DEFAULT_POLICY_MAX_MEDIUM = 5
DEFAULT_POLICY_MAX_LOW = -1  # -1 means unlimited

_SEV_RANK: dict[str, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
}


def _parse_signed_int_env(var_name: str, default: int) -> int:
    raw = os.getenv(var_name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _parse_iso_utc(raw: str) -> datetime:
    dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def compute_finding_fingerprint(finding: dict[str, Any], default_target: str = "") -> str:
    """Compute a deterministic 16-char SHA-256 fingerprint matching ReportDiffEngine."""
    existing_fp = str(finding.get("fingerprint") or "").strip()
    if existing_fp:
        return existing_fp

    rule_id = str(finding.get("rule_id") or "SEC-FINDING").strip().upper() or "SEC-FINDING"
    location = (
        str(
            finding.get("file")
            or finding.get("url")
            or finding.get("component")
            or finding.get("target")
            or default_target
            or "unknown"
        )
        .replace("\\", "/")
        .strip()
        .lower()
    )
    line_val = finding.get("line")
    line_norm = ""
    if isinstance(line_val, int) and line_val >= 1:
        line_norm = str(line_val)
    elif isinstance(line_val, str) and line_val.strip().isdigit():
        line_norm = line_val.strip()

    component = str(finding.get("component") or "").strip().lower()
    loc_detail = line_norm or component
    seed = f"{rule_id}|{location}|{loc_detail}"
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16]


class SuppressionRecord(BaseModel):
    """Time-bound risk acceptance / suppression entry stored in SQLite."""

    suppression_id: str
    fingerprint: str
    rule_id: str
    reason: str
    approved_by: str
    created_at: str
    expires_at: str
    active: bool = True


class SuppressionStore:
    """SQLite-backed suppression registry (logs/suppressions.db) with automatic expiry."""

    def __init__(
        self,
        *,
        db_path: str | Path = "logs/suppressions.db",
        audit_logger: AuditLogger | None = None,
        security_guard: SecurityGuard | None = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.audit_logger = audit_logger or AuditLogger(
            db_path=self.db_path.parent / "audit.db"
        )
        self.security_guard = security_guard or SecurityGuard()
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
                CREATE TABLE IF NOT EXISTS suppressions (
                    suppression_id TEXT PRIMARY KEY,
                    fingerprint TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    approved_by TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL
                )
                """
            )
            conn.commit()
        finally:
            conn.close()

    def _redact(self, value: Any) -> str:
        return self.security_guard.redact_secrets(str(value or "")).strip()

    @staticmethod
    def _is_active(expires_at: str, now_utc: datetime) -> bool:
        try:
            return _parse_iso_utc(expires_at) > now_utc
        except ValueError:
            return False

    def _row_to_record(self, row: sqlite3.Row, now_utc: datetime) -> SuppressionRecord:
        return SuppressionRecord(
            suppression_id=row["suppression_id"],
            fingerprint=row["fingerprint"],
            rule_id=row["rule_id"],
            reason=self._redact(row["reason"]),
            approved_by=self._redact(row["approved_by"]),
            created_at=row["created_at"],
            expires_at=row["expires_at"],
            active=self._is_active(row["expires_at"], now_utc),
        )

    def add_suppression(
        self,
        *,
        fingerprint: str,
        rule_id: str,
        reason: str,
        approved_by: str = "admin",
        expires_days: int | None = None,
        expires_at: str | None = None,
    ) -> SuppressionRecord:
        clean_fp = self._redact(fingerprint)
        clean_rule = self._redact(rule_id)
        clean_reason = self._redact(reason)
        clean_approver = self._redact(approved_by) or "admin"

        if not clean_fp:
            raise ValueError("İstisna için 'fingerprint' alanı zorunludur.")
        if not clean_rule:
            raise ValueError("İstisna için 'rule_id' alanı zorunludur.")
        if not clean_reason:
            raise ValueError("İstisna için 'reason' alanı zorunludur.")

        now = datetime.now(timezone.utc)
        if expires_at is not None and expires_at.strip():
            exp_dt = _parse_iso_utc(expires_at.strip())
            resolved_expires_at = exp_dt.isoformat()
        elif expires_days is not None:
            if int(expires_days) < 1 or int(expires_days) > 365:
                raise ValueError("'expires_days' 1 ile 365 gün arasında olmalıdır.")
            resolved_expires_at = (now + timedelta(days=int(expires_days))).isoformat()
        else:
            raise ValueError("'expires_days' veya 'expires_at' belirtilmelidir.")

        suppression_id = f"sup_{secrets.token_hex(6)}"
        created_at = now.isoformat()

        conn = self._connect()
        try:
            conn.execute(
                """
                INSERT INTO suppressions (
                    suppression_id, fingerprint, rule_id, reason,
                    approved_by, created_at, expires_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    suppression_id,
                    clean_fp,
                    clean_rule,
                    clean_reason,
                    clean_approver,
                    created_at,
                    resolved_expires_at,
                ),
            )
            conn.commit()
        finally:
            conn.close()

        self.audit_logger.log_event(
            agent_name="policy_gate",
            action="add_suppression",
            target=clean_fp,
            status="SUPPRESSION_ADDED",
            details={
                "suppression_id": suppression_id,
                "rule_id": clean_rule,
                "approved_by": clean_approver,
                "expires_at": resolved_expires_at,
            },
        )
        return SuppressionRecord(
            suppression_id=suppression_id,
            fingerprint=clean_fp,
            rule_id=clean_rule,
            reason=clean_reason,
            approved_by=clean_approver,
            created_at=created_at,
            expires_at=resolved_expires_at,
            active=self._is_active(resolved_expires_at, now),
        )

    def remove_suppression(self, suppression_id: str) -> bool:
        now = datetime.now(timezone.utc)
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT * FROM suppressions WHERE suppression_id = ?",
                (suppression_id,),
            ).fetchone()
            if row is None:
                return False
            existing = self._row_to_record(row, now)
            conn.execute(
                "DELETE FROM suppressions WHERE suppression_id = ?",
                (suppression_id,),
            )
            conn.commit()
        finally:
            conn.close()

        self.audit_logger.log_event(
            agent_name="policy_gate",
            action="remove_suppression",
            target=existing.fingerprint,
            status="SUPPRESSION_REMOVED",
            details={
                "suppression_id": suppression_id,
                "rule_id": existing.rule_id,
            },
        )
        return True

    def list_suppressions(
        self,
        *,
        include_expired: bool = True,
        limit: int = 200,
        now: datetime | None = None,
    ) -> list[SuppressionRecord]:
        now_utc = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT suppression_id, fingerprint, rule_id, reason,
                       approved_by, created_at, expires_at
                FROM suppressions
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (max(1, min(500, int(limit))),),
            ).fetchall()
        finally:
            conn.close()

        records = [self._row_to_record(row, now_utc) for row in rows]
        if not include_expired:
            records = [rec for rec in records if rec.active]
        return records

    def get_active_map(self, *, now: datetime | None = None) -> dict[str, SuppressionRecord]:
        """Return active (non-expired) suppressions keyed by fingerprint."""
        active_items = self.list_suppressions(include_expired=False, limit=500, now=now)
        return {item.fingerprint: item for item in active_items}


class PolicyGate:
    """Evaluates security findings against configurable severity thresholds (Policy-as-Code)."""

    def __init__(
        self,
        *,
        max_high: int | None = None,
        max_medium: int | None = None,
        max_low: int | None = None,
        security_guard: SecurityGuard | None = None,
        load_env: bool = True,
    ) -> None:
        if load_env:
            load_dotenv()

        self.max_high: int = (
            int(max_high)
            if max_high is not None
            else _parse_signed_int_env("POLICY_MAX_HIGH", DEFAULT_POLICY_MAX_HIGH)
        )
        self.max_medium: int = (
            int(max_medium)
            if max_medium is not None
            else _parse_signed_int_env("POLICY_MAX_MEDIUM", DEFAULT_POLICY_MAX_MEDIUM)
        )
        self.max_low: int = (
            int(max_low)
            if max_low is not None
            else _parse_signed_int_env("POLICY_MAX_LOW", DEFAULT_POLICY_MAX_LOW)
        )
        self.security_guard = security_guard or SecurityGuard()

    def partition_findings(
        self,
        findings: list[dict[str, Any]],
        *,
        suppression_store: SuppressionStore | None = None,
        default_target: str = "",
        now: datetime | None = None,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """Split verified findings into (active_findings, suppressed_findings) without deletion."""
        active_suppressions = (
            suppression_store.get_active_map(now=now)
            if suppression_store is not None
            else {}
        )

        active: list[dict[str, Any]] = []
        suppressed: list[dict[str, Any]] = []

        for item in findings:
            if not isinstance(item, dict) or item.get("verified", True) is False:
                continue

            fp = compute_finding_fingerprint(item, default_target=default_target)
            enriched = {
                **item,
                "fingerprint": fp,
                "severity": _normalize_severity(item.get("severity")),
                "message": self.security_guard.redact_secrets(
                    str(item.get("message") or item.get("description") or "")
                ),
            }

            matched_sup = active_suppressions.get(fp)
            if matched_sup is not None:
                enriched["suppressed"] = True
                enriched["suppression_id"] = matched_sup.suppression_id
                enriched["suppression_reason"] = matched_sup.reason
                enriched["suppression_expires_at"] = matched_sup.expires_at
                suppressed.append(enriched)
            else:
                enriched["suppressed"] = False
                active.append(enriched)

        return active, suppressed

    def evaluate_findings(
        self,
        findings: list[dict[str, Any]],
        *,
        suppression_store: SuppressionStore | None = None,
        default_target: str = "",
        now: datetime | None = None,
        coverage_gaps: list[str] | None = None,
    ) -> dict[str, Any]:
        """Evaluate findings against policy thresholds, separating suppressed entries.

        ``coverage_gaps`` names checks that did not run. "No findings" is then not evidence of
        a clean target, so the result is ``INCOMPLETE`` instead of ``PASS``.
        """
        active, suppressed = self.partition_findings(
            findings,
            suppression_store=suppression_store,
            default_target=default_target,
            now=now,
        )

        counts = {"high": 0, "medium": 0, "low": 0}
        for item in active:
            sev = _normalize_severity(item.get("severity"))
            counts[sev] += 1

        violations: list[str] = []
        if self.max_high >= 0 and counts["high"] > self.max_high:
            violations.append(
                f"High bulgu sayısı ({counts['high']}) politika eşiği ({self.max_high}) üstünde."
            )
        if self.max_medium >= 0 and counts["medium"] > self.max_medium:
            violations.append(
                f"Medium bulgu sayısı ({counts['medium']}) politika eşiği ({self.max_medium}) üstünde."
            )
        if self.max_low >= 0 and counts["low"] > self.max_low:
            violations.append(
                f"Low bulgu sayısı ({counts['low']}) politika eşiği ({self.max_low}) üstünde."
            )

        gaps = list(coverage_gaps or [])
        if violations:
            status = "FAIL"
        elif gaps:
            status = "INCOMPLETE"
        else:
            status = "PASS"
        return {
            "status": status,
            "violations": violations,
            "coverage_gaps": gaps,
            "counts": {
                "high": counts["high"],
                "medium": counts["medium"],
                "low": counts["low"],
                "active_total": len(active),
                "suppressed": len(suppressed),
            },
            "thresholds": {
                "max_high": self.max_high,
                "max_medium": self.max_medium,
                "max_low": self.max_low,
            },
            "suppressed_findings": suppressed,
        }

    @staticmethod
    def _read_coverage_gaps(path: Path) -> list[str]:
        """Return the checks a saved .md or .json report declares as not run."""
        text = path.read_text(encoding="utf-8", errors="replace")
        if path.suffix.lower() == ".json":
            try:
                payload = json.loads(text)
            except json.JSONDecodeError:
                return []
            evaluation = payload.get("policy_evaluation") if isinstance(payload, dict) else None
            gaps = evaluation.get("coverage_gaps") if isinstance(evaluation, dict) else None
            return [str(item) for item in gaps] if isinstance(gaps, list) else []

        gaps = []
        in_section = False
        for line in text.splitlines():
            if line.strip() == COVERAGE_GAPS_HEADING:
                in_section = True
            elif in_section and line.startswith("#"):
                break
            elif in_section and line.startswith("- "):
                gaps.append(line[2:].strip())
        return gaps

    def evaluate_report_file(
        self,
        report_path: str | Path,
        *,
        suppression_store: SuppressionStore | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Load findings from a saved .md or .json report and run Quality Gate evaluation."""
        path = Path(report_path)
        diff_engine = ReportDiffEngine(security_guard=self.security_guard)
        target, findings = diff_engine.load_report_findings(path)
        result = self.evaluate_findings(
            findings,
            suppression_store=suppression_store,
            default_target=target,
            now=now,
            coverage_gaps=self._read_coverage_gaps(path),
        )
        result["report_name"] = self.security_guard.redact_secrets(path.name)
        return result

    def should_fail_on(
        self,
        findings: list[dict[str, Any]],
        fail_on_level: str,
        *,
        suppression_store: SuppressionStore | None = None,
        default_target: str = "",
        now: datetime | None = None,
    ) -> bool:
        """Return True if any unsuppressed verified finding meets or exceeds fail_on_level."""
        threshold_rank = _SEV_RANK.get(str(fail_on_level or "").strip().lower())
        if threshold_rank is None:
            return False

        active, _ = self.partition_findings(
            findings,
            suppression_store=suppression_store,
            default_target=default_target,
            now=now,
        )
        for item in active:
            sev = _normalize_severity(item.get("severity"))
            if _SEV_RANK.get(sev, 1) >= threshold_rank:
                return True
        return False
