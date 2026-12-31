"""Unit tests for ScopeGuard, AuditLogger, and CLI scope/audit integration."""

from __future__ import annotations

import json
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import pytest

# Ensure project root is on sys.path when invoked via bare `pytest`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.core.audit import AuditLogger
from src.core.scope import ScopeGuard, ScopeViolationError
from src.main import run_cli


class TestScopeGuard:
    """Tests for IP, CIDR, domain, and critical localhost/loopback enforcement."""

    def test_allowed_explicit_ip(self) -> None:
        guard = ScopeGuard(["10.0.2.15", "192.168.56.101"])
        assert guard.validate("10.0.2.15") == "10.0.2.15"
        assert guard.is_allowed("192.168.56.101") is True

    def test_disallowed_ip_raises_scope_violation(self) -> None:
        guard = ScopeGuard(["10.0.2.0/24", "192.168.56.0/24"])
        with pytest.raises(ScopeViolationError):
            guard.validate("8.8.8.8")
        assert guard.is_allowed("10.0.3.1") is False

    def test_cidr_range_validation(self) -> None:
        guard = ScopeGuard("10.0.2.0/24,192.168.56.0/24")
        assert guard.validate("10.0.2.1") == "10.0.2.1"
        assert guard.validate("10.0.2.254") == "10.0.2.254"
        assert guard.validate("192.168.56.42") == "192.168.56.42"
        assert guard.validate("10.0.2.0/28") == "10.0.2.0/28"

        with pytest.raises(ScopeViolationError):
            guard.validate("10.0.3.5")
        with pytest.raises(ScopeViolationError):
            guard.validate("10.0.0.0/16")

    def test_localhost_and_loopback_blocked_by_default(self) -> None:
        guard = ScopeGuard(["10.0.2.0/24", "192.168.56.0/24", "lab.internal"])
        for forbidden in ("127.0.0.1", "localhost", "LOCALHOST", "::1", "http://127.0.0.1:8080"):
            with pytest.raises(ScopeViolationError):
                guard.validate(forbidden)
            assert guard.is_allowed(forbidden) is False

    def test_loopback_blocked_even_under_broad_cidr(self) -> None:
        guard = ScopeGuard(["0.0.0.0/0", "127.0.0.0/8"])
        with pytest.raises(ScopeViolationError):
            guard.validate("127.0.0.1")
        with pytest.raises(ScopeViolationError):
            guard.validate("127.0.0.2")

    def test_loopback_and_localhost_allowed_when_explicitly_listed(self) -> None:
        guard = ScopeGuard(["127.0.0.1", "localhost"])
        assert guard.validate("127.0.0.1") == "127.0.0.1"
        assert guard.validate("localhost") == "localhost"
        # IPv6 loopback still blocked unless explicitly listed
        with pytest.raises(ScopeViolationError):
            guard.validate("::1")

    def test_domain_and_wildcard_validation(self) -> None:
        guard = ScopeGuard(["target.lab.local", "*.sandbox.local"])
        assert guard.validate("target.lab.local") == "target.lab.local"
        assert guard.validate("https://app.sandbox.local:8443/login") == "app.sandbox.local"
        with pytest.raises(ScopeViolationError):
            guard.validate("example.com")


class TestAuditLogger:
    """Tests for SQLite audit logging write and read operations."""

    def test_write_and_read_events(self, tmp_path: Path) -> None:
        db_file = tmp_path / "logs" / "audit.db"
        logger = AuditLogger(db_path=db_file)

        first_id = logger.log_event(
            agent_name="recon_agent",
            action="scope_check",
            target="127.0.0.1",
            status="BLOCKED",
            details="Loopback address is not allowed",
        )
        second_id = logger.log_event(
            agent_name="recon_agent",
            action="recon_plan",
            target="10.0.2.15",
            status="STARTED",
            details={"task": "initial inventory"},
        )

        assert db_file.exists()
        assert second_id > first_id

        events = logger.get_events()
        assert len(events) == 2

        # Ordered newest first
        latest = events[0]
        assert latest.id == second_id
        assert latest.agent_name == "recon_agent"
        assert latest.action == "recon_plan"
        assert latest.target == "10.0.2.15"
        assert latest.status == "STARTED"
        assert json.loads(latest.details) == {"task": "initial inventory"}

        # Verify UTC ISO-8601 timestamp
        parsed_ts = datetime.fromisoformat(latest.timestamp)
        assert parsed_ts.tzinfo == timezone.utc

        # Verify filtering
        blocked_events = logger.get_events(status="BLOCKED")
        assert len(blocked_events) == 1
        assert blocked_events[0].target == "127.0.0.1"
        assert blocked_events[0].details == "Loopback address is not allowed"

        # Verify direct SQLite persistence
        conn = sqlite3.connect(db_file)
        try:
            count = conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0]
            assert count == 2
        finally:
            conn.close()


class TestCliWorkflow:
    """End-to-end CLI tests without requiring a live OmniRoute server."""

    def test_cli_blocks_out_of_scope_target_and_logs_blocked(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("ALLOWED_TARGETS", "10.0.2.0/24")
        db_path = tmp_path / "audit.db"
        reports_dir = tmp_path / "reports"

        exit_code = run_cli(
            [
                "--target",
                "127.0.0.1",
                "--task",
                "Initial assessment",
                "--audit-db",
                str(db_path),
                "--output-dir",
                str(reports_dir),
            ]
        )

        assert exit_code == 1
        events = AuditLogger(db_path).get_events()
        assert len(events) == 1
        assert events[0].status == "BLOCKED"
        assert events[0].target == "127.0.0.1"
        assert not reports_dir.exists()

    def test_cli_in_scope_target_logs_started_and_saves_report(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("ALLOWED_TARGETS", "10.0.2.0/24")
        db_path = tmp_path / "audit.db"
        reports_dir = tmp_path / "reports"

        with patch("src.main.OmniRouteClient.chat", return_value="## Scope Summary\nMocked plan."):
            exit_code = run_cli(
                [
                    "--target",
                    "10.0.2.15",
                    "--task",
                    "Baseline architecture discovery",
                    "--audit-db",
                    str(db_path),
                    "--output-dir",
                    str(reports_dir),
                ]
            )

        assert exit_code == 0
        events = AuditLogger(db_path).get_events()
        statuses = [event.status for event in events]
        assert "STARTED" in statuses
        assert "COMPLETED" in statuses

        saved_reports = list(reports_dir.glob("recon_plan_10.0.2.15_*.md"))
        assert len(saved_reports) == 1
        content = saved_reports[0].read_text(encoding="utf-8")
        assert "Mocked plan." in content
