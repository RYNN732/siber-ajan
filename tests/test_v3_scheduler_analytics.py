"""Tests for V3 Phase 6: Autonomous Scan Scheduler, Regression Alerting, and Risk Trend Analytics."""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from unittest.mock import MagicMock

from fastapi.testclient import TestClient

# Ensure project root is on sys.path when invoked via bare `pytest`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.agents.verification_agent import VerificationAgent
from src.core.audit import AuditLogger
from src.core.auth import AuthManager, hash_password
from src.core.notifier import WebhookNotifier
from src.core.security_guard import SecurityGuard
from src.reporting import SecurityAnalytics
from src.tools.code_scanner import CodeSecurityScanner
from src.tools.dependency_scanner import DependencyVulnerabilityScanner
from src.web.app import SECURITY_HEADERS, create_app


def _write_json_report(path: Path, findings: list[dict], mtime: float) -> None:
    payload = {
        "target": "app/",
        "verified_findings": findings,
    }
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    os.utime(path, (mtime, mtime))


class TestSecurityAnalytics:
    """Verify timeline, top_rules, risk trend calculation, and secret redaction."""

    def test_analytics_summary_metrics_top_rules_trend_and_redaction(
        self, tmp_path: Path
    ) -> None:
        reports_dir = tmp_path / "reports"
        reports_dir.mkdir(parents=True)

        base_ts = 1_750_000_000.0
        # Older report: 2 High + 1 Medium (score = 12)
        _write_json_report(
            reports_dir / "scan_01.json",
            [
                {
                    "rule_id": "PY-SQL-INJECTION",
                    "severity": "high",
                    "cwe": "CWE-89",
                    "file": "app/db.py",
                    "line": 10,
                    "message": "SQLi sk-secret1234567890abcdef1234",
                    "verified": True,
                },
                {
                    "rule_id": "PY-EVAL",
                    "severity": "high",
                    "cwe": "CWE-95",
                    "file": "app/calc.py",
                    "line": 5,
                    "verified": True,
                },
                {
                    "rule_id": "SCA-UNPINNED-VERSION",
                    "severity": "medium",
                    "cwe": "CWE-1104",
                    "file": "requirements.txt",
                    "line": 1,
                    "verified": True,
                },
            ],
            mtime=base_ts,
        )
        # Newer report: 1 High + 0 Medium + 1 Low (score = 6 -> improved)
        _write_json_report(
            reports_dir / "scan_02.json",
            [
                {
                    "rule_id": "PY-SQL-INJECTION",
                    "severity": "high",
                    "cwe": "CWE-89",
                    "file": "app/db.py",
                    "line": 10,
                    "verified": True,
                },
                {
                    "rule_id": "CFG-INFO",
                    "severity": "low",
                    "cwe": "CWE-200",
                    "file": "app/conf.py",
                    "line": 2,
                    "verified": True,
                },
            ],
            mtime=base_ts + 3600,
        )

        analytics = SecurityAnalytics(
            reports_dir=reports_dir,
            security_guard=SecurityGuard(env_file=None),
        )
        summary = analytics.get_summary()

        assert summary["total_reports"] == 2
        assert summary["trend"] == "improved"
        assert summary["total_findings"] == {"high": 3, "medium": 1, "low": 1, "total": 5}
        assert len(summary["timeline"]) == 2
        assert summary["timeline"][0]["filename"] == "scan_01.json"
        assert summary["timeline"][1]["filename"] == "scan_02.json"

        # Top rule must be PY-SQL-INJECTION (count=2)
        assert summary["top_rules"][0]["rule_id"] == "PY-SQL-INJECTION"
        assert summary["top_rules"][0]["count"] == 2
        assert summary["top_rules"][0]["cwe"] == "CWE-89"
        assert "sk-secret1234567890abcdef1234" not in json.dumps(summary)


class TestSchedulerApiRbacAndRegressionAlert:
    """Verify schedule CRUD, manual trigger, regression diff webhook alert, and RBAC."""

    def test_schedule_lifecycle_rbac_and_regression_webhook_alert(
        self, tmp_path: Path
    ) -> None:
        reports_dir = tmp_path / "reports"
        reports_dir.mkdir(parents=True)
        audit_db = tmp_path / "logs" / "audit.db"

        target_dir = tmp_path / "monitored_app"
        target_dir.mkdir()
        app_file = target_dir / "service.py"
        # Clean initial code (0 findings)
        app_file.write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")

        webhook_payloads: list[dict] = []

        def fake_post(url, **kwargs):
            webhook_payloads.append(kwargs["json"])
            resp = MagicMock()
            resp.status_code = 200
            return resp

        notifier = WebhookNotifier(
            enabled=True,
            webhook_url="https://hooks.slack.com/services/T0/B0/SCHED",
            allowed_hosts=["hooks.slack.com"],
            min_severity="HIGH",
            audit_db=audit_db,
            security_guard=SecurityGuard(env_file=None),
            dns_resolver=lambda h, p: ["54.230.10.20"],
            http_post=fake_post,
            load_env=False,
        )
        auth_mgr = AuthManager(
            enabled=True,
            username="admin",
            credential_hash=hash_password("AdminPass!2027", iterations=20_000),
            users=[
                {
                    "username": "analyst_u",
                    "password_hash": hash_password("AnalystPass!2027", iterations=20_000),
                    "role": "analyst",
                },
                {
                    "username": "viewer_u",
                    "password_hash": hash_password("ViewerPass!2027", iterations=20_000),
                    "role": "viewer",
                },
            ],
            signing_key="scheduler-rbac-key",
            load_env=False,
        )
        mock_llm = MagicMock()
        mock_llm.chat.return_value = "Mock zamanlanmış tarama özeti."

        app = create_app(
            reports_dir=reports_dir,
            audit_db=audit_db,
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            jobs_db=tmp_path / "logs" / "jobs.db",
            schedules_db=tmp_path / "logs" / "schedules.db",
            llm_client=mock_llm,
            auth_manager=auth_mgr,
            webhook_notifier=notifier,
            scheduler_enabled=False,
            rate_limit_enabled=False,
        )

        # Dashboard HTML contains Trend & Zamanlama tab
        home = TestClient(app).get("/")
        assert home.status_code == 200
        assert "Trend &amp; Zamanlama" in home.text

        admin_client = TestClient(app)
        assert (
            admin_client.post(
                "/api/auth/login",
                json={"username": "admin", "password": "AdminPass!2027"},
            ).status_code
            == 200
        )
        analyst_client = TestClient(app)
        assert (
            analyst_client.post(
                "/api/auth/login",
                json={"username": "analyst_u", "password": "AnalystPass!2027"},
            ).status_code
            == 200
        )
        viewer_client = TestClient(app)
        assert (
            viewer_client.post(
                "/api/auth/login",
                json={"username": "viewer_u", "password": "ViewerPass!2027"},
            ).status_code
            == 200
        )

        # 1. RBAC: viewer & analyst CANNOT create schedules (403 + AUTH_FORBIDDEN)
        sch_payload = {
            "name": "Saatlik SAST Taraması",
            "task_type": "sast",
            "target_path": str(target_dir),
            "interval_minutes": 60,
            "enabled": True,
        }
        for unpriv in (viewer_client, analyst_client):
            res = unpriv.post("/api/schedules", json=sch_payload)
            assert res.status_code == 403
            for h, v in SECURITY_HEADERS.items():
                assert res.headers.get(h) == v

        # 2. Admin rejects path traversal & interval < 5
        assert (
            admin_client.post(
                "/api/schedules",
                json={**sch_payload, "target_path": "../.env"},
            ).status_code
            == 400
        )
        assert (
            admin_client.post(
                "/api/schedules",
                json={**sch_payload, "interval_minutes": 2},
            ).status_code
            == 422
        )

        # 3. Admin creates schedule (201)
        create_res = admin_client.post("/api/schedules", json=sch_payload)
        assert create_res.status_code == 201
        sch = create_res.json()
        sch_id = sch["schedule_id"]
        assert sch_id.startswith("sch_")
        assert sch["task_type"] == "scan-code"

        # Viewer & analyst CAN list schedules and read analytics summary
        assert viewer_client.get("/api/schedules").status_code == 200
        assert viewer_client.get("/api/analytics/summary").status_code == 200
        assert analyst_client.get("/api/analytics/summary").status_code == 200

        # Viewer CANNOT trigger or delete -> 403 + AUTH_FORBIDDEN
        assert viewer_client.post(f"/api/schedules/{sch_id}/trigger").status_code == 403
        assert viewer_client.delete(f"/api/schedules/{sch_id}").status_code == 403
        # Analyst CANNOT delete -> 403 + AUTH_FORBIDDEN
        assert analyst_client.delete(f"/api/schedules/{sch_id}").status_code == 403

        forbidden = AuditLogger(db_path=audit_db).get_events(limit=20, status="AUTH_FORBIDDEN")
        assert len(forbidden) >= 5

        # 4. Analyst triggers first scan (clean baseline -> 0 findings, no webhook)
        trig1 = analyst_client.post(f"/api/schedules/{sch_id}/trigger")
        assert trig1.status_code == 202
        job1_id = trig1.json()["job"]["job_id"]
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            j = analyst_client.get(f"/api/jobs/{job1_id}").json()
            if j["status"] in {"completed", "failed"}:
                break
            time.sleep(0.1)
        assert j["status"] == "completed"
        assert len(webhook_payloads) == 0

        # Wait >= 1.1s so second report gets a distinct UTC second slug
        time.sleep(1.1)

        # 5. Introduce a NEW High vulnerability -> second trigger detects regression & fires webhook!
        app_file.write_text("def danger(x):\n    return eval(x)\n", encoding="utf-8")
        trig2 = analyst_client.post(f"/api/schedules/{sch_id}/trigger")
        assert trig2.status_code == 202
        job2_id = trig2.json()["job"]["job_id"]
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            j2 = analyst_client.get(f"/api/jobs/{job2_id}").json()
            if j2["status"] in {"completed", "failed"}:
                break
            time.sleep(0.1)
        assert j2["status"] == "completed"
        assert len(webhook_payloads) == 1
        assert "Regression" in webhook_payloads[0]["text"]
        assert "PY-EVAL" in webhook_payloads[0]["text"]

        # Analytics summary now reflects both reports & regressed trend
        an_res = viewer_client.get("/api/analytics/summary")
        assert an_res.status_code == 200
        an_data = an_res.json()
        assert an_data["total_reports"] == 2
        assert an_data["trend"] == "regressed"
        assert any(r["rule_id"] == "PY-EVAL" for r in an_data["top_rules"])

        # 6. Admin deletes schedule (200) -> subsequent delete returns 404
        assert admin_client.delete(f"/api/schedules/{sch_id}").status_code == 200
        assert admin_client.delete(f"/api/schedules/{sch_id}").status_code == 404


class TestV3Phase6SelfAudit:
    """Confirm V3 Phase 6 additions keep self-audit at 0 High/Medium findings."""

    def test_self_audit_passes_with_zero_high_or_medium_findings(self, tmp_path: Path) -> None:
        audit_logger = AuditLogger(db_path=tmp_path / "audit.db")
        verifier = VerificationAgent(llm_client=None, audit_logger=audit_logger, use_llm=False)

        for label, tool, scan_path in (
            ("src", CodeSecurityScanner(audit_logger=audit_logger), PROJECT_ROOT / "src"),
            (
                "requirements.txt",
                DependencyVulnerabilityScanner(audit_logger=audit_logger),
                PROJECT_ROOT / "requirements.txt",
            ),
        ):
            res = tool.run(str(scan_path))
            assert res.success is True
            ver = verifier.execute({"target": label, "findings": res.findings})
            blocking = [
                f
                for f in ver.findings
                if f.get("verified") and str(f.get("severity", "")).lower() in {"high", "medium"}
            ]
            assert blocking == [], f"Unexpected findings in {label}: {blocking}"
