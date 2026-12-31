"""Tests for V3 Phase 5: SSRF-Protected Webhook Notifier & Async Background Job Queue."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient

# Ensure project root is on sys.path when invoked via bare `pytest`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.agents.verification_agent import VerificationAgent
from src.core.audit import AuditLogger
from src.core.auth import AuthManager, hash_password
from src.core.notifier import SSRFBlockedError, WebhookNotifier
from src.core.security_guard import SecurityGuard
from src.tools.code_scanner import CodeSecurityScanner
from src.tools.dependency_scanner import DependencyVulnerabilityScanner
from src.web.app import SECURITY_HEADERS, create_app


class TestWebhookSSRFProtection:
    """Verify strict HTTPS-only, IP-level SSRF blocking, host allowlist, and secret redaction."""

    def test_blocks_http_loopback_private_metadata_dns_rebinding_and_disallowed_hosts(
        self, tmp_path: Path
    ) -> None:
        audit_db = tmp_path / "audit.db"
        audit_logger = AuditLogger(db_path=audit_db)
        mock_post = MagicMock()

        notifier = WebhookNotifier(
            enabled=True,
            allowed_hosts=[],
            min_severity="HIGH",
            audit_logger=audit_logger,
            security_guard=SecurityGuard(env_file=None),
            dns_resolver=lambda host, port: ["93.184.216.34"],
            http_post=mock_post,
            load_env=False,
        )

        # 1. Direct SSRF & non-HTTPS URLs must be rejected and logged as SSRF_BLOCKED
        blocked_urls = [
            "http://hooks.slack.com/services/T00/B00/XXX",
            "https://127.0.0.1/hook",
            "https://localhost/hook",
            "https://169.254.169.254/latest/meta-data/iam",
            "https://10.0.0.1/internal",
            "https://172.16.10.5/internal",
            "https://192.168.1.50/internal",
            "https://[::1]/hook",
            "https://user:pass@hooks.slack.com/services/x",
        ]
        for bad_url in blocked_urls:
            with pytest.raises(SSRFBlockedError):
                notifier.validate_url(bad_url)

        mock_post.assert_not_called()
        ssrf_events = audit_logger.get_events(limit=30, status="SSRF_BLOCKED")
        assert len(ssrf_events) == len(blocked_urls)

        # 2. DNS resolving a public-looking hostname to private/metadata IP must be blocked
        rebinding_notifier = WebhookNotifier(
            enabled=True,
            allowed_hosts=["hooks.slack.com"],
            audit_logger=audit_logger,
            security_guard=SecurityGuard(env_file=None),
            dns_resolver=lambda host, port: ["169.254.169.254"],
            http_post=mock_post,
            load_env=False,
        )
        with pytest.raises(SSRFBlockedError):
            rebinding_notifier.validate_url("https://hooks.slack.com/services/test")

        # 3. Disallowed host outside WEBHOOK_ALLOWED_HOSTS must be blocked
        allowlist_notifier = WebhookNotifier(
            enabled=True,
            allowed_hosts=["discord.com", "hooks.slack.com"],
            audit_logger=audit_logger,
            security_guard=SecurityGuard(env_file=None),
            dns_resolver=lambda host, port: ["93.184.216.34"],
            http_post=mock_post,
            load_env=False,
        )
        with pytest.raises(SSRFBlockedError):
            allowlist_notifier.validate_url("https://evil.example.com/webhook")

    def test_valid_webhook_redacts_secrets_disables_redirects_and_respects_threshold(
        self, tmp_path: Path
    ) -> None:
        audit_logger = AuditLogger(db_path=tmp_path / "audit.db")
        captured: dict[str, object] = {}

        def fake_post(url, **kwargs):
            captured["url"] = url
            captured["kwargs"] = kwargs
            resp = MagicMock()
            resp.status_code = 200
            return resp

        notifier = WebhookNotifier(
            enabled=True,
            webhook_url="https://hooks.slack.com/services/T0/B0/DEMO",
            allowed_hosts=["discord.com", "hooks.slack.com"],
            min_severity="HIGH",
            timeout_seconds=5.0,
            audit_logger=audit_logger,
            security_guard=SecurityGuard(env_file=None),
            dns_resolver=lambda host, port: ["54.230.10.20"],
            http_post=fake_post,
            load_env=False,
        )

        # Below threshold (no High findings) -> skipped without HTTP call
        skip_res = notifier.send_alert(
            target="app/main.py",
            summary="Only medium issue found.",
            risk_distribution={"high": 0, "medium": 2, "low": 1},
            report_name="rep.md",
            job_id="job_skip",
        )
        assert skip_res["sent"] is False
        assert skip_res["reason"] == "below_severity_threshold"
        assert "url" not in captured

        # Meets threshold (High > 0) -> sent with redacted payload, timeout=5.0, follow_redirects=False
        send_res = notifier.send_alert(
            target="app/auth.py",
            summary="Leaked key sk-secret1234567890abcdef1234 and Bearer eyJhbGciOiJIUzI1NiJ9.token",
            risk_distribution={"high": 1, "medium": 0, "low": 0},
            report_name="audit_auth.md",
            job_id="job_123456",
        )
        assert send_res["sent"] is True
        assert send_res["status_code"] == 200
        assert captured["url"] == "https://hooks.slack.com/services/T0/B0/DEMO"

        kwargs = captured["kwargs"]
        assert kwargs["timeout"] == 5.0
        assert kwargs["follow_redirects"] is False

        payload_json = json.dumps(kwargs["json"], ensure_ascii=False)
        assert "sk-secret1234567890abcdef1234" not in payload_json
        assert "eyJhbGciOiJIUzI1NiJ9.token" not in payload_json
        assert "***REDACTED***" in payload_json
        assert "content" in kwargs["json"] and "text" in kwargs["json"]


class TestAsyncJobQueueAndRbac:
    """Verify /api/jobs/run, /api/jobs/{job_id}, webhook trigger, UI checkbox, and RBAC."""

    def test_async_job_lifecycle_triggers_webhook_and_enforces_viewer_rbac(
        self, tmp_path: Path
    ) -> None:
        reports_dir = tmp_path / "reports"
        reports_dir.mkdir(parents=True)
        audit_db = tmp_path / "logs" / "audit.db"

        vuln_dir = tmp_path / "vuln_project"
        vuln_dir.mkdir()
        (vuln_dir / "service.py").write_text(
            "def run_cmd(x):\n    return eval(x)\n",
            encoding="utf-8",
        )

        webhook_calls: list[dict[str, object]] = []

        def fake_post(url, **kwargs):
            webhook_calls.append({"url": url, "json": kwargs["json"]})
            resp = MagicMock()
            resp.status_code = 204
            return resp

        notifier = WebhookNotifier(
            enabled=True,
            webhook_url="https://discord.com/api/webhooks/123/demo",
            allowed_hosts=["discord.com"],
            min_severity="HIGH",
            audit_db=audit_db,
            security_guard=SecurityGuard(env_file=None),
            dns_resolver=lambda host, port: ["162.159.135.232"],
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
            signing_key="jobs-rbac-test-key",
            load_env=False,
        )
        mock_llm = MagicMock()
        mock_llm.chat.return_value = "Mock arka plan analiz özeti."

        app = create_app(
            reports_dir=reports_dir,
            audit_db=audit_db,
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            jobs_db=tmp_path / "logs" / "jobs.db",
            llm_client=mock_llm,
            auth_manager=auth_mgr,
            webhook_notifier=notifier,
            rate_limit_enabled=False,
        )

        # Dashboard HTML exposes async option
        anon_client = TestClient(app)
        home = anon_client.get("/")
        assert home.status_code == 200
        assert "Arka Planda Çalıştır (Asenkron)" in home.text

        # 1. Viewer cannot enqueue background jobs -> 403 + AUTH_FORBIDDEN
        viewer_client = TestClient(app)
        assert (
            viewer_client.post(
                "/api/auth/login",
                json={"username": "viewer_u", "password": "ViewerPass!2027"},
            ).status_code
            == 200
        )
        denied = viewer_client.post(
            "/api/jobs/run",
            json={"mode": "scan-code", "path": str(vuln_dir), "multi_agent": True},
        )
        assert denied.status_code == 403
        for header, expected_val in SECURITY_HEADERS.items():
            assert denied.headers.get(header) == expected_val
        assert any(
            ev.target == "/api/jobs/run"
            for ev in AuditLogger(db_path=audit_db).get_events(limit=10, status="AUTH_FORBIDDEN")
        )
        # Viewer CAN read job list
        assert viewer_client.get("/api/jobs").status_code == 200

        # 2. Analyst enqueues job -> 202 Accepted -> completes -> triggers WebhookNotifier
        analyst_client = TestClient(app)
        assert (
            analyst_client.post(
                "/api/auth/login",
                json={"username": "analyst_u", "password": "AnalystPass!2027"},
            ).status_code
            == 200
        )
        enqueue_res = analyst_client.post(
            "/api/jobs/run",
            json={"mode": "scan-code", "path": str(vuln_dir), "multi_agent": True},
        )
        assert enqueue_res.status_code == 202
        job_data = enqueue_res.json()
        job_id = job_data["job_id"]
        assert job_id.startswith("job_")
        assert job_data["status"] in {"queued", "running", "completed"}

        # Poll until completed (up to 10s)
        deadline = time.monotonic() + 10.0
        final_job = job_data
        while time.monotonic() < deadline:
            poll_res = analyst_client.get(f"/api/jobs/{job_id}")
            assert poll_res.status_code == 200
            final_job = poll_res.json()
            if final_job["status"] in {"completed", "failed"}:
                break
            time.sleep(0.1)

        assert final_job["status"] == "completed"
        assert final_job["finished_at"] is not None
        assert final_job["report_name"] and final_job["report_name"].endswith(".md")
        assert final_job["metrics"]["verified_count"] >= 1
        assert final_job["metrics"]["webhook_notified"] is True
        assert len(webhook_calls) == 1

        # GET /api/jobs lists the completed job; unknown job returns 404
        list_res = analyst_client.get("/api/jobs")
        assert list_res.status_code == 200
        assert any(j["job_id"] == job_id for j in list_res.json()["jobs"])
        assert analyst_client.get("/api/jobs/job_nonexistent").status_code == 404


class TestV3Phase5SelfAudit:
    """Confirm V3 Phase 5 additions keep self-audit at 0 High/Medium findings."""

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
