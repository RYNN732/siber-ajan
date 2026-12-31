"""Tests for V2 Phase 4: Web Self-Hardening, DNS Rebinding Protection, and Self-Audit."""

from __future__ import annotations

import sys
from pathlib import Path

from fastapi.testclient import TestClient

# Ensure project root is on sys.path when invoked via bare `pytest`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.agents.verification_agent import VerificationAgent
from src.core.audit import AuditLogger
from src.tools.code_scanner import CodeSecurityScanner
from src.tools.dependency_scanner import DependencyVulnerabilityScanner
from src.web.app import SECURITY_HEADERS, create_app


def _make_app(tmp_path: Path, *, max_request_bytes: int | None = None):
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    kwargs = {
        "reports_dir": reports_dir,
        "audit_db": tmp_path / "logs" / "audit.db",
        "memory_db": tmp_path / "logs" / "memory.db",
        "chat_db": tmp_path / "logs" / "chat_history.db",
    }
    if max_request_bytes is not None:
        kwargs["max_request_bytes"] = max_request_bytes
    return create_app(**kwargs)


class TestWebSecurityHeadersAndDnsRebinding:
    """Verify mandatory security headers, Host header validation, size limits, and safe errors."""

    def test_security_headers_attached_to_html_json_and_error_responses(
        self, tmp_path: Path
    ) -> None:
        app = _make_app(tmp_path)
        client = TestClient(app)

        for url, expected_status in (
            ("/", 200),
            ("/api/status", 200),
            ("/api/reports/does_not_exist.md", 404),
            ("/api/reports/..%2F.env", 400),
        ):
            res = client.get(url, headers={"Host": "127.0.0.1:8000"})
            assert res.status_code == expected_status
            for header, expected_val in SECURITY_HEADERS.items():
                assert res.headers.get(header) == expected_val

    def test_host_header_allows_only_localhost_and_blocks_dns_rebinding(
        self, tmp_path: Path
    ) -> None:
        app = _make_app(tmp_path)
        client = TestClient(app)

        # Allowed loopback Host headers (with and without ports)
        for valid_host in (
            "localhost",
            "localhost:8000",
            "127.0.0.1",
            "127.0.0.1:8000",
            "[::1]",
            "[::1]:8000",
        ):
            res = client.get("/api/status", headers={"Host": valid_host})
            assert res.status_code == 200, f"Expected 200 for valid host {valid_host}"

        # Spoofed / DNS rebinding / external Host headers must be rejected with 403
        for spoofed_host in (
            "evil.com",
            "evil.com:8000",
            "localhost.evil.com",
            "127.0.0.1.attacker.io",
            "169.254.169.254",
            "192.168.1.10:8000",
            "localhost:99999",
            "127.0.0.1, evil.com",
        ):
            res = client.get("/api/status", headers={"Host": spoofed_host})
            assert res.status_code == 403, f"Expected 403 for spoofed host {spoofed_host}"
            for header, expected_val in SECURITY_HEADERS.items():
                assert res.headers.get(header) == expected_val

    def test_request_body_size_limit_returns_413_with_security_headers(
        self, tmp_path: Path
    ) -> None:
        app = _make_app(tmp_path, max_request_bytes=256)
        client = TestClient(app)

        oversized_payload = {"question": "A" * 1024, "tool_output": "", "session_id": "test"}
        res = client.post(
            "/api/chat",
            json=oversized_payload,
            headers={"Host": "127.0.0.1:8000"},
        )
        assert res.status_code == 413
        for header, expected_val in SECURITY_HEADERS.items():
            assert res.headers.get(header) == expected_val

    def test_error_responses_never_leak_stack_trace_or_local_paths(
        self, tmp_path: Path
    ) -> None:
        app = _make_app(tmp_path)

        @app.get("/api/_test_boom")
        def _boom() -> dict[str, str]:
            raise RuntimeError(
                r"Internal crash at C:\Users\admin\secret_dir\db.py with sk-secret1234567890abcdef1234"
            )

        client = TestClient(app, raise_server_exceptions=False)

        # 1. Unhandled exception must return generic 500 without traceback/path/secret
        res = client.get("/api/_test_boom", headers={"Host": "127.0.0.1:8000"})
        assert res.status_code == 500
        body = res.text
        assert "Traceback" not in body
        assert "RuntimeError" not in body
        assert r"C:\Users\admin" not in body
        assert "sk-secret1234567890abcdef1234" not in body
        for header, expected_val in SECURITY_HEADERS.items():
            assert res.headers.get(header) == expected_val

        # 2. Missing local path error on /api/run must not echo raw local path
        missing_path = str(tmp_path / "sensitive_local_dir" / "secret_target")
        bad_res = client.post(
            "/api/run",
            json={"mode": "scan-code", "path": missing_path, "multi_agent": True},
            headers={"Host": "127.0.0.1:8000"},
        )
        assert bad_res.status_code == 400
        assert "sensitive_local_dir" not in bad_res.text


class TestSelfAuditCleanBaseline:
    """Dogfooding verification: src/ and requirements.txt pass SAST + Offline SCA cleanly."""

    def test_project_src_and_requirements_have_zero_high_or_medium_findings(
        self, tmp_path: Path
    ) -> None:
        audit_logger = AuditLogger(db_path=tmp_path / "audit.db")
        verifier = VerificationAgent(llm_client=None, audit_logger=audit_logger, use_llm=False)

        sast_res = CodeSecurityScanner(audit_logger=audit_logger).run(str(PROJECT_ROOT / "src"))
        assert sast_res.success is True
        verified_sast = verifier.execute({"target": "src", "findings": sast_res.findings})
        high_or_med_sast = [
            f
            for f in verified_sast.findings
            if f.get("verified") and str(f.get("severity", "")).lower() in {"high", "medium"}
        ]
        assert high_or_med_sast == []

        sca_res = DependencyVulnerabilityScanner(audit_logger=audit_logger).run(
            str(PROJECT_ROOT / "requirements.txt")
        )
        assert sca_res.success is True
        verified_sca = verifier.execute(
            {"target": "requirements.txt", "findings": sca_res.findings}
        )
        high_or_med_sca = [
            f
            for f in verified_sca.findings
            if f.get("verified") and str(f.get("severity", "")).lower() in {"high", "medium"}
        ]
        assert high_or_med_sca == []
