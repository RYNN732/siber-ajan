"""Tests for V3 Phase 2: /api/health endpoint, hardened Dockerfile, .dockerignore, and docker-compose.yml."""

from __future__ import annotations

import sys
from pathlib import Path

import yaml
from fastapi.testclient import TestClient

# Ensure project root is on sys.path when invoked via bare `pytest`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.core.audit import AuditLogger
from src.core.auth import AuthManager, hash_password
from src.reporting.pdf_exporter import _FONT_CANDIDATES, _find_ttf_pair
from src.tools.cloud_auditor import CloudContainerAuditor
from src.tools.config_auditor import ConfigHardeningAuditor
from src.web.app import SECURITY_HEADERS, create_app


class TestHealthcheckEndpoint:
    """Verify GET /api/health works unauthenticated (even with AUTH_ENABLED=true) and leaks nothing."""

    def test_health_endpoint_returns_minimal_200_even_when_auth_enabled(
        self, tmp_path: Path
    ) -> None:
        reports_dir = tmp_path / "reports"
        reports_dir.mkdir(parents=True, exist_ok=True)

        auth_mgr = AuthManager(
            enabled=True,
            username="admin",
            credential_hash=hash_password("HealthAuth!2027", iterations=20_000),
            signing_key="healthcheck-test-signing-key",
            load_env=False,
        )
        app = create_app(
            reports_dir=reports_dir,
            audit_db=tmp_path / "logs" / "audit.db",
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            auth_manager=auth_mgr,
        )
        client = TestClient(app)

        # Protected route still demands auth (401)
        assert client.get("/api/status").status_code == 401

        # /api/health is exempt and returns minimal non-sensitive JSON + security headers
        res = client.get("/api/health", headers={"Host": "127.0.0.1:8000"})
        assert res.status_code == 200
        body = res.json()
        assert body["status"] == "ok"
        assert "version" in body
        assert set(body.keys()) == {"status", "version"}

        for header, expected_val in SECURITY_HEADERS.items():
            assert res.headers.get(header) == expected_val


class TestHardenedDockerConfiguration:
    """Verify Dockerfile, .dockerignore, docker-compose.yml, Linux TTF discovery, and self-audit."""

    def test_dockerfile_contains_non_root_user_dejavu_fonts_and_healthcheck(self) -> None:
        dockerfile_path = PROJECT_ROOT / "Dockerfile"
        assert dockerfile_path.is_file()
        content = dockerfile_path.read_text(encoding="utf-8")

        assert "FROM python:3.11-slim" in content
        assert "fonts-dejavu-core" in content
        assert "USER appuser" in content
        assert "USER root" not in content
        assert "HEALTHCHECK" in content
        assert "/api/health" in content
        assert "/app/logs" in content and "/app/reports" in content

        # Verify DejaVu Linux font path is included in pdf_exporter candidates
        assert any("DejaVuSans.ttf" in reg for reg, _ in _FONT_CANDIDATES)

    def test_pdf_exporter_discovers_linux_dejavu_font_pair(self, tmp_path: Path) -> None:
        fake_reg = tmp_path / "DejaVuSans.ttf"
        fake_bold = tmp_path / "DejaVuSans-Bold.ttf"
        fake_reg.write_bytes(b"fake-ttf-regular")
        fake_bold.write_bytes(b"fake-ttf-bold")

        reg, bold = _find_ttf_pair(
            candidates=[
                ("/nonexistent/font.ttf", "/nonexistent/font-bold.ttf"),
                (str(fake_reg), str(fake_bold)),
            ]
        )
        assert reg == str(fake_reg)
        assert bold == str(fake_bold)

    def test_dockerignore_excludes_secrets_runtime_and_tests(self) -> None:
        dockerignore_path = PROJECT_ROOT / ".dockerignore"
        assert dockerignore_path.is_file()
        lines = {
            line.strip()
            for line in dockerignore_path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        }

        for required_pattern in (
            ".env",
            ".venv/",
            ".git/",
            "logs/",
            "reports/",
            "*.db",
            "__pycache__/",
            "tests/",
        ):
            assert required_pattern in lines, f"Missing '{required_pattern}' in .dockerignore"

    def test_docker_compose_enforces_localhost_binding_and_container_hardening(self) -> None:
        compose_path = PROJECT_ROOT / "docker-compose.yml"
        assert compose_path.is_file()
        data = yaml.safe_load(compose_path.read_text(encoding="utf-8"))

        assert isinstance(data, dict) and "services" in data
        svc = data["services"]["siber-ajan"]

        assert svc["ports"] == ["127.0.0.1:8000:8000"]
        assert ".env" in svc["env_file"]
        assert "./logs:/app/logs" in svc["volumes"]
        assert "./reports:/app/reports" in svc["volumes"]
        assert "no-new-privileges:true" in svc["security_opt"]
        assert "ALL" in svc["cap_drop"]
        assert svc["restart"] == "unless-stopped"
        assert svc.get("privileged") is not True
        assert svc.get("network_mode") != "host"

    def test_self_audit_scanners_report_zero_high_or_medium_on_dockerfile_and_compose(
        self, tmp_path: Path
    ) -> None:
        audit_logger = AuditLogger(db_path=tmp_path / "audit.db")

        cfg_result = ConfigHardeningAuditor(audit_logger=audit_logger).run(
            str(PROJECT_ROOT / "Dockerfile")
        )
        assert cfg_result.success is True
        cfg_high_med = [
            f
            for f in cfg_result.findings
            if str(f.get("severity", "")).lower() in {"high", "medium"}
        ]
        assert cfg_high_med == []

        cloud_result = CloudContainerAuditor(audit_logger=audit_logger).run(
            str(PROJECT_ROOT / "docker-compose.yml")
        )
        assert cloud_result.success is True
        cloud_high_med = [
            f
            for f in cloud_result.findings
            if str(f.get("severity", "")).lower() in {"high", "medium"}
        ]
        assert cloud_high_med == []
