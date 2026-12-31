"""Tests for Phase 8 (Local FastAPI Management Dashboard & API endpoints)."""

from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

# Ensure project root is on sys.path when invoked via bare `pytest`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.core.audit import AuditLogger
from src.core.memory import KnowledgeBase, MemoryEntry
from src.main import run_cli
from src.web.app import create_app


def _build_test_client(tmp_path: Path) -> tuple[TestClient, Path, AuditLogger, KnowledgeBase]:
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    audit_db = tmp_path / "logs" / "audit.db"
    memory_db = tmp_path / "logs" / "memory.db"

    audit_logger = AuditLogger(db_path=audit_db)
    kb = KnowledgeBase(db_path=memory_db)

    mock_llm = MagicMock()
    mock_llm.chat.return_value = "Mock Türkçe panel analiz özeti."

    web_app = create_app(
        reports_dir=reports_dir,
        audit_db=audit_db,
        memory_db=memory_db,
        llm_client=mock_llm,
    )
    return TestClient(web_app), reports_dir, audit_logger, kb


class TestWebDashboardEndpoints:
    """Tests for /, /api/status, /api/run, /api/reports, /api/memory, and /api/audit."""

    def test_root_serves_turkish_dashboard_html(self, tmp_path: Path) -> None:
        client, _, _, _ = _build_test_client(tmp_path)
        res = client.get("/")

        assert res.status_code == 200
        assert "text/html" in res.headers["content-type"]
        assert "Siber Ajan" in res.text
        assert "Yeni Analiz Başlat" in res.text
        assert "Hafıza Arama" in res.text
        assert "Denetim Kayıtları" in res.text

    def test_api_status_returns_counts_tools_and_last_audit(self, tmp_path: Path) -> None:
        client, reports_dir, audit_logger, kb = _build_test_client(tmp_path)
        (reports_dir / "sample_report.md").write_text("# Sample Report\n", encoding="utf-8")
        kb.add_entry(
            MemoryEntry(
                category="finding",
                target="app/main.py",
                rule_id="PY-EVAL",
                content="Insecure eval() usage",
                source="verification_agent",
                trust_score=0.9,
            )
        )
        audit_logger.log_event(
            agent_name="test_agent",
            action="status_check",
            target="local",
            status="COMPLETED",
            details="ok",
        )

        res = client.get("/api/status")
        assert res.status_code == 200
        data = res.json()

        assert data["status"] == "ok"
        assert data["bind_host"] == "127.0.0.1"
        assert data["tools_count"] == 7
        tool_names = {tool["name"] for tool in data["tools"]}
        assert {
            "code_security_scanner",
            "config_hardening_auditor",
            "passive_report_parser",
            "cloud_container_auditor",
            "forensics_artifact_analyzer",
            "os_security_auditor",
            "dependency_supply_chain_auditor",
        }.issubset(tool_names)
        assert data["reports_count"] == 1
        assert data["memory_count"] == 1
        assert data["last_audit_event"]["agent_name"] == "test_agent"

    def test_api_reports_lists_reads_and_blocks_path_traversal(self, tmp_path: Path) -> None:
        client, reports_dir, _, _ = _build_test_client(tmp_path)
        (reports_dir / "audit_report.md").write_text("# Güvenlik Raporu\nDetaylar.", encoding="utf-8")
        secret_outside = tmp_path / "secret.txt"
        secret_outside.write_text("TOP_SECRET_DATA", encoding="utf-8")

        list_res = client.get("/api/reports")
        assert list_res.status_code == 200
        list_data = list_res.json()
        assert list_data["count"] == 1
        assert list_data["reports"][0]["filename"] == "audit_report.md"

        get_res = client.get("/api/reports/audit_report.md")
        assert get_res.status_code == 200
        assert "Güvenlik Raporu" in get_res.json()["content"]

        # Path traversal attempts must be strictly blocked with HTTP 400
        for bad_path in (
            "/api/reports/..%2Fsecret.txt",
            "/api/reports/..%5Csecret.txt",
            "/api/reports/subdir/audit_report.md",
            "/api/reports/..secret.txt",
        ):
            traversal_res = client.get(bad_path)
            assert traversal_res.status_code == 400
            assert "TOP_SECRET_DATA" not in traversal_res.text

        # Missing legitimate report filename returns 404
        missing_res = client.get("/api/reports/nonexistent.md")
        assert missing_res.status_code == 404

    def test_api_run_executes_multi_agent_and_generates_report(self, tmp_path: Path) -> None:
        client, _, _, _ = _build_test_client(tmp_path)
        sample_repo = tmp_path / "target_app"
        sample_repo.mkdir()
        (sample_repo / "app.py").write_text(
            "def unsafe(x):\n    return eval(x)\n",
            encoding="utf-8",
        )

        res = client.post(
            "/api/run",
            json={
                "mode": "scan-code",
                "path": str(sample_repo),
                "multi_agent": True,
            },
        )
        assert res.status_code == 200
        body = res.json()
        assert body["status"] == "SUCCESS"
        assert body["multi_agent"] is True
        assert body["verified_count"] == 1
        assert body["report_filename"].endswith(".md")

        # Verify report is accessible via /api/reports/{filename}
        rep_res = client.get(f"/api/reports/{body['report_filename']}")
        assert rep_res.status_code == 200
        assert "PY-EVAL" in rep_res.json()["content"]

        # Non-existent path returns 400
        bad_res = client.post(
            "/api/run",
            json={
                "mode": "audit-config",
                "path": str(tmp_path / "missing_dir"),
                "multi_agent": True,
            },
        )
        assert bad_res.status_code == 400

    def test_api_memory_and_audit_endpoints(self, tmp_path: Path) -> None:
        client, _, audit_logger, kb = _build_test_client(tmp_path)

        kb.add_entry(
            MemoryEntry(
                category="finding",
                target="infra/Dockerfile",
                rule_id="CFG-DOCKER-ROOT-USER",
                content="Container runs as USER root.",
                source="verification_agent",
                trust_score=0.9,
            )
        )
        kb.add_entry(
            MemoryEntry(
                category="note",
                target="infra/Dockerfile",
                rule_id="LOW-TRUST-NOTE",
                content="Low confidence note about root.",
                source="manual",
                trust_score=0.2,
            )
        )
        audit_logger.log_event(
            agent_name="orchestrator_agent",
            action="orchestration",
            target="infra/Dockerfile",
            status="COMPLETED",
            details={"findings": 1},
        )

        mem_res = client.get("/api/memory", params={"q": "root", "min_trust": 0.5})
        assert mem_res.status_code == 200
        mem_data = mem_res.json()
        assert mem_data["count"] == 1
        assert mem_data["entries"][0]["rule_id"] == "CFG-DOCKER-ROOT-USER"

        audit_res = client.get("/api/audit", params={"limit": 50})
        assert audit_res.status_code == 200
        audit_data = audit_res.json()
        assert audit_data["count"] == 1
        assert audit_data["events"][0]["agent_name"] == "orchestrator_agent"


class TestCliWebFlag:
    """Verify `--web` binds uvicorn strictly to 127.0.0.1."""

    def test_cli_web_binds_only_localhost(self, tmp_path: Path) -> None:
        with patch("uvicorn.run") as mock_uvicorn:
            exit_code = run_cli(
                [
                    "--web",
                    "--port",
                    "8123",
                    "--output-dir",
                    str(tmp_path / "reports"),
                    "--audit-db",
                    str(tmp_path / "audit.db"),
                    "--memory-db",
                    str(tmp_path / "memory.db"),
                ]
            )

        assert exit_code == 0
        mock_uvicorn.assert_called_once()
        _, kwargs = mock_uvicorn.call_args
        assert kwargs["host"] == "127.0.0.1"
        assert kwargs["port"] == 8123
