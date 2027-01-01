"""Tests for Passive Local DevSecOps & Code Audit Tools (defense_tools + defense_runner)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

# Ensure project root is on sys.path when invoked via bare `pytest`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.core.audit import AuditLogger
from src.core.auth import AuthManager, hash_password
from src.core.llm_client import OmniRouteClient
from src.core.security_guard import SecurityGuard
from src.tools.defense_runner import DefenseRunnerError, DefenseToolRunner
from src.tools.defense_tools import DEFENSE_TOOL_PROFILES, detect_installed_tools
from src.web.app import SECURITY_HEADERS, create_app

EXPECTED_TOOL_IDS = {"semgrep", "gitleaks", "trivy", "bandit", "pip_audit"}


class TestDefenseToolsRegistryAndRunner:
    """Unit tests for registry, read-only installation detection, path guards, and shell=False execution."""

    def test_registry_and_detect_installed_tools_read_only(self) -> None:
        assert {p.id for p in DEFENSE_TOOL_PROFILES} == EXPECTED_TOOL_IDS
        assert all(p.risk_level == "passive" for p in DEFENSE_TOOL_PROFILES)

        detected = detect_installed_tools(
            which_fn=lambda exe: f"/usr/local/bin/{exe}" if exe in {"bandit", "trivy"} else None
        )
        assert len(detected) == 5
        by_id = {d["id"]: d for d in detected}
        assert by_id["bandit"]["installed"] is True
        assert by_id["trivy"]["installed"] is True
        assert by_id["semgrep"]["installed"] is False
        assert by_id["gitleaks"]["installed"] is False
        assert by_id["pip_audit"]["installed"] is False

    def test_blocks_path_traversal_outside_root_and_shell_metacharacters(
        self, tmp_path: Path
    ) -> None:
        project_dir = tmp_path / "workspace"
        (project_dir / "src").mkdir(parents=True)
        (tmp_path / "secret.txt").write_text("outside", encoding="utf-8")

        audit_logger = AuditLogger(db_path=tmp_path / "audit.db")
        runner = DefenseToolRunner(
            allowed_root=project_dir,
            audit_logger=audit_logger,
            security_guard=SecurityGuard(env_file=None),
            which_fn=lambda exe: f"/bin/{exe}",
        )

        for bad_path in (
            "../secret.txt",
            "..\\secret.txt",
            str(tmp_path / "secret.txt"),
            "src; whoami",
            "src && dir",
            "src | cat",
            "src`id`",
            "src$(id)",
        ):
            with pytest.raises(DefenseRunnerError):
                runner.run_tool(tool_id="bandit", target_path=bad_path)

        with pytest.raises(DefenseRunnerError):
            runner.run_tool(tool_id="unknown_scanner", target_path="src")

        events = audit_logger.get_events(limit=20)
        blocked = [e for e in events if e.action == "defense_tool_run" and e.status == "BLOCKED"]
        assert len(blocked) >= 8

    def test_not_installed_tool_returns_clean_status_and_manual_command(
        self, tmp_path: Path
    ) -> None:
        project_dir = tmp_path / "workspace"
        (project_dir / "src").mkdir(parents=True)

        audit_logger = AuditLogger(db_path=tmp_path / "audit.db")
        runner = DefenseToolRunner(
            allowed_root=project_dir,
            audit_logger=audit_logger,
            security_guard=SecurityGuard(env_file=None),
            which_fn=lambda _exe: None,
        )

        res = runner.run_tool(tool_id="semgrep", target_path="src")
        assert res["status"] == "NOT_INSTALLED"
        assert res["installed"] is False
        assert res["tool_id"] == "semgrep"
        assert "semgrep scan" in res["manual_command"]
        assert res["install_hint"]

        events = audit_logger.get_events(limit=5)
        assert any(e.action == "defense_tool_run" and e.status == "NOT_INSTALLED" for e in events)

    def test_mock_execution_enforces_shell_false_and_redacts_secrets(
        self, tmp_path: Path
    ) -> None:
        project_dir = tmp_path / "workspace"
        (project_dir / "src").mkdir(parents=True)
        (project_dir / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")

        captured_calls: list[tuple[list[str], dict]] = []

        def fake_run(argv, **kwargs):
            captured_calls.append((argv, kwargs))
            payload = {
                "results": [
                    {
                        "test_id": "B105",
                        "issue_text": "Possible secret sk-secret1234567890abcdef1234 found",
                    }
                ]
            }
            return SimpleNamespace(
                returncode=1,
                stdout=json.dumps(payload),
                stderr="",
            )

        audit_logger = AuditLogger(db_path=tmp_path / "audit.db")
        runner = DefenseToolRunner(
            allowed_root=project_dir,
            audit_logger=audit_logger,
            security_guard=SecurityGuard(env_file=None),
            which_fn=lambda exe: f"/usr/bin/{exe}",
            subprocess_run=fake_run,
        )

        res = runner.run_tool(tool_id="bandit", target_path="src")
        assert res["status"] == "COMPLETED"
        assert res["installed"] is True
        assert res["exit_code"] == 1
        assert res["findings_count"] == 1
        assert "sk-secret1234567890abcdef1234" not in res["output"]
        assert "***REDACTED***" in res["output"]

        assert len(captured_calls) == 1
        argv, kwargs = captured_calls[0]
        assert isinstance(argv, list)
        assert argv[0] == "/usr/bin/bandit"
        assert kwargs["shell"] is False

        events = audit_logger.get_events(limit=5)
        assert any(e.action == "defense_tool_run" and e.status == "COMPLETED" for e in events)


class TestDefenseToolsApiRbacAndIsolation:
    """Verify GET /api/defense-tools, POST /api/defense-tools/run, RBAC, UI tab, and Free Chat isolation."""

    def test_api_endpoints_rbac_ui_and_free_chat_isolation(self, tmp_path: Path) -> None:
        project_dir = tmp_path / "workspace"
        (project_dir / "src").mkdir(parents=True)
        audit_db = tmp_path / "logs" / "audit.db"

        def fake_run(argv, **kwargs):
            assert kwargs["shell"] is False
            return SimpleNamespace(
                returncode=0,
                stdout=json.dumps({"results": []}),
                stderr="",
            )

        mock_runner = DefenseToolRunner(
            allowed_root=project_dir,
            audit_logger=AuditLogger(db_path=audit_db),
            security_guard=SecurityGuard(env_file=None),
            which_fn=lambda exe: f"/usr/bin/{exe}" if exe == "bandit" else None,
            subprocess_run=fake_run,
        )

        client_llm = OmniRouteClient(
            strong_model="mock-strong",
            fallback_models=[],
            audit_logger=AuditLogger(db_path=audit_db),
        )
        client_llm.client = SimpleNamespace(
            chat=SimpleNamespace(
                completions=SimpleNamespace(
                    create=lambda **_kw: SimpleNamespace(
                        choices=[SimpleNamespace(message=SimpleNamespace(content="Serbest yanıt"))],
                        usage=SimpleNamespace(prompt_tokens=10, completion_tokens=5, total_tokens=15),
                    )
                )
            ),
            models=SimpleNamespace(list=lambda **_kw: SimpleNamespace(data=[])),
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
            signing_key="defense-tools-rbac-key",
            load_env=False,
        )

        app = create_app(
            reports_dir=tmp_path / "reports",
            audit_db=audit_db,
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            llm_client=client_llm,
            auth_manager=auth_mgr,
            defense_allowed_root=project_dir,
            defense_runner=mock_runner,
            rate_limit_enabled=False,
        )

        # Dashboard HTML contains Kod & Bağımlılık Denetimi tab
        html = TestClient(app).get("/").text
        for marker in (
            'data-tab="defense-tools"',
            "Kod &amp; Bağımlılık Denetimi",
            "panel-defense-tools",
            "/api/defense-tools",
            "/api/defense-tools/run",
            "Denetimi Başlat",
        ):
            assert marker in html

        # Viewer can list tools (200) but cannot run them (403)
        viewer = TestClient(app)
        assert (
            viewer.post(
                "/api/auth/login",
                json={"username": "viewer_u", "password": "ViewerPass!2027"},
            ).status_code
            == 200
        )
        list_res = viewer.get("/api/defense-tools")
        assert list_res.status_code == 200
        for h, v in SECURITY_HEADERS.items():
            assert list_res.headers.get(h) == v
        assert list_res.json()["count"] == 5
        assert list_res.json()["installed_count"] == 1
        assert (
            viewer.post(
                "/api/defense-tools/run",
                json={"tool_id": "bandit", "target_path": "src"},
            ).status_code
            == 403
        )

        # Analyst can run installed tool (200), gets NOT_INSTALLED cleanly, and path traversal -> 400
        analyst = TestClient(app)
        assert (
            analyst.post(
                "/api/auth/login",
                json={"username": "analyst_u", "password": "AnalystPass!2027"},
            ).status_code
            == 200
        )
        ok_res = analyst.post(
            "/api/defense-tools/run",
            json={"tool_id": "bandit", "target_path": "src"},
        )
        assert ok_res.status_code == 200
        assert ok_res.json()["status"] == "COMPLETED"
        assert ok_res.json()["findings_count"] == 0

        missing_res = analyst.post(
            "/api/defense-tools/run",
            json={"tool_id": "gitleaks", "target_path": "src"},
        )
        assert missing_res.status_code == 200
        assert missing_res.json()["status"] == "NOT_INSTALLED"

        bad_path_res = analyst.post(
            "/api/defense-tools/run",
            json={"tool_id": "bandit", "target_path": "../.env"},
        )
        assert bad_path_res.status_code == 400

        # Serbest Sohbet remains completely isolated and unaffected
        free_res = analyst.post(
            "/api/chat/free",
            json={"message": "Merhaba", "session_id": "free_def_iso"},
        )
        assert free_res.status_code == 200
        assert free_res.json()["answer"] == "Serbest yanıt"
