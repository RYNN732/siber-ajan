"""Unit tests for ToolRegistry, CodeSecurityScanner, and CLI --scan-code mode."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

# Ensure project root is on sys.path when invoked via bare `pytest`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.core.audit import AuditLogger
from src.main import run_cli
from src.tools.base import BaseTool, ToolRegistry, ToolResult
from src.tools.code_scanner import CodeSecurityScanner


class _DummyTool(BaseTool):
    """Minimal concrete tool used for ToolRegistry tests."""

    @property
    def name(self) -> str:
        return "dummy_tool"

    @property
    def description(self) -> str:
        return "Dummy tool for testing registry behavior."

    def run(self, target: str, **kwargs: Any) -> ToolResult:
        return ToolResult(
            tool_name=self.name,
            target=target,
            success=True,
            findings=[],
            raw_output="ok",
            error=None,
            duration_ms=1,
        )


class TestToolRegistry:
    """Tests for tool registration, lookup, and listing."""

    def test_register_get_and_list_tools(self) -> None:
        registry = ToolRegistry()
        tool = _DummyTool()

        registry.register(tool)

        assert registry.get_tool("dummy_tool") is tool
        listed = registry.list_tools()
        assert listed == [
            {
                "name": "dummy_tool",
                "description": "Dummy tool for testing registry behavior.",
            }
        ]

    def test_duplicate_and_missing_tool_errors(self) -> None:
        registry = ToolRegistry()
        tool = _DummyTool()
        registry.register(tool)

        with pytest.raises(ValueError):
            registry.register(tool)

        # Overwrite should succeed explicitly
        registry.register(tool, overwrite=True)

        with pytest.raises(KeyError):
            registry.get_tool("nonexistent_tool")

        with pytest.raises(TypeError):
            registry.register("not_a_tool")  # type: ignore[arg-type]


class TestCodeSecurityScanner:
    """Tests for static secret detection, Python AST checks, and audit logging."""

    def test_detects_hardcoded_secrets_and_insecure_python_patterns(self, tmp_path: Path) -> None:
        sample_dir = tmp_path / "sample_app"
        sample_dir.mkdir()
        vulnerable_file = sample_dir / "vulnerable.py"
        vulnerable_file.write_text(
            "\n".join(
                [
                    "import pickle",
                    "import subprocess",
                    "import yaml",
                    "",
                    'API_KEY = "sk-test1234567890abcdef123456"',
                    'DB_PASSWORD = "SuperSecretPassword123!"',
                    "",
                    "def run_unsafe(user_input, raw_bytes, raw_yaml):",
                    "    result = eval(user_input)",
                    "    exec('print(1)')",
                    "    subprocess.run(user_input, shell=True)",
                    "    obj = pickle.loads(raw_bytes)",
                    "    cfg = yaml.load(raw_yaml)",
                    "    safe_cfg = yaml.load(raw_yaml, Loader=yaml.SafeLoader)",
                    "    safe_proc = subprocess.run(['echo', 'ok'], shell=False)",
                    "    return result, obj, cfg, safe_cfg, safe_proc",
                ]
            )
            + "\n",
            encoding="utf-8",
        )

        db_path = tmp_path / "logs" / "audit.db"
        audit_logger = AuditLogger(db_path=db_path)
        scanner = CodeSecurityScanner(audit_logger=audit_logger)

        result = scanner.run(str(sample_dir))

        assert isinstance(result, ToolResult)
        assert result.tool_name == "code_security_scanner"
        assert result.success is True
        assert result.error is None
        assert result.duration_ms >= 0

        rule_ids = {finding["rule_id"] for finding in result.findings}
        assert "SECRET-TOKEN-PREFIX" in rule_ids
        assert "SECRET-HARDCODED-CREDENTIAL" in rule_ids
        assert "PY-EVAL" in rule_ids
        assert "PY-EXEC" in rule_ids
        assert "PY-SHELL-TRUE" in rule_ids
        assert "PY-PICKLE-LOADS" in rule_ids
        assert "PY-YAML-LOAD" in rule_ids

        # Verify standardized finding schema and exact line numbers
        required_keys = {"severity", "file", "line", "rule_id", "recommendation"}
        for finding in result.findings:
            assert required_keys.issubset(finding.keys())
            assert finding["severity"] in {"high", "medium", "low"}
            assert finding["file"] == "vulnerable.py"
            assert isinstance(finding["line"], int) and finding["line"] > 0
            assert finding["recommendation"]

        # Safe yaml.load(Loader=yaml.SafeLoader) on line 14 and shell=False on line 15 must NOT trigger
        yaml_lines = [f["line"] for f in result.findings if f["rule_id"] == "PY-YAML-LOAD"]
        shell_lines = [f["line"] for f in result.findings if f["rule_id"] == "PY-SHELL-TRUE"]
        assert yaml_lines == [13]
        assert shell_lines == [11]

        # Verify AuditLogger captured STARTED and COMPLETED
        events = audit_logger.get_events()
        statuses = [event.status for event in events]
        assert "STARTED" in statuses
        assert "COMPLETED" in statuses

    def test_clean_directory_returns_no_findings(self, tmp_path: Path) -> None:
        clean_dir = tmp_path / "clean_app"
        clean_dir.mkdir()
        (clean_dir / "safe.py").write_text(
            "import os\n"
            "import subprocess\n"
            "API_KEY = os.getenv('API_KEY', '')\n"
            "def list_files():\n"
            "    return subprocess.run(['ls'], shell=False)\n",
            encoding="utf-8",
        )

        audit_logger = AuditLogger(db_path=tmp_path / "audit.db")
        scanner = CodeSecurityScanner(audit_logger=audit_logger)

        result = scanner.run(str(clean_dir))
        assert result.success is True
        assert result.findings == []

    def test_nonexistent_path_returns_failure_and_logs_failed(self, tmp_path: Path) -> None:
        missing_dir = tmp_path / "does_not_exist"
        audit_logger = AuditLogger(db_path=tmp_path / "audit.db")
        scanner = CodeSecurityScanner(audit_logger=audit_logger)

        result = scanner.run(str(missing_dir))
        assert result.success is False
        assert result.error is not None

        events = audit_logger.get_events()
        assert any(event.status == "FAILED" for event in events)

    def test_single_file_vuln_test_detects_sqli_popen_token_and_flask_debug(
        self, tmp_path: Path
    ) -> None:
        from unittest.mock import MagicMock
        from src.agents.orchestrator import OrchestratorAgent

        vuln_file = tmp_path / "vuln_test.py"
        vuln_file.write_text(
            "import os\n"
            "import sqlite3\n"
            "from flask import Flask, request\n\n"
            "app = Flask(__name__)\n"
            'ADMIN_TOKEN = "super_secret_admin_12345"\n\n'
            "def login(user, pwd):\n"
            '    conn = sqlite3.connect("users.db")\n'
            "    query = f\"SELECT * FROM users WHERE username = '{user}' AND password = '{pwd}'\"\n"
            "    return conn.execute(query).fetchone()\n\n"
            "def admin_ping(ip):\n"
            '    return os.popen("ping -c 1 " + ip).read()\n\n'
            'if __name__ == "__main__":\n'
            '    app.run(host="0.0.0.0", port=5000, debug=True)\n',
            encoding="utf-8",
        )

        audit_logger = AuditLogger(db_path=tmp_path / "logs" / "audit.db")
        mock_llm = MagicMock()
        mock_llm.chat.return_value = "Tek dosya full-audit özeti."

        orchestrator = OrchestratorAgent(llm_client=mock_llm, audit_logger=audit_logger)
        result = orchestrator.run(
            {
                "full_audit": True,
                "full_audit_path": str(vuln_file),
                "output_dir": str(tmp_path / "reports"),
            }
        )

        assert result.status == "SUCCESS"
        verified_rules = {f["rule_id"] for f in result.findings}
        assert "SECRET-HARDCODED-CREDENTIAL" in verified_rules
        assert "PY-SQL-INJECTION" in verified_rules
        assert "PY-OS-POPEN" in verified_rules
        assert "PY-FLASK-DEBUG-TRUE" in verified_rules
        assert "PY-BIND-ALL-INTERFACES" in verified_rules
        assert result.metadata["verified_count"] >= 5
        assert result.metadata["false_positive_count"] == 0


class TestCliCodeScanWorkflow:
    """Integration test for `src/main.py --scan-code`."""

    def test_cli_scan_code_generates_turkish_report_and_logs_audit(self, tmp_path: Path) -> None:
        target_dir = tmp_path / "demo_repo"
        target_dir.mkdir()
        (target_dir / "app.py").write_text(
            'API_KEY = "sk-demo1234567890abcdef1234"\n'
            "def calc(expr):\n"
            "    return eval(expr)\n",
            encoding="utf-8",
        )

        db_path = tmp_path / "audit.db"
        reports_dir = tmp_path / "reports"
        mock_report = "## Yönetici Özeti\nTespit edilen bulgular için çözüm önerileri."

        with patch("src.main.OmniRouteClient.chat", return_value=mock_report) as mock_chat:
            exit_code = run_cli(
                [
                    "--scan-code",
                    str(target_dir),
                    "--audit-db",
                    str(db_path),
                    "--output-dir",
                    str(reports_dir),
                ]
            )

        assert exit_code == 0
        mock_chat.assert_called_once()
        _, kwargs = mock_chat.call_args
        assert "PY-EVAL" in kwargs["user_prompt"]
        assert "SECRET-TOKEN-PREFIX" in kwargs["user_prompt"]

        saved_reports = list(reports_dir.glob("code_scan_demo_repo_*.md"))
        assert len(saved_reports) == 1
        report_text = saved_reports[0].read_text(encoding="utf-8")
        assert "Yönetici Özeti" in report_text

        events = AuditLogger(db_path).get_events()
        actions_statuses = {(e.action, e.status) for e in events}
        assert ("code_scan", "STARTED") in actions_statuses
        assert ("code_scan", "COMPLETED") in actions_statuses
        assert ("code_scan_report", "STARTED") in actions_statuses
        assert ("code_scan_report", "COMPLETED") in actions_statuses
