"""End-to-end and unit tests for the Phase 5 Multi-Agent System."""

from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

# Ensure project root is on sys.path when invoked via bare `pytest`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.agents.base import AgentResult
from src.agents.orchestrator import OrchestratorAgent
from src.agents.verification_agent import VerificationAgent
from src.core.audit import AuditLogger
from src.main import run_cli


def _make_mock_llm(response_text: str = "Mock Türkçe teknik özet ve doğrulama değerlendirmesi.") -> MagicMock:
    mock_client = MagicMock()
    mock_client.chat.return_value = response_text
    return mock_client


class TestVerificationAgent:
    """Tests for false-positive filtering and deterministic verification rules."""

    def test_marks_test_file_and_comment_and_placeholder_as_false_positives(
        self, tmp_path: Path
    ) -> None:
        repo = tmp_path / "repo"
        (repo / "src").mkdir(parents=True)
        (repo / "tests").mkdir(parents=True)

        (repo / "src" / "prod.py").write_text(
            'API_KEY = "sk-prod9876543210abcdef123456"\n'
            "def run(x):\n"
            "    return eval(x)\n"
            '# SECRET_KEY = "sk-commented1234567890abcdef"\n'
            'DEMO_TOKEN = "sk-demo1234567890abcdef123456"\n',
            encoding="utf-8",
        )
        (repo / "tests" / "test_sample.py").write_text(
            'API_KEY = "sk-live9999999999abcdef123456"\n'
            "def test_eval():\n"
            "    eval('1+1')\n",
            encoding="utf-8",
        )
        (repo / ".env.example").write_text(
            'DB_PASSWORD="ExamplePassword123!"\n',
            encoding="utf-8",
        )

        raw_findings = [
            {
                "severity": "high",
                "file": "src/prod.py",
                "line": 1,
                "rule_id": "SECRET-TOKEN-PREFIX",
                "message": "Hardcoded API token detected.",
                "recommendation": "Use env vars.",
            },
            {
                "severity": "high",
                "file": "src/prod.py",
                "line": 3,
                "rule_id": "PY-EVAL",
                "message": "Insecure use of eval().",
                "recommendation": "Use ast.literal_eval().",
            },
            {
                "severity": "high",
                "file": "src/prod.py",
                "line": 4,
                "rule_id": "SECRET-TOKEN-PREFIX",
                "message": "Hardcoded API token detected.",
                "recommendation": "Remove from comment.",
            },
            {
                "severity": "high",
                "file": "src/prod.py",
                "line": 5,
                "rule_id": "SECRET-TOKEN-PREFIX",
                "message": "Hardcoded API token detected.",
                "recommendation": "Use env vars.",
            },
            {
                "severity": "high",
                "file": "tests/test_sample.py",
                "line": 1,
                "rule_id": "SECRET-TOKEN-PREFIX",
                "message": "Hardcoded API token detected.",
                "recommendation": "Use fixtures.",
            },
            {
                "severity": "high",
                "file": "tests/test_sample.py",
                "line": 3,
                "rule_id": "PY-EVAL",
                "message": "Insecure use of eval().",
                "recommendation": "Avoid eval.",
            },
            {
                "severity": "high",
                "file": ".env.example",
                "line": 1,
                "rule_id": "SECRET-HARDCODED-CREDENTIAL",
                "message": "Hardcoded password.",
                "recommendation": "Use placeholders.",
            },
        ]

        audit_logger = AuditLogger(db_path=tmp_path / "audit.db")
        verifier = VerificationAgent(
            llm_client=_make_mock_llm(),
            audit_logger=audit_logger,
            use_llm=False,
        )

        result = verifier.execute(
            {
                "scan_path": str(repo),
                "findings": raw_findings,
                "task": "Verify findings",
            }
        )

        assert isinstance(result, AgentResult)
        assert result.status == "SUCCESS"
        assert result.metadata["verified_count"] == 2
        assert result.metadata["false_positive_count"] == 5

        by_loc = {(f["file"], f["line"]): f for f in result.findings}

        # Real production findings should be verified with high confidence
        assert by_loc[("src/prod.py", 1)]["verified"] is True
        assert by_loc[("src/prod.py", 1)]["confidence"] == "high"
        assert by_loc[("src/prod.py", 3)]["verified"] is True
        assert by_loc[("src/prod.py", 3)]["confidence"] == "high"

        # Comment, placeholder, test file, and .env.example should be false positives with low confidence
        for fp_loc in [
            ("src/prod.py", 4),
            ("src/prod.py", 5),
            ("tests/test_sample.py", 1),
            ("tests/test_sample.py", 3),
            (".env.example", 1),
        ]:
            assert by_loc[fp_loc]["verified"] is False
            assert by_loc[fp_loc]["confidence"] == "low"
            assert by_loc[fp_loc]["verification_note"]


class TestMultiAgentPipeline:
    """End-to-end tests for Orchestrator -> CodeAgent -> VerificationAgent -> ReportingAgent."""

    def test_full_multi_agent_chain_end_to_end(self, tmp_path: Path) -> None:
        repo = tmp_path / "demo_project"
        (repo / "app").mkdir(parents=True)
        (repo / "tests").mkdir(parents=True)

        # Production code with real issues (high + medium)
        (repo / "app" / "service.py").write_text(
            "import os\n"
            'API_KEY = "sk-prod9876543210abcdef123456"\n'
            "def handle(expr, cmd):\n"
            "    os.system(cmd)\n"
            "    return eval(expr)\n",
            encoding="utf-8",
        )
        # Test file with fake/test findings (should be filtered as false positives)
        (repo / "tests" / "test_service.py").write_text(
            'API_KEY = "sk-fake1234567890abcdef123456"\n'
            "def test_dummy():\n"
            "    assert eval('2 + 2') == 4\n",
            encoding="utf-8",
        )

        db_path = tmp_path / "logs" / "audit.db"
        reports_dir = tmp_path / "reports"
        audit_logger = AuditLogger(db_path=db_path)
        mock_llm = _make_mock_llm(
            "Üretim kodunda yüksek öncelikli eval() ve gömülü anahtar bulguları doğrulanmıştır."
        )

        orchestrator = OrchestratorAgent(
            llm_client=mock_llm,
            audit_logger=audit_logger,
        )

        result = orchestrator.run(
            {
                "scan_path": str(repo),
                "task": "Full multi-agent source code security review",
                "output_dir": str(reports_dir),
            }
        )

        assert result.status == "SUCCESS"
        assert result.agent_name == "orchestrator_agent"
        assert result.metadata["executed_agents"] == [
            "source_code_analysis_agent",
            "verification_agent",
            "reporting_agent",
        ]
        assert result.metadata["verified_count"] == 3
        assert result.metadata["false_positive_count"] == 2
        assert result.metadata["risk_distribution"] == {"high": 2, "medium": 1, "low": 0}

        # Verify test file findings were explicitly flagged as false positives / low confidence
        triaged = result.metadata["triaged_findings"]
        test_findings = [f for f in triaged if f["file"] == "tests/test_service.py"]
        assert len(test_findings) == 2
        assert all(f["verified"] is False and f["confidence"] == "low" for f in test_findings)

        # Verify generated Turkish Markdown report
        report_path = Path(result.metadata["report_path"])
        assert report_path.exists()
        report_text = report_path.read_text(encoding="utf-8")
        assert "## 1. Yönetici Özeti" in report_text
        assert "## 2. Risk Dağılımı ve Doğrulama Özeti" in report_text
        assert "## 3. Doğrulanmış Bulgular Tablosu" in report_text
        assert "## 4. Elenen Yanlış Pozitifler" in report_text
        assert "## 5. Somut Çözüm Önerileri" in report_text
        assert "app/service.py" in report_text
        assert "Elenen Yanlış Pozitif | 2" in report_text

        # Verify LLM was called (VerificationAgent + ReportingAgent)
        assert mock_llm.chat.call_count == 2

        # Verify every stage was logged to SQLite AuditLogger
        events = audit_logger.get_events(limit=200)
        logged_agents = {event.agent_name for event in events}
        assert {
            "orchestrator_agent",
            "source_code_analysis_agent",
            "code_security_scanner",
            "verification_agent",
            "reporting_agent",
        }.issubset(logged_agents)

    def test_orchestrator_skips_unnecessary_specialists_when_no_scan_path(
        self, tmp_path: Path
    ) -> None:
        audit_logger = AuditLogger(db_path=tmp_path / "audit.db")
        orchestrator = OrchestratorAgent(
            llm_client=_make_mock_llm("Genel özet."),
            audit_logger=audit_logger,
        )

        result = orchestrator.run(
            {
                "target": "10.0.2.15",
                "task": "General executive summary without local code path",
                "output_dir": str(tmp_path / "reports"),
            }
        )

        assert result.status == "SUCCESS"
        assert "source_code_analysis_agent" not in result.metadata["executed_agents"]
        assert "source_code_analysis_agent" in result.metadata["skipped_agents"]
        assert result.metadata["executed_agents"] == [
            "verification_agent",
            "reporting_agent",
        ]


class TestCliMultiAgentFlag:
    """Tests for CLI `--scan-code <dir> --multi-agent` execution."""

    def test_cli_multi_agent_flag_runs_orchestrator_and_creates_report(
        self, tmp_path: Path
    ) -> None:
        repo = tmp_path / "cli_repo"
        repo.mkdir()
        (repo / "main_app.py").write_text(
            'SECRET_KEY = "sk-prod11223344556677889900"\n'
            "def f(v):\n"
            "    return eval(v)\n",
            encoding="utf-8",
        )

        db_path = tmp_path / "audit.db"
        reports_dir = tmp_path / "reports"

        with patch(
            "src.main.OmniRouteClient.chat",
            return_value="CLI çoklu ajan yönetici özeti.",
        ):
            exit_code = run_cli(
                [
                    "--scan-code",
                    str(repo),
                    "--multi-agent",
                    "--audit-db",
                    str(db_path),
                    "--output-dir",
                    str(reports_dir),
                ]
            )

        assert exit_code == 0
        reports = list(reports_dir.glob("multi_agent_report_cli_repo_*.md"))
        assert len(reports) == 1
        content = reports[0].read_text(encoding="utf-8")
        assert "CLI çoklu ajan yönetici özeti." in content
        assert "PY-EVAL" in content

        events = AuditLogger(db_path).get_events(limit=200)
        assert any(
            e.agent_name == "orchestrator_agent" and e.status == "COMPLETED"
            for e in events
        )
