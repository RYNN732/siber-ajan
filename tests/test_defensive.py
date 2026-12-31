"""Unit and end-to-end tests for Phase 6 (Passive Report Parser & Config Hardening Auditor)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

# Ensure project root is on sys.path when invoked via bare `pytest`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.agents.orchestrator import OrchestratorAgent
from src.core.audit import AuditLogger
from src.main import run_cli
from src.tools.base import ToolResult
from src.tools.config_auditor import ConfigHardeningAuditor
from src.tools.report_parser import PassiveReportParser


def _write_sample_sarif(path: Path) -> Path:
    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Semgrep",
                        "rules": [
                            {
                                "id": "python.lang.security.audit.exec-detected",
                                "defaultConfiguration": {"level": "error"},
                                "help": {
                                    "text": "Dinamik exec() çağrılarını kaldırıp güvenli işlev yönlendirmesi kullanın."
                                },
                            },
                            {
                                "id": "python.lang.security.audit.weak-hash",
                                "defaultConfiguration": {"level": "warning"},
                                "help": {
                                    "text": "SHA-256 veya daha güçlü bir özet algoritması tercih edin."
                                },
                            },
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "python.lang.security.audit.exec-detected",
                        "level": "error",
                        "message": {"text": "Detected dynamic exec() call in application handler."},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "app/handler.py"},
                                    "region": {"startLine": 42},
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "python.lang.security.audit.weak-hash",
                        "level": "warning",
                        "message": {"text": "Weak MD5 hashing algorithm used."},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "app/crypto.py"},
                                    "region": {"startLine": 15},
                                }
                            }
                        ],
                    },
                ],
            }
        ],
    }
    path.write_text(json.dumps(sarif_doc, indent=2), encoding="utf-8")
    return path


class TestPassiveReportParser:
    """Tests for SARIF, generic JSON, and plain-text/log parsing."""

    def test_parses_sarif_report_into_standard_tool_result(self, tmp_path: Path) -> None:
        sarif_file = _write_sample_sarif(tmp_path / "scan_results.sarif")
        audit_logger = AuditLogger(db_path=tmp_path / "audit.db")
        parser = PassiveReportParser(audit_logger=audit_logger)

        result = parser.run(str(sarif_file))

        assert isinstance(result, ToolResult)
        assert result.tool_name == "passive_report_parser"
        assert result.success is True
        assert result.error is None
        assert len(result.findings) == 2

        by_rule = {f["rule_id"]: f for f in result.findings}
        exec_finding = by_rule["python.lang.security.audit.exec-detected"]
        assert exec_finding["severity"] == "high"
        assert exec_finding["file"] == "app/handler.py"
        assert exec_finding["component"] == "Semgrep"
        assert exec_finding["line"] == 42
        assert "exec()" in exec_finding["recommendation"]

        hash_finding = by_rule["python.lang.security.audit.weak-hash"]
        assert hash_finding["severity"] == "medium"
        assert hash_finding["file"] == "app/crypto.py"
        assert hash_finding["line"] == 15

        events = audit_logger.get_events()
        statuses = {e.status for e in events}
        assert {"STARTED", "COMPLETED"}.issubset(statuses)

    def test_parses_generic_json_findings(self, tmp_path: Path) -> None:
        json_file = tmp_path / "findings.json"
        json_file.write_text(
            json.dumps(
                [
                    {
                        "severity": "critical",
                        "component": "auth-service",
                        "rule_id": "AUTH-001",
                        "message": "Missing token expiration check.",
                        "recommendation": "Enforce short-lived JWT exp claim.",
                    }
                ]
            ),
            encoding="utf-8",
        )
        parser = PassiveReportParser(audit_logger=AuditLogger(db_path=tmp_path / "audit.db"))
        result = parser.run(str(json_file))

        assert result.success is True
        assert len(result.findings) == 1
        assert result.findings[0]["severity"] == "high"
        assert result.findings[0]["component"] == "auth-service"
        assert result.findings[0]["rule_id"] == "AUTH-001"

    def test_extracts_anomalies_from_plain_text_log(self, tmp_path: Path) -> None:
        log_file = tmp_path / "server.log"
        log_file.write_text(
            "\n".join(
                [
                    '10.0.2.10 - - [31/Dec/2026:10:00:01] "GET /admin HTTP/1.1" 401 128',
                    '10.0.2.10 - - [31/Dec/2026:10:00:02] "GET /admin HTTP/1.1" 403 128',
                    '10.0.2.10 - - [31/Dec/2026:10:00:03] "GET /api/data HTTP/1.1" 500 512',
                    '10.0.2.10 - - [31/Dec/2026:10:00:04] "GET /api/data HTTP/1.1" 503 512',
                    '10.0.2.10 - - [31/Dec/2026:10:00:05] "GET /api/data HTTP/1.1" 500 512',
                    "Dec 31 10:01:00 host sshd[101]: Failed password for invalid user admin from 10.0.2.20",
                    "Dec 31 10:01:02 host sshd[102]: Failed password for invalid user admin from 10.0.2.20",
                    "Dec 31 10:01:04 host sshd[103]: Authentication failure for user ops",
                    "2026-12-31 10:02:00 CRITICAL Database connection pool exhausted",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        audit_logger = AuditLogger(db_path=tmp_path / "audit.db")
        parser = PassiveReportParser(audit_logger=audit_logger)

        result = parser.run(str(log_file))

        assert result.success is True
        rule_ids = {f["rule_id"] for f in result.findings}
        assert "LOG-AUTHZ-401-403" in rule_ids
        assert "LOG-SERVER-5XX" in rule_ids
        assert "LOG-FAILED-LOGIN" in rule_ids
        assert "LOG-CRITICAL-ERROR" in rule_ids


class TestConfigHardeningAuditor:
    """Tests for Dockerfile, sshd_config, requirements.txt, and .env hardening checks."""

    def test_audits_dockerfile_sshd_config_and_requirements(self, tmp_path: Path) -> None:
        cfg_dir = tmp_path / "infra"
        cfg_dir.mkdir()

        (cfg_dir / "Dockerfile").write_text(
            "FROM python:latest\n"
            "USER root\n"
            "RUN pip install requests\n"
            "CMD [\"python\", \"app.py\"]\n",
            encoding="utf-8",
        )
        (cfg_dir / "sshd_config").write_text(
            "Port 22\n"
            "PermitRootLogin yes\n"
            "PasswordAuthentication yes\n"
            "X11Forwarding yes\n",
            encoding="utf-8",
        )
        (cfg_dir / "requirements.txt").write_text(
            "fastapi==0.115.0\n"
            "openai\n"
            "pydantic>=2.0\n",
            encoding="utf-8",
        )
        (cfg_dir / ".env").write_text(
            "DEBUG=true\n"
            "ALLOWED_TARGETS=0.0.0.0/0\n",
            encoding="utf-8",
        )

        audit_logger = AuditLogger(db_path=tmp_path / "audit.db")
        auditor = ConfigHardeningAuditor(audit_logger=audit_logger)

        result = auditor.run(str(cfg_dir))

        assert result.tool_name == "config_hardening_auditor"
        assert result.success is True
        assert result.error is None

        rule_ids = {f["rule_id"] for f in result.findings}
        assert "CFG-DOCKER-ROOT-USER" in rule_ids
        assert "CFG-DOCKER-LATEST-TAG" in rule_ids
        assert "CFG-DOCKER-UNPINNED-PACKAGE" in rule_ids
        assert "CFG-SSH-PERMIT-ROOT-LOGIN" in rule_ids
        assert "CFG-SSH-PASSWORD-AUTH" in rule_ids
        assert "CFG-SSH-X11-FORWARDING" in rule_ids
        assert "CFG-REQ-UNPINNED-DEP" in rule_ids
        assert "CFG-ENV-DEBUG-ENABLED" in rule_ids
        assert "CFG-ENV-BROAD-SCOPE" in rule_ids

        # Pinned fastapi==0.115.0 should not trigger CFG-REQ-UNPINNED-DEP
        req_findings = [f for f in result.findings if f["rule_id"] == "CFG-REQ-UNPINNED-DEP"]
        assert len(req_findings) == 2

        events = audit_logger.get_events()
        assert any(e.action == "audit_config" and e.status == "COMPLETED" for e in events)


class TestDefensiveMultiAgentWorkflow:
    """End-to-end OrchestratorAgent and CLI tests for passive report & config auditing."""

    def test_orchestrator_runs_defensive_agent_for_sarif_and_config(self, tmp_path: Path) -> None:
        sarif_file = _write_sample_sarif(tmp_path / "semgrep.sarif")
        cfg_dir = tmp_path / "configs"
        cfg_dir.mkdir()
        (cfg_dir / "Dockerfile").write_text("FROM ubuntu:latest\nUSER root\n", encoding="utf-8")
        (cfg_dir / "sshd_config").write_text("PermitRootLogin yes\n", encoding="utf-8")

        db_path = tmp_path / "logs" / "audit.db"
        reports_dir = tmp_path / "reports"
        audit_logger = AuditLogger(db_path=db_path)
        mock_llm = MagicMock()
        mock_llm.chat.return_value = "Pasif rapor ve yapılandırma sertleştirme değerlendirme özeti."

        orchestrator = OrchestratorAgent(
            llm_client=mock_llm,
            audit_logger=audit_logger,
        )

        result = orchestrator.run(
            {
                "report_path": str(sarif_file),
                "config_path": str(cfg_dir),
                "task": "Passive SARIF and hardening audit",
                "output_dir": str(reports_dir),
            }
        )

        assert result.status == "SUCCESS"
        assert result.metadata["executed_agents"] == [
            "defensive_analysis_agent",
            "verification_agent",
            "reporting_agent",
        ]
        assert "source_code_analysis_agent" in result.metadata["skipped_agents"]
        assert result.metadata["verified_count"] >= 5

        report_path = Path(result.metadata["report_path"])
        assert report_path.exists()
        content = report_path.read_text(encoding="utf-8")
        assert "## 1. Yönetici Özeti" in content
        assert "CFG-DOCKER-ROOT-USER" in content
        assert "CFG-SSH-PERMIT-ROOT-LOGIN" in content
        assert "python.lang.security.audit.exec-detected" in content

        events = audit_logger.get_events(limit=200)
        agents_seen = {e.agent_name for e in events}
        assert {
            "orchestrator_agent",
            "defensive_analysis_agent",
            "passive_report_parser",
            "config_hardening_auditor",
            "verification_agent",
            "reporting_agent",
        }.issubset(agents_seen)

    def test_cli_analyze_report_and_audit_config_with_multi_agent(self, tmp_path: Path) -> None:
        sarif_file = _write_sample_sarif(tmp_path / "report.sarif")
        cfg_dir = tmp_path / "hardening_target"
        cfg_dir.mkdir()
        (cfg_dir / "Dockerfile").write_text("FROM python:latest\nUSER root\n", encoding="utf-8")

        db_path = tmp_path / "audit.db"
        reports_dir = tmp_path / "reports"

        with patch(
            "src.main.OmniRouteClient.chat",
            return_value="CLI savunma analizi Türkçe yönetici özeti.",
        ):
            rc_report = run_cli(
                [
                    "--analyze-report",
                    str(sarif_file),
                    "--multi-agent",
                    "--audit-db",
                    str(db_path),
                    "--output-dir",
                    str(reports_dir),
                ]
            )
            rc_config = run_cli(
                [
                    "--audit-config",
                    str(cfg_dir),
                    "--multi-agent",
                    "--audit-db",
                    str(db_path),
                    "--output-dir",
                    str(reports_dir),
                ]
            )

        assert rc_report == 0
        assert rc_config == 0

        generated = list(reports_dir.glob("multi_agent_report_*.md"))
        assert len(generated) == 2
