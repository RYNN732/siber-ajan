"""Unit and end-to-end tests for Phase 11 (Digital Forensics & IOC Extraction)."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

# Ensure project root is on sys.path when invoked via bare `pytest`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.agents.orchestrator import OrchestratorAgent
from src.core.audit import AuditLogger
from src.main import run_cli
from src.tools.base import ToolResult
from src.tools.forensics_analyzer import ForensicsArtifactAnalyzer
from src.web.app import create_app


class TestForensicsArtifactAnalyzer:
    """Tests for cryptographic hashes, magic-byte mismatch, Shannon entropy, and IOC extraction."""

    def test_extracts_hashes_and_deduplicated_iocs(self, tmp_path: Path) -> None:
        artifact = tmp_path / "incident_artifact.log"
        raw_content = (
            b"Connect to https://beacon.malicious.invalid/checkin and https://beacon.malicious.invalid/checkin\n"
            b"Fallback IP: 203.0.113.42 and duplicate 203.0.113.42\n"
            b"Secondary host: telemetry.suspicious-node.org\n"
            b"Contact: soc-alert@example.net\n"
        )
        artifact.write_bytes(raw_content)

        audit_logger = AuditLogger(db_path=tmp_path / "audit.db")
        analyzer = ForensicsArtifactAnalyzer(audit_logger=audit_logger)

        result = analyzer.run(str(artifact))

        assert isinstance(result, ToolResult)
        assert result.tool_name == "forensics_artifact_analyzer"
        assert result.success is True
        assert result.error is None

        summary = json.loads(result.raw_output)
        assert summary["hashes"]["md5"] == hashlib.new("md5", raw_content).hexdigest()
        assert summary["hashes"]["sha1"] == hashlib.new("sha1", raw_content).hexdigest()
        assert summary["hashes"]["sha256"] == hashlib.sha256(raw_content).hexdigest()
        assert summary["file_size_bytes"] == len(raw_content)

        # Deduplicated IOC verification
        assert summary["iocs"]["urls"] == ["https://beacon.malicious.invalid/checkin"]
        assert summary["iocs"]["ipv4"] == ["203.0.113.42"]
        assert "telemetry.suspicious-node.org" in summary["iocs"]["domains"]
        assert summary["iocs"]["emails"] == ["soc-alert@example.net"]

        rule_ids = {f["rule_id"] for f in result.findings}
        assert "FORENSICS-IOC-URLS" in rule_ids
        assert "FORENSICS-IOC-IPV4" in rule_ids
        assert "FORENSICS-IOC-DOMAINS" in rule_ids
        assert "FORENSICS-IOC-EMAILS" in rule_ids

        events = audit_logger.get_events()
        assert any(e.action == "forensics_inspect" and e.status == "COMPLETED" for e in events)

    def test_detects_extension_mismatch_for_pe_disguised_as_txt(self, tmp_path: Path) -> None:
        disguised_file = tmp_path / "invoice_note.txt"
        # Leading PE ("MZ") magic bytes with harmless padding
        disguised_file.write_bytes(b"MZ\x90\x00\x03\x00\x00\x00This is a harmless test artifact.")

        audit_logger = AuditLogger(db_path=tmp_path / "audit.db")
        analyzer = ForensicsArtifactAnalyzer(audit_logger=audit_logger)

        result = analyzer.run(str(disguised_file))

        assert result.success is True
        summary = json.loads(result.raw_output)
        assert summary["detected_type"] == "PE"
        assert summary["extension"] == ".txt"
        assert summary["extension_mismatch"] is True

        mismatch_findings = [f for f in result.findings if f["rule_id"] == "FORENSICS-EXT-MISMATCH"]
        assert len(mismatch_findings) == 1
        assert mismatch_findings[0]["severity"] == "high"

    def test_detects_high_shannon_entropy_packed_file(self, tmp_path: Path) -> None:
        packed_file = tmp_path / "packed_blob.bin"
        # Uniform distribution of all 256 byte values => exact Shannon entropy 8.0 (> 7.2)
        packed_file.write_bytes(bytes(range(256)) * 16)

        audit_logger = AuditLogger(db_path=tmp_path / "audit.db")
        analyzer = ForensicsArtifactAnalyzer(audit_logger=audit_logger)

        result = analyzer.run(str(packed_file))

        assert result.success is True
        summary = json.loads(result.raw_output)
        assert summary["entropy"] > 7.2

        entropy_findings = [f for f in result.findings if f["rule_id"] == "FORENSICS-HIGH-ENTROPY"]
        assert len(entropy_findings) == 1
        assert entropy_findings[0]["severity"] == "medium"


class TestForensicsOrchestratorCliAndWeb:
    """End-to-end tests across OrchestratorAgent, CLI `--forensics`, and Web `/api/run`."""

    def test_orchestrator_runs_digital_forensics_chain(self, tmp_path: Path) -> None:
        sample = tmp_path / "suspicious_drop.txt"
        sample.write_bytes(
            b"MZ\x90\x00"
            + bytes(range(256)) * 8
            + b"\nhttp://dropper.example.invalid/stage\n198.51.100.77\n"
        )

        audit_logger = AuditLogger(db_path=tmp_path / "logs" / "audit.db")
        mock_llm = MagicMock()
        mock_llm.chat.return_value = "Dijital adli analiz Türkçe yönetici özeti."

        orchestrator = OrchestratorAgent(
            llm_client=mock_llm,
            audit_logger=audit_logger,
        )
        result = orchestrator.run(
            {
                "forensics_path": str(sample),
                "task": "Digital forensics triage",
                "output_dir": str(tmp_path / "reports"),
            }
        )

        assert result.status == "SUCCESS"
        assert result.metadata["executed_agents"] == [
            "digital_forensics_agent",
            "verification_agent",
            "reporting_agent",
        ]
        assert "source_code_analysis_agent" in result.metadata["skipped_agents"]
        assert "defensive_analysis_agent" in result.metadata["skipped_agents"]
        assert result.metadata["verified_count"] >= 3

        report_text = Path(result.metadata["report_path"]).read_text(encoding="utf-8")
        assert "FORENSICS-EXT-MISMATCH" in report_text
        assert "FORENSICS-HIGH-ENTROPY" in report_text
        assert "FORENSICS-IOC-URLS" in report_text

    def test_cli_forensics_with_multi_agent(self, tmp_path: Path) -> None:
        sample = tmp_path / "readme_fake.txt"
        sample.write_bytes(b"MZ\x90\x00https://ioc.example.invalid/a 203.0.113.10\n")

        reports_dir = tmp_path / "reports"
        db_path = tmp_path / "logs" / "audit.db"

        with patch(
            "src.main.OmniRouteClient.chat",
            return_value="CLI adli analiz özeti.",
        ):
            rc = run_cli(
                [
                    "--forensics",
                    str(sample),
                    "--multi-agent",
                    "--output-dir",
                    str(reports_dir),
                    "--audit-db",
                    str(db_path),
                ]
            )

        assert rc == 0
        reports = list(reports_dir.glob("multi_agent_report_*.md"))
        assert len(reports) == 1
        content = reports[0].read_text(encoding="utf-8")
        assert "FORENSICS-EXT-MISMATCH" in content
        assert "FORENSICS-IOC-IPV4" in content

    def test_web_api_run_supports_forensics_mode(self, tmp_path: Path) -> None:
        sample = tmp_path / "artifact.txt"
        sample.write_bytes(b"MZ\x90\x00https://alert.example.invalid/ping 198.51.100.5\n")

        reports_dir = tmp_path / "reports"
        reports_dir.mkdir()
        mock_llm = MagicMock()
        mock_llm.chat.return_value = "Panel adli analiz özeti."

        web_app = create_app(
            reports_dir=reports_dir,
            audit_db=tmp_path / "logs" / "audit.db",
            memory_db=tmp_path / "logs" / "memory.db",
            llm_client=mock_llm,
        )
        client = TestClient(web_app)

        home = client.get("/")
        assert home.status_code == 200
        assert 'value="forensics"' in home.text

        res = client.post(
            "/api/run",
            json={
                "mode": "forensics",
                "path": str(sample),
                "multi_agent": True,
            },
        )
        assert res.status_code == 200
        payload = res.json()
        assert payload["status"] == "SUCCESS"
        assert payload["mode"] == "forensics"
        assert payload["verified_count"] >= 3
        assert payload["report_filename"].endswith(".md")

        rep = client.get(f"/api/reports/{payload['report_filename']}")
        assert rep.status_code == 200
        assert "FORENSICS-EXT-MISMATCH" in rep.json()["content"]
