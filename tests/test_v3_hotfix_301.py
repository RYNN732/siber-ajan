"""Regression unit tests for v3.0.1 hotfixes (SAST f-string SQLi, UTF-8 BOM, DEP- mapping, heading order)."""

from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import MagicMock

# Ensure project root is on sys.path when invoked via bare `pytest`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.agents.reporting_agent import ReportingAgent
from src.core.audit import AuditLogger
from src.core.security_guard import SecurityGuard
from src.reporting import ComplianceMapper, ImpactRemediationEngine
from src.reporting.compliance_mapper import OWASP_A06
from src.tools.code_scanner import CodeSecurityScanner
from src.tools.config_auditor import ConfigHardeningAuditor
from src.tools.dependency_auditor import DependencySupplyChainAuditor
from src.tools.dependency_scanner import DependencyVulnerabilityScanner


class TestHotfix301:
    """Verify all 4 field-tested v3.0.1 hotfixes."""

    def test_python_sast_detects_cur_and_cursor_execute_fstring_sqli_even_with_utf8_bom(
        self, tmp_path: Path
    ) -> None:
        audit_logger = AuditLogger(db_path=tmp_path / "audit.db")
        py_file = tmp_path / "db_routes.py"
        # Write WITH UTF-8 BOM (as PowerShell Set-Content -Encoding UTF8 does on Windows)
        source = (
            "import sqlite3\n"
            "def find_user(cur, cursor, username, uid):\n"
            "    cur.execute(f\"SELECT * FROM users WHERE name = '{username}'\")\n"
            "    cursor.execute(f'DELETE FROM sessions WHERE user_id = {uid}')\n"
        )
        py_file.write_bytes(b"\xef\xbb\xbf" + source.encode("utf-8"))

        res = CodeSecurityScanner(audit_logger=audit_logger).run(str(py_file))
        assert res.success is True
        sqli_lines = sorted(
            f["line"] for f in res.findings if f["rule_id"] == "PY-SQL-INJECTION"
        )
        assert sqli_lines == [3, 4]

        # Also verify fallback regex catches f-string SQLi with inner quotes if file has a syntax error
        broken_py = tmp_path / "broken_sql.py"
        broken_py.write_bytes(
            b"\xef\xbb\xbf"
            + b'def bad(cur, u):\n    cur.execute(f"SELECT * FROM users WHERE name = \'{u}\'")\n    if True\n'
        )
        fb_res = CodeSecurityScanner(audit_logger=audit_logger).run(str(broken_py))
        assert any(f["rule_id"] == "PY-SQL-INJECTION" for f in fb_res.findings)

    def test_utf8_bom_requirements_txt_does_not_trigger_false_unpinned_finding(
        self, tmp_path: Path
    ) -> None:
        audit_logger = AuditLogger(db_path=tmp_path / "audit.db")
        req_file = tmp_path / "requirements.txt"
        # UTF-8 BOM followed directly by pinned flask==0.12.2
        req_file.write_bytes(b"\xef\xbb\xbfflask==0.12.2\nrequests==2.32.3\n")

        # 1. ConfigHardeningAuditor must NOT emit CFG-REQ-UNPINNED-DEP
        cfg_res = ConfigHardeningAuditor(audit_logger=audit_logger).run(str(req_file))
        assert cfg_res.success is True
        assert not any(f["rule_id"] == "CFG-REQ-UNPINNED-DEP" for f in cfg_res.findings)

        # 2. DependencySupplyChainAuditor must NOT emit DEP-PY-UNPINNED and MUST detect vulnerable flask
        dep_res = DependencySupplyChainAuditor(audit_logger=audit_logger).run(str(req_file))
        assert dep_res.success is True
        assert not any(f["rule_id"] == "DEP-PY-UNPINNED" for f in dep_res.findings)
        assert any(f["rule_id"] == "DEP-KNOWN-VULNERABLE-VERSION" for f in dep_res.findings)

        # 3. Offline SCA DependencyVulnerabilityScanner must NOT emit SCA-UNPINNED-VERSION
        sca_res = DependencyVulnerabilityScanner(audit_logger=audit_logger).run(str(req_file))
        assert sca_res.success is True
        assert not any(f["rule_id"] == "SCA-UNPINNED-VERSION" for f in sca_res.findings)
        assert any(f["rule_id"] == "SCA-VULNERABLE-PACKAGE" for f in sca_res.findings)

    def test_dep_known_vulnerable_version_maps_to_sca_dependency_and_owasp_a06(self) -> None:
        finding = {
            "rule_id": "DEP-KNOWN-VULNERABLE-VERSION",
            "severity": "high",
            "file": "requirements.txt",
            "line": 1,
            "message": "Flask 0.12.2 bilinen güvenlik açığı içeriyor.",
            "verified": True,
        }
        engine = ImpactRemediationEngine(security_guard=SecurityGuard(env_file=None))
        analysis = engine.analyze_findings([finding], target="requirements.txt")
        assert analysis["analyzed_count"] == 1
        item = analysis["items"][0]
        assert item["category"] == "sca_dependency"
        assert "Bağımlılık" in item["title"] or "SCA" in item["title"]
        assert "Dockerfile" not in item["remediation_plan"]["secure_code_example"]

        comp = ComplianceMapper(security_guard=SecurityGuard(env_file=None)).map_finding(finding)
        assert comp["owasp"] == OWASP_A06
        assert "T1195" in comp["mitre"]

    def test_reporting_agent_heading_numbering_is_sequential_with_and_without_history(
        self, tmp_path: Path
    ) -> None:
        audit_logger = AuditLogger(db_path=tmp_path / "audit.db")
        mock_llm = MagicMock()
        mock_llm.chat.return_value = "Özet."
        reporter = ReportingAgent(llm_client=mock_llm, audit_logger=audit_logger, use_llm=False)

        sample_finding = {
            "rule_id": "PY-SQL-INJECTION",
            "severity": "high",
            "file": "app/db.py",
            "line": 3,
            "message": "Dynamic SQL",
            "recommendation": "Use parameterized queries.",
            "verified": True,
        }

        # Case 1: No historical_context -> section 5 followed immediately by section 6 (NOT 7)
        res_no_hist = reporter.execute(
            {
                "target": "app/db.py",
                "task": "SAST",
                "output_dir": str(tmp_path / "reports_a"),
                "findings": [sample_finding],
                "historical_context": [],
            }
        )
        md_a = res_no_hist.metadata["report_content"]
        assert "## 5. Somut Çözüm Önerileri" in md_a
        assert "## 6. Tehdit Senaryosu, Veri/Yetki Etkisi & Düzeltme Planı" in md_a
        assert "## 7." not in md_a

        # Case 2: With historical_context -> section 5 -> section 6 (History) -> section 7 (Impact)
        res_with_hist = reporter.execute(
            {
                "target": "app/db.py",
                "task": "SAST",
                "output_dir": str(tmp_path / "reports_b"),
                "findings": [sample_finding],
                "historical_context": [
                    {
                        "rule_id": "PY-SQL-INJECTION",
                        "trust_score": 0.9,
                        "updated_at": "2027-01-01T00:00:00+00:00",
                        "content": "Previous SQLi",
                    }
                ],
            }
        )
        md_b = res_with_hist.metadata["report_content"]
        assert "## 5. Somut Çözüm Önerileri" in md_b
        assert "## 6. Geçmiş Bulgularla Karşılaştırma" in md_b
        assert "## 7. Tehdit Senaryosu, Veri/Yetki Etkisi & Düzeltme Planı" in md_b
