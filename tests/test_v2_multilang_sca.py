"""Tests for V2 Phase 2: Multi-Language SAST (JS/TS, PHP, C#) & Offline SCA Scanner."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest.mock import MagicMock

# Ensure project root is on sys.path when invoked via bare `pytest`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.agents.orchestrator import OrchestratorAgent
from src.core.audit import AuditLogger
from src.core.security_guard import SecurityGuard
from src.tools.code_scanner import CodeSecurityScanner
from src.tools.dependency_scanner import DependencyVulnerabilityScanner


def _create_multilang_and_sca_project(base_dir: Path) -> Path:
    src_dir = base_dir / "app"
    src_dir.mkdir(parents=True, exist_ok=True)

    # 1. JavaScript / TypeScript (JSX/TSX)
    (src_dir / "frontend.tsx").write_text(
        'import { exec } from "child_process";\n'
        'const API_KEY = "sk-live99887766554433221100";\n'
        'const corsOptions = { origin: "*" };\n'
        "function render(el: HTMLElement, userInput: string) {\n"
        "  eval(userInput);\n"
        "  const fn = new Function('a', userInput);\n"
        "  el.innerHTML = userInput;\n"
        "  exec('ls ' + userInput);\n"
        "  return <div dangerouslySetInnerHTML={{ __html: userInput }} />;\n"
        "}\n",
        encoding="utf-8",
    )

    # 2. PHP
    (src_dir / "legacy.php").write_text(
        "<?php\n"
        '$id = $_GET["id"];\n'
        '$res = mysqli_query($conn, "SELECT * FROM users WHERE id = " . $_GET["id"]);\n'
        '$out = shell_exec("ping -c 1 " . $_POST["host"]);\n'
        '$obj = unserialize($_COOKIE["prefs"]);\n'
        'include($_GET["page"] . ".php");\n'
        "?>\n",
        encoding="utf-8",
    )

    # 3. C#
    (src_dir / "AuthController.cs").write_text(
        "using System.Data.SqlClient;\n"
        "using System.Diagnostics;\n"
        "using System.Net;\n"
        "public class AuthController {\n"
        '    private const string Conn = "Server=db.local;Database=app;User Id=sa;Password=HardcodedCSharpPass123!;";\n'
        "    public void Run(string user, string arg, SqlConnection conn) {\n"
        '        var cmd = new SqlCommand("SELECT * FROM Users WHERE Name = \'" + user + "\'", conn);\n'
        '        Process.Start("cmd.exe", "/c " + arg);\n'
        "        ServicePointManager.ServerCertificateValidationCallback = (sender, cert, chain, errors) => true;\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )

    # 4. Python requirements.txt (vulnerable legacy + unpinned)
    (base_dir / "requirements.txt").write_text(
        "flask==2.1.0\n"
        "django==3.2.5\n"
        "PyYAML==5.3.1\n"
        "requests==*\n"
        "fastapi\n"
        "pydantic==2.10.0\n",
        encoding="utf-8",
    )

    # 5. npm package.json (vulnerable legacy + unpinned)
    pkg = {
        "name": "multilang-demo",
        "dependencies": {
            "lodash": "4.17.15",
            "moment": "2.29.1",
            "express": "4.17.1",
            "jquery": "3.4.1",
            "axios": "*",
        },
    }
    (base_dir / "package.json").write_text(json.dumps(pkg, indent=2), encoding="utf-8")

    return base_dir


class TestMultiLanguageSAST:
    """Verify JS/TS, PHP, and C# SAST rules in CodeSecurityScanner."""

    def test_detects_js_ts_php_and_csharp_vulnerabilities(self, tmp_path: Path) -> None:
        project = _create_multilang_and_sca_project(tmp_path / "polyglot_repo")
        audit_logger = AuditLogger(db_path=tmp_path / "audit.db")
        scanner = CodeSecurityScanner(
            audit_logger=audit_logger,
            security_guard=SecurityGuard(env_file=None),
        )

        result = scanner.run(str(project))
        assert result.success is True

        rule_ids = {f["rule_id"] for f in result.findings}

        # JavaScript / TypeScript rules
        assert "JS-EVAL-FUNCTION" in rule_ids
        assert "JS-DOM-XSS" in rule_ids
        assert "JS-CHILD-PROCESS-EXEC" in rule_ids
        assert "JS-INSECURE-CORS" in rule_ids
        assert "SECRET-TOKEN-PREFIX" in rule_ids

        # PHP rules
        assert "PHP-SQL-INJECTION" in rule_ids
        assert "PHP-CMD-INJECTION" in rule_ids
        assert "PHP-UNSERIALIZE" in rule_ids
        assert "PHP-DYNAMIC-INCLUDE" in rule_ids

        # C# rules
        assert "CS-SQL-INJECTION" in rule_ids
        assert "CS-CMD-INJECTION" in rule_ids
        assert "CS-HARDCODED-CONNSTR" in rule_ids
        assert "CS-SSL-BYPASS" in rule_ids

        # Secret masking: raw secrets must never leak into messages or raw_output
        assert "sk-live99887766554433221100" not in result.raw_output
        assert "HardcodedCSharpPass123!" not in result.raw_output


class TestOfflineSCAScanner:
    """Verify DependencyVulnerabilityScanner offline CVE/CWE detection and safety limits."""

    def test_detects_vulnerable_python_and_npm_packages_with_cve_cwe(self, tmp_path: Path) -> None:
        project = _create_multilang_and_sca_project(tmp_path / "sca_repo")
        audit_logger = AuditLogger(db_path=tmp_path / "audit.db")
        scanner = DependencyVulnerabilityScanner(
            audit_logger=audit_logger,
            security_guard=SecurityGuard(env_file=None),
        )

        result = scanner.run(str(project))
        assert result.success is True

        rule_ids = {f["rule_id"] for f in result.findings}
        assert "SCA-VULNERABLE-PACKAGE" in rule_ids
        assert "SCA-UNPINNED-VERSION" in rule_ids

        cves = {f["cve"] for f in result.findings if f.get("cve") and f["cve"] != "N/A"}
        cwes = {f["cwe"] for f in result.findings if f.get("cwe")}

        # Python CVEs (Flask, Django, PyYAML)
        assert "CVE-2023-30861" in cves
        assert "CVE-2024-27351" in cves
        assert "CVE-2020-14343" in cves

        # npm CVEs (lodash, moment, express, jquery)
        assert "CVE-2021-23337" in cves
        assert "CVE-2022-31129" in cves
        assert "CVE-2024-29041" in cves
        assert "CVE-2020-11022" in cves

        assert {"CWE-502", "CWE-79", "CWE-78", "CWE-1104"}.issubset(cwes)

        # Safe pinned pydantic==2.10.0 must NOT trigger SCA findings
        assert not any("pydantic" in f["component"].lower() for f in result.findings)


class TestFullAuditWithMultiLangAndSCA:
    """End-to-end verification that Full Audit integrates Multi-Language SAST + Offline SCA."""

    def test_full_audit_pipeline_verifies_multilang_and_sca_findings(self, tmp_path: Path) -> None:
        project = _create_multilang_and_sca_project(tmp_path / "full_v2_app")
        audit_logger = AuditLogger(db_path=tmp_path / "logs" / "audit.db")
        reports_dir = tmp_path / "reports"

        mock_llm = MagicMock()
        mock_llm.chat.return_value = "V2 Çoklu Dil SAST ve Çevrimdışı SCA Tam Denetim Özeti."

        orchestrator = OrchestratorAgent(
            llm_client=mock_llm,
            audit_logger=audit_logger,
        )
        result = orchestrator.run(
            {
                "full_audit": True,
                "full_audit_path": str(project),
                "export_json": True,
                "output_dir": str(reports_dir),
            }
        )

        assert result.status == "SUCCESS"
        verified_rules = {f["rule_id"] for f in result.findings}

        # Multi-language SAST + SCA rules all verified through VerificationAgent
        assert "JS-DOM-XSS" in verified_rules
        assert "PHP-SQL-INJECTION" in verified_rules
        assert "CS-SSL-BYPASS" in verified_rules
        assert "SCA-VULNERABLE-PACKAGE" in verified_rules
        assert "SCA-UNPINNED-VERSION" in verified_rules

        md_report = Path(result.metadata["report_path"]).read_text(encoding="utf-8")
        assert "JS-EVAL-FUNCTION" in md_report
        assert "PHP-UNSERIALIZE" in md_report
        assert "CS-HARDCODED-CONNSTR" in md_report
        assert "CVE-2021-23337" in md_report or "SCA-VULNERABLE-PACKAGE" in md_report
        # Confirm secrets are NOT leaked in the generated report
        assert "sk-live99887766554433221100" not in md_report
        assert "HardcodedCSharpPass123!" not in md_report
