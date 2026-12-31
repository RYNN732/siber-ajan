"""Tests for V3 Phase 3: SARIF 2.1.0 Exporter, Web/CLI Integration, and GitHub Actions CI."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import yaml
from fastapi.testclient import TestClient

# Ensure project root is on sys.path when invoked via bare `pytest`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.core.audit import AuditLogger
from src.core.security_guard import SecurityGuard
from src.main import run_cli
from src.reporting import SarifReportExporter
from src.reporting.sarif_exporter import SARIF_SCHEMA_URL, SARIF_VERSION
from src.web.app import SECURITY_HEADERS, create_app

SAMPLE_MD_FOR_SARIF = """# Çoklu Ajan Güvenlik Değerlendirme Raporu

- **Oluşturulma Zamanı (UTC):** 2027-01-01T02:00:00+00:00
- **Hedef:** `app/orders.py`
- **Görev:** Full Audit
- **Çalıştırılan Ajanlar:** source_code_analysis_agent, verification_agent, reporting_agent

---

## 3. Doğrulanmış Bulgular Tablosu

| Önem | Kural ID | Dosya:Satır | Güven | Açıklama | Doğrulama Notu |
| --- | --- | --- | --- | --- | --- |
| HIGH | `PY-SQL-INJECTION` | `app/orders.py:21` | high | Dinamik f-string SQL sorgusu (token: sk-secret1234567890abcdef1234). | Doğrulandı. |
| MEDIUM | `SCA-UNPINNED-VERSION` | `requirements.txt:4` | medium | Sabitlenmemiş bağımlılık sürümü. | Doğrulandı. |
| LOW | `CFG-HEADER-MISSING` | `https://127.0.0.1:8000/login` | low | Eksik güvenlik başlığı. | Bilgi amaçlı. |

## 5. Somut Çözüm Önerileri

1. **`PY-SQL-INJECTION` (`app/orders.py:21`):** Parametreli SQL sorguları kullanın.
"""


class TestSarifReportExporter:
    """Unit tests for SARIF 2.1.0 schema generation and secret redaction."""

    def test_generates_valid_sarif_2_1_0_schema_and_redacts_secrets(self) -> None:
        exporter = SarifReportExporter(security_guard=SecurityGuard(env_file=None))
        findings = [
            {
                "severity": "high",
                "rule_id": "PY-SQL-INJECTION",
                "file": r"app\orders.py",
                "line": 21,
                "message": "SQLi with leaked key sk-secret1234567890abcdef1234 and Bearer eyJhbGciOiJIUzI1NiJ9.payload",
                "recommendation": "Use parameterized queries.",
                "cwe": "CWE-89",
                "verified": True,
            },
            {
                "severity": "medium",
                "rule_id": "SCA-VULN-PKG",
                "file": "requirements.txt",
                "line": 3,
                "message": "Vulnerable legacy dependency.",
                "cve": "CVE-2023-30861",
                "cwe": "CWE-1104",
                "verified": True,
            },
            {
                "severity": "low",
                "rule_id": "ZAP-INFO-HEADER",
                "url": "http://127.0.0.1:8000/",
                "message": "Informational header finding.",
                "verified": True,
            },
            {
                "severity": "high",
                "rule_id": "IGNORED-FALSE-POSITIVE",
                "file": "tests/fake.py",
                "line": 1,
                "message": "Should be excluded.",
                "verified": False,
            },
        ]

        sarif_bytes = exporter.export_findings_to_sarif_bytes(findings, target="app")
        raw_text = sarif_bytes.decode("utf-8")

        # Secrets must never appear in SARIF output
        assert "sk-secret1234567890abcdef1234" not in raw_text
        assert "eyJhbGciOiJIUzI1NiJ9.payload" not in raw_text
        assert "***REDACTED***" in raw_text

        doc = json.loads(raw_text)
        assert doc["$schema"] == SARIF_SCHEMA_URL
        assert doc["version"] == SARIF_VERSION
        assert isinstance(doc["runs"], list) and len(doc["runs"]) == 1

        run = doc["runs"][0]
        driver = run["tool"]["driver"]
        assert driver["name"] == "Siber Ajan"
        rule_ids = {r["id"] for r in driver["rules"]}
        assert rule_ids == {"PY-SQL-INJECTION", "SCA-VULN-PKG", "ZAP-INFO-HEADER"}

        results = run["results"]
        assert len(results) == 3  # false positive excluded
        levels = {r["ruleId"]: r["level"] for r in results}
        assert levels == {
            "PY-SQL-INJECTION": "error",
            "SCA-VULN-PKG": "warning",
            "ZAP-INFO-HEADER": "note",
        }

        sqli_res = next(r for r in results if r["ruleId"] == "PY-SQL-INJECTION")
        phys = sqli_res["locations"][0]["physicalLocation"]
        assert phys["artifactLocation"]["uri"] == "app/orders.py"
        assert phys["region"]["startLine"] == 21


class TestWebAndCliSarifExport:
    """Tests for GET /api/reports/{name}/sarif, path traversal blocking, UI button, and CLI flag."""

    def test_sarif_download_endpoint_path_traversal_and_audit_log(self, tmp_path: Path) -> None:
        reports_dir = tmp_path / "reports"
        reports_dir.mkdir(parents=True)
        audit_db = tmp_path / "logs" / "audit.db"

        md_report = reports_dir / "audit_sample.md"
        md_report.write_text(SAMPLE_MD_FOR_SARIF, encoding="utf-8")

        txt_report = reports_dir / "notes.txt"
        txt_report.write_text("plain text", encoding="utf-8")

        (tmp_path / ".env").write_text("OMNIROUTE_API_KEY=never_leak_me\n", encoding="utf-8")

        app = create_app(
            reports_dir=reports_dir,
            audit_db=audit_db,
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
        )
        client = TestClient(app)

        # Dashboard HTML exposes SARIF İndir button
        home = client.get("/")
        assert home.status_code == 200
        assert "SARIF İndir" in home.text

        # 1. Legitimate .md report exports valid SARIF 2.1.0 with attachment & secret redaction
        res = client.get("/api/reports/audit_sample.md/sarif")
        assert res.status_code == 200
        assert res.headers["content-type"].startswith("application/sarif+json")
        assert "attachment" in res.headers.get("content-disposition", "").lower()
        assert "audit_sample.sarif" in res.headers.get("content-disposition", "")
        for header, expected_val in SECURITY_HEADERS.items():
            assert res.headers.get(header) == expected_val

        assert "sk-secret1234567890abcdef1234" not in res.text
        sarif_doc = res.json()
        assert sarif_doc["version"] == "2.1.0"
        assert len(sarif_doc["runs"][0]["results"]) == 3

        events = AuditLogger(db_path=audit_db).get_events(limit=10)
        assert any(ev.action == "sarif_export" and ev.target == "audit_sample.md" for ev in events)

        # 2. Unsupported .txt extension rejected with 400
        assert client.get("/api/reports/notes.txt/sarif").status_code == 400

        # 3. Path traversal strictly blocked with 400
        for bad_url in (
            "/api/reports/..%2F.env/sarif",
            "/api/reports/..%5C.env/sarif",
            "/api/reports/subdir/audit_sample.md/sarif",
        ):
            tr_res = client.get(bad_url)
            assert tr_res.status_code == 400
            assert "never_leak_me" not in tr_res.text

    def test_cli_export_sarif_flag_writes_valid_sarif_file(self, tmp_path: Path) -> None:
        sample_src = tmp_path / "demo_app"
        sample_src.mkdir()
        (sample_src / "app.py").write_text("def run(x):\n    return eval(x)\n", encoding="utf-8")

        out_dir = tmp_path / "reports"
        mock_llm = MagicMock()
        mock_llm.chat.return_value = "Mock özet."

        with patch("src.main.OmniRouteClient", return_value=mock_llm):
            rc = run_cli(
                [
                    "--scan-code",
                    str(sample_src),
                    "--multi-agent",
                    "--export-sarif",
                    "--output-dir",
                    str(out_dir),
                    "--audit-db",
                    str(tmp_path / "audit.db"),
                    "--memory-db",
                    str(tmp_path / "memory.db"),
                ]
            )

        assert rc == 0
        sarif_files = list(out_dir.glob("*.sarif"))
        assert len(sarif_files) == 1
        sarif_data = json.loads(sarif_files[0].read_text(encoding="utf-8"))
        assert sarif_data["version"] == "2.1.0"
        assert any(r["ruleId"] == "PY-EVAL" for r in sarif_data["runs"][0]["results"])


class TestGitHubActionsSecurityPipeline:
    """Verify .github/workflows/ci.yml enforces least privilege, pytest, self-audit, and Docker build."""

    def test_ci_workflow_has_read_only_permissions_pytest_self_audit_and_docker_build(self) -> None:
        ci_path = PROJECT_ROOT / ".github" / "workflows" / "ci.yml"
        assert ci_path.is_file()
        raw = ci_path.read_text(encoding="utf-8")
        workflow = yaml.safe_load(raw)

        assert isinstance(workflow, dict)
        # YAML 1.1 parses bare `on:` as boolean True or string "on"
        triggers = workflow.get("on") or workflow.get(True)
        assert isinstance(triggers, dict)
        assert "push" in triggers and "pull_request" in triggers
        assert "main" in triggers["push"]["branches"]
        assert "main" in triggers["pull_request"]["branches"]

        # Least-privilege permissions
        assert workflow.get("permissions") == {"contents": "read"}

        # Required CI steps present
        assert "3.11" in raw
        assert "requirements.txt" in raw
        assert "pytest tests -v" in raw
        assert "CodeSecurityScanner" in raw
        assert "DependencyVulnerabilityScanner" in raw
        assert "docker build --no-cache" in raw
