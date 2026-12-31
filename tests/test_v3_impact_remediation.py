"""Tests for V3 Phase 9: Offline Threat & Impact Modeling + Code-Level Remediation Engine."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest.mock import MagicMock

from fastapi.testclient import TestClient

# Ensure project root is on sys.path when invoked via bare `pytest`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.agents.reporting_agent import ReportingAgent
from src.agents.verification_agent import VerificationAgent
from src.core.audit import AuditLogger
from src.core.auth import AuthManager, hash_password
from src.core.security_guard import SecurityGuard
from src.reporting import ImpactRemediationEngine, PdfReportExporter
from src.tools.code_scanner import CodeSecurityScanner
from src.tools.dependency_scanner import DependencyVulnerabilityScanner
from src.web.app import SECURITY_HEADERS, create_app

SAMPLE_IMPACT_REPORT_MD = """# Çoklu Ajan Güvenlik Değerlendirme Raporu

- **Hedef:** `app/`

## 3. Doğrulanmış Bulgular Tablosu

| Önem | Kural ID | Dosya:Satır | Güven | Açıklama | Doğrulama Notu |
| --- | --- | --- | --- | --- | --- |
| HIGH | `PY-SQL-INJECTION` | `app/db.py:14` | high | Dinamik SQL sorgusu (sk-secret1234567890abcdef1234). | Doğrulandı. |
| HIGH | `SECRET-HARDCODED-API-KEY` | `app/config.py:3` | high | Gömülü API anahtarı tespit edildi. | Doğrulandı. |
| HIGH | `PHP-LFI-INCLUDE` | `web/view.php:9` | high | Dinamik dosya dahil etme. | Doğrulandı. |
| MEDIUM | `JS-DOM-XSS` | `ui/app.js:22` | medium | Güvensiz DOM ataması. | Doğrulandı. |
| MEDIUM | `SCA-UNPINNED-VERSION` | `requirements.txt:1` | medium | Sabitlenmemiş bağımlılık sürümü. | Doğrulandı. |
| LOW | `CFG-INFO` | `app/meta.py:1` | low | Bilgilendirme kaydı. | Bilgi amaçlı. |
"""


class TestImpactRemediationEngine:
    """Unit tests for threat scenarios, CIA/data impact, compound risks, and remediation plans."""

    def test_analyzes_sqli_xss_lfi_secret_sca_with_compound_risks_and_redaction(self) -> None:
        engine = ImpactRemediationEngine(security_guard=SecurityGuard(env_file=None))
        findings = [
            {
                "rule_id": "PY-SQL-INJECTION",
                "severity": "high",
                "cwe": "CWE-89",
                "file": "app/db.py",
                "line": 14,
                "message": "Dynamic SQL with leaked key sk-secret1234567890abcdef1234",
                "verified": True,
            },
            {
                "rule_id": "JS-DOM-XSS",
                "severity": "medium",
                "cwe": "CWE-79",
                "file": "ui/app.js",
                "line": 22,
                "message": "Unsafe DOM insertion",
                "verified": True,
            },
            {
                "rule_id": "PHP-LFI-INCLUDE",
                "severity": "high",
                "cwe": "CWE-22",
                "file": "web/view.php",
                "line": 9,
                "message": "Dynamic file include",
                "verified": True,
            },
            {
                "rule_id": "SECRET-HARDCODED-API-KEY",
                "severity": "high",
                "cwe": "CWE-798",
                "file": "app/config.py",
                "line": 3,
                "message": "Hardcoded key detected",
                "verified": True,
            },
            {
                "rule_id": "SCA-VULN-PACKAGE",
                "severity": "medium",
                "cwe": "CWE-1104",
                "file": "requirements.txt",
                "line": 1,
                "message": "Legacy package version",
                "verified": True,
            },
            {
                "rule_id": "LOW-INFO",
                "severity": "low",
                "file": "app/info.py",
                "line": 1,
                "verified": True,
            },
            {
                "rule_id": "FALSE-POSITIVE",
                "severity": "high",
                "file": "tests/t.py",
                "line": 1,
                "verified": False,
            },
        ]

        result = engine.analyze_findings(findings, target="app/")
        assert result["analyzed_count"] == 5  # Low and verified=False excluded
        assert result["high_count"] == 3
        assert result["medium_count"] == 2

        # Secret must be redacted across entire output
        serialized = json.dumps(result, ensure_ascii=False)
        assert "sk-secret1234567890abcdef1234" not in serialized
        assert "***REDACTED***" in serialized

        # Verify each item includes all 4 structured defensive components
        categories = {item["category"] for item in result["items"]}
        assert categories == {"sqli", "xss", "lfi_traversal", "hardcoded_secret", "sca_dependency"}

        for item in result["items"]:
            assert item["threat_scenario"]
            impact = item["data_and_access_impact"]
            assert impact["readable_data"]
            assert impact["modifiable_assets"]
            assert impact["affected_privilege_scope"]
            assert "cia_impact" in impact
            remed = item["remediation_plan"]
            assert len(remed["steps"]) >= 1
            assert remed["secure_code_example"]
            assert len(remed["verification_checklist"]) >= 1

        # Verify compound risks detected for coexisting weaknesses
        compound_ids = {c["id"] for c in result["compound_risks"]}
        assert "COMPOUND-SECRET-EXPOSURE" in compound_ids
        assert "COMPOUND-DB-PRIVILEGE-ESCALATION" in compound_ids
        assert "COMPOUND-SUPPLY-CHAIN-APP-EXPOSURE" in compound_ids

    def test_reporting_agent_and_pdf_embed_impact_and_remediation_section(
        self, tmp_path: Path
    ) -> None:
        audit_logger = AuditLogger(db_path=tmp_path / "audit.db")
        mock_llm = MagicMock()
        mock_llm.chat.return_value = "Yönetici özeti."

        reporter = ReportingAgent(
            llm_client=mock_llm,
            audit_logger=audit_logger,
            use_llm=False,
        )
        res = reporter.execute(
            {
                "target": "app/db.py",
                "task": "SAST Scan",
                "output_dir": str(tmp_path / "reports"),
                "findings": [
                    {
                        "rule_id": "PY-SQL-INJECTION",
                        "severity": "high",
                        "file": "app/db.py",
                        "line": 14,
                        "message": "Dynamic SQL query",
                        "recommendation": "Use parameterized queries.",
                        "verified": True,
                    }
                ],
            }
        )
        assert res.status == "SUCCESS"
        md_content = res.metadata["report_content"]
        assert "Tehdit Senaryosu, Veri/Yetki Etkisi & Düzeltme Planı" in md_content
        assert "Erişilebilecek Veriler" in md_content

        pdf_bytes = PdfReportExporter(
            security_guard=SecurityGuard(env_file=None)
        ).export_markdown_to_pdf_bytes(md_content, report_name="impact_demo.md")
        assert pdf_bytes.startswith(b"%PDF-")
        assert len(pdf_bytes) > 1000


class TestWebImpactEndpointAndPathTraversal:
    """Verify GET /api/reports/{name}/impact, viewer RBAC, UI cards, and Path Traversal (400)."""

    def test_impact_endpoint_returns_200_and_blocks_path_traversal(
        self, tmp_path: Path
    ) -> None:
        reports_dir = tmp_path / "reports"
        reports_dir.mkdir(parents=True)
        audit_db = tmp_path / "logs" / "audit.db"

        (reports_dir / "impact_sample.md").write_text(
            SAMPLE_IMPACT_REPORT_MD, encoding="utf-8"
        )
        (tmp_path / ".env").write_text("OMNIROUTE_API_KEY=hidden_impact_secret\n", encoding="utf-8")

        auth_mgr = AuthManager(
            enabled=True,
            username="admin",
            credential_hash=hash_password("AdminPass!2027", iterations=20_000),
            users=[
                {
                    "username": "viewer_u",
                    "password_hash": hash_password("ViewerPass!2027", iterations=20_000),
                    "role": "viewer",
                }
            ],
            signing_key="impact-endpoint-key",
            load_env=False,
        )

        app = create_app(
            reports_dir=reports_dir,
            audit_db=audit_db,
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            auth_manager=auth_mgr,
            rate_limit_enabled=False,
        )

        # Dashboard HTML contains Impact & Remediation panel labels
        home = TestClient(app).get("/")
        assert home.status_code == 200
        assert "Etki &amp; Düzeltme Analizi" in home.text
        assert "Nereye Erişilebilir / Ne Değiştirilebilir?" in home.text

        viewer_client = TestClient(app)
        assert (
            viewer_client.post(
                "/api/auth/login",
                json={"username": "viewer_u", "password": "ViewerPass!2027"},
            ).status_code
            == 200
        )

        # 1. Legitimate report returns 200 with structured threat/impact/remediation JSON
        res = viewer_client.get("/api/reports/impact_sample.md/impact")
        assert res.status_code == 200
        for h, v in SECURITY_HEADERS.items():
            assert res.headers.get(h) == v

        body = res.json()
        assert body["analyzed_count"] == 5
        assert len(body["compound_risks"]) >= 2
        assert "sk-secret1234567890abcdef1234" not in res.text

        # 2. Path Traversal strictly blocked with 400
        for bad_url in (
            "/api/reports/..%2F.env/impact",
            "/api/reports/..%5C.env/impact",
            "/api/reports/subdir/impact_sample.md/impact",
        ):
            tr = viewer_client.get(bad_url)
            assert tr.status_code == 400
            assert "hidden_impact_secret" not in tr.text


class TestV3Phase9SelfAudit:
    """Confirm V3 Phase 9 additions keep self-audit at 0 High/Medium findings."""

    def test_self_audit_passes_with_zero_high_or_medium_findings(self, tmp_path: Path) -> None:
        audit_logger = AuditLogger(db_path=tmp_path / "audit.db")
        verifier = VerificationAgent(llm_client=None, audit_logger=audit_logger, use_llm=False)

        for label, tool, scan_path in (
            ("src", CodeSecurityScanner(audit_logger=audit_logger), PROJECT_ROOT / "src"),
            (
                "requirements.txt",
                DependencyVulnerabilityScanner(audit_logger=audit_logger),
                PROJECT_ROOT / "requirements.txt",
            ),
        ):
            res = tool.run(str(scan_path))
            assert res.success is True
            ver = verifier.execute({"target": label, "findings": res.findings})
            blocking = [
                f
                for f in ver.findings
                if f.get("verified") and str(f.get("severity", "")).lower() in {"high", "medium"}
            ]
            assert blocking == [], f"Unexpected findings in {label}: {blocking}"
