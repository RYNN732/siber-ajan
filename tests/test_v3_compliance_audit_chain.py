"""Tests for V3 Phase 8: OWASP Top 10 2021 / MITRE ATT&CK Compliance Mapping & Hash-Chained Audit Log."""

from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path

from fastapi.testclient import TestClient

# Ensure project root is on sys.path when invoked via bare `pytest`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.agents.verification_agent import VerificationAgent
from src.core.audit import GENESIS_HASH, AuditLogger
from src.core.auth import AuthManager, hash_password
from src.core.security_guard import SecurityGuard
from src.reporting import ComplianceMapper, PdfReportExporter
from src.reporting.compliance_mapper import (
    OWASP_A01,
    OWASP_A02,
    OWASP_A03,
    OWASP_A06,
    OWASP_A08,
    OWASP_A10,
)
from src.tools.code_scanner import CodeSecurityScanner
from src.tools.dependency_scanner import DependencyVulnerabilityScanner
from src.web.app import create_app


class TestComplianceMapper:
    """Verify offline OWASP Top 10 (2021) & MITRE ATT&CK mapping, Analytics, and PDF integration."""

    def test_maps_sqli_xss_sca_secret_ssl_bypass_ssrf_and_lfi_accurately(self) -> None:
        mapper = ComplianceMapper(security_guard=SecurityGuard(env_file=None))

        sqli = mapper.map_finding({"rule_id": "PY-SQL-INJECTION", "cwe": "CWE-89"})
        assert sqli["owasp"] == OWASP_A03
        assert "T1190" in sqli["mitre"]

        xss = mapper.map_finding({"rule_id": "JS-DOM-XSS", "cwe": "CWE-79"})
        assert xss["owasp"] == OWASP_A03
        assert "T1190" in xss["mitre"]

        sca = mapper.map_finding({"rule_id": "SCA-VULN-PACKAGE", "cwe": "CWE-1104"})
        assert sca["owasp"] == OWASP_A06
        assert "T1195" in sca["mitre"]

        secret = mapper.map_finding({"rule_id": "SECRET-HARDCODED-API-KEY", "cwe": "CWE-798"})
        assert secret["owasp"] == OWASP_A02
        assert "T1552" in secret["mitre"]

        ssl_bypass = mapper.map_finding({"rule_id": "CS-SSL-VALIDATION-BYPASS", "cwe": "CWE-295"})
        assert ssl_bypass["owasp"] == OWASP_A02
        assert "T1557" in ssl_bypass["mitre"]

        ssrf = mapper.map_finding({"rule_id": "WEB-SSRF-METADATA", "cwe": "CWE-918"})
        assert ssrf["owasp"] == OWASP_A10
        assert "T1190" in ssrf["mitre"]

        lfi = mapper.map_finding({"rule_id": "PHP-LFI-INCLUDE", "cwe": "CWE-22"})
        assert lfi["owasp"] == OWASP_A01
        assert "T1083" in lfi["mitre"]

        deser = mapper.map_finding({"rule_id": "PHP-UNSERIALIZE", "cwe": "CWE-502"})
        assert deser["owasp"] == OWASP_A08

        summary = mapper.summarize_findings(
            [
                {"rule_id": "PY-SQL-INJECTION", "cwe": "CWE-89", "verified": True},
                {"rule_id": "JS-DOM-XSS", "cwe": "CWE-79", "verified": True},
                {"rule_id": "SCA-UNPINNED-VERSION", "cwe": "CWE-1104", "verified": True},
                {"rule_id": "SECRET-HARDCODED-API-KEY", "cwe": "CWE-798", "verified": True},
                {"rule_id": "CS-SSL-VALIDATION-BYPASS", "cwe": "CWE-295", "verified": True},
                {"rule_id": "IGNORED-FP", "verified": False},
            ]
        )
        assert summary["total_mapped"] == 5
        owasp_map = {item["category"]: item["count"] for item in summary["owasp_distribution"]}
        assert owasp_map[OWASP_A03] == 2
        assert owasp_map[OWASP_A02] == 2
        assert owasp_map[OWASP_A06] == 1

    def test_compliance_integrated_into_pdf_exporter_and_analytics_endpoint(
        self, tmp_path: Path
    ) -> None:
        reports_dir = tmp_path / "reports"
        reports_dir.mkdir(parents=True)

        md_report = """# Çoklu Ajan Güvenlik Değerlendirme Raporu

- **Hedef:** `app/`

## 3. Doğrulanmış Bulgular Tablosu

| Önem | Kural ID | Dosya:Satır | Güven | Açıklama | Doğrulama Notu |
| --- | --- | --- | --- | --- | --- |
| HIGH | `PY-SQL-INJECTION` | `app/db.py:10` | high | Dinamik SQL sorgusu. | Doğrulandı. |
| HIGH | `SECRET-HARDCODED-TOKEN` | `app/auth.py:4` | high | Gömülü gizli anahtar. | Doğrulandı. |
| MEDIUM | `SCA-UNPINNED-VERSION` | `requirements.txt:1` | medium | Sabitlenmemiş sürüm. | Doğrulandı. |
"""
        (reports_dir / "comp_demo.md").write_text(md_report, encoding="utf-8")

        # 1. PdfReportExporter produces valid PDF and computes compliance summary
        exporter = PdfReportExporter(security_guard=SecurityGuard(env_file=None))
        pdf_bytes = exporter.export_markdown_to_pdf_bytes(md_report, report_name="comp_demo.md")
        assert pdf_bytes.startswith(b"%PDF-")
        assert exporter.last_compliance_summary["total_mapped"] == 3
        owasp_cats = {
            item["category"] for item in exporter.last_compliance_summary["owasp_distribution"]
        }
        assert {OWASP_A03, OWASP_A02, OWASP_A06}.issubset(owasp_cats)

        # 2. /api/analytics/summary includes compliance_summary
        app = create_app(
            reports_dir=reports_dir,
            audit_db=tmp_path / "logs" / "audit.db",
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            auth_manager=AuthManager(enabled=False, load_env=False),
        )
        client = TestClient(app)
        res = client.get("/api/analytics/summary")
        assert res.status_code == 200
        comp = res.json()["compliance_summary"]
        assert comp["total_mapped"] == 3
        assert len(comp["owasp_distribution"]) >= 3
        assert len(comp["mitre_distribution"]) >= 3


class TestTamperEvidentAuditHashChain:
    """Verify SHA-256 hash chain, legacy migration, tamper detection, and GET /api/audit/verify."""

    def test_clean_chain_verifies_and_single_row_tampering_breaks_chain(
        self, tmp_path: Path
    ) -> None:
        audit_db = tmp_path / "logs" / "audit.db"
        logger = AuditLogger(db_path=audit_db)

        id1 = logger.log_event("agent_a", "scan", "src/a.py", "STARTED", {"step": 1})
        id2 = logger.log_event("agent_a", "scan", "src/a.py", "COMPLETED", {"findings": 2})
        id3 = logger.log_event("policy_gate", "evaluate", "rep.md", "PASS", {"high": 0})
        assert (id1, id2, id3) == (1, 2, 3)

        events = logger.get_events(limit=10)
        by_id = {ev.id: ev for ev in events}
        assert by_id[1].prev_hash == GENESIS_HASH
        assert by_id[2].prev_hash == by_id[1].entry_hash
        assert by_id[3].prev_hash == by_id[2].entry_hash

        # 1. Clean chain passes verification
        clean_check = logger.verify_chain()
        assert clean_check == {"valid": True, "checked_records": 3, "broken_at_id": None}

        # Setup FastAPI app with RBAC enabled (viewer allowed /api/audit/verify)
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
            signing_key="audit-chain-test-key",
            load_env=False,
        )
        app = create_app(
            reports_dir=tmp_path / "reports",
            audit_db=audit_db,
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            auth_manager=auth_mgr,
            rate_limit_enabled=False,
        )

        # Dashboard HTML includes Hash Chain verify button & OWASP card
        home = TestClient(app).get("/")
        assert home.status_code == 200
        assert "Bütünlüğü Doğrula (Hash Chain)" in home.text
        assert "OWASP Top 10 (2021)" in home.text

        viewer_client = TestClient(app)
        assert (
            viewer_client.post(
                "/api/auth/login",
                json={"username": "viewer_u", "password": "ViewerPass!2027"},
            ).status_code
            == 200
        )

        api_clean = viewer_client.get("/api/audit/verify")
        assert api_clean.status_code == 200
        assert api_clean.json()["valid"] is True
        assert api_clean.json()["broken_at_id"] is None

        # 2. Tamper directly with row id=2 in SQLite
        conn = sqlite3.connect(audit_db)
        try:
            with conn:
                conn.execute("UPDATE audit_logs SET status = 'TAMPERED' WHERE id = 2")
        finally:
            conn.close()

        tampered_check = logger.verify_chain()
        assert tampered_check["valid"] is False
        assert tampered_check["broken_at_id"] == 2

        api_tampered = viewer_client.get("/api/audit/verify")
        assert api_tampered.status_code == 200
        assert api_tampered.json()["valid"] is False
        assert api_tampered.json()["broken_at_id"] == 2

    def test_backward_compatible_migration_on_legacy_audit_table(self, tmp_path: Path) -> None:
        legacy_db = tmp_path / "legacy_audit.db"
        conn = sqlite3.connect(legacy_db)
        try:
            with conn:
                conn.execute(
                    """
                    CREATE TABLE audit_logs (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp TEXT NOT NULL,
                        agent_name TEXT NOT NULL,
                        action TEXT NOT NULL,
                        target TEXT NOT NULL,
                        status TEXT NOT NULL,
                        details TEXT NOT NULL
                    )
                    """
                )
        finally:
            conn.close()

        # Opening AuditLogger on legacy DB automatically migrates prev_hash & entry_hash
        logger = AuditLogger(db_path=legacy_db)
        logger.log_event("migrated_agent", "init", "local", "COMPLETED", "ok")
        assert logger.verify_chain() == {"valid": True, "checked_records": 1, "broken_at_id": None}


class TestV3Phase8SelfAudit:
    """Confirm V3 Phase 8 additions keep self-audit at 0 High/Medium findings."""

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
