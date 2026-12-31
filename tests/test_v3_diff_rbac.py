"""Tests for V3 Phase 4: Report Diff / Trend Engine, RBAC (admin/analyst/viewer), and X-API-Key."""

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

from src.agents.verification_agent import VerificationAgent
from src.core.audit import AuditLogger
from src.core.auth import API_KEY_HEADER_NAME, AuthManager, hash_password
from src.core.security_guard import SecurityGuard
from src.reporting import ReportDiffEngine
from src.tools.code_scanner import CodeSecurityScanner
from src.tools.dependency_scanner import DependencyVulnerabilityScanner
from src.web.app import SECURITY_HEADERS, create_app

BASE_REPORT_MD = """# Çoklu Ajan Güvenlik Değerlendirme Raporu

- **Hedef:** `app/`

## 3. Doğrulanmış Bulgular Tablosu

| Önem | Kural ID | Dosya:Satır | Güven | Açıklama | Doğrulama Notu |
| --- | --- | --- | --- | --- | --- |
| HIGH | `PY-SQL-INJECTION` | `app/db.py:12` | high | Dinamik SQL sorgusu (key: sk-secret1234567890abcdef1234). | Doğrulandı. |
| MEDIUM | `PY-BIND-ALL` | `app/server.py:8` | medium | 0.0.0.0 bağlanması. | Doğrulandı. |
"""

TARGET_REPORT_IMPROVED_MD = """# Çoklu Ajan Güvenlik Değerlendirme Raporu

- **Hedef:** `app/`

## 3. Doğrulanmış Bulgular Tablosu

| Önem | Kural ID | Dosya:Satır | Güven | Açıklama | Doğrulama Notu |
| --- | --- | --- | --- | --- | --- |
| MEDIUM | `PY-BIND-ALL` | `app/server.py:8` | medium | 0.0.0.0 bağlanması. | Doğrulandı. |
| LOW | `CFG-INFO-NOTE` | `app/config.py:3` | low | Yeni düşük riskli gözlem. | Bilgi amaçlı. |
"""


class TestReportDiffEngine:
    """Unit tests for fixed / new / persistent diffing, risk_delta, and secret redaction."""

    def test_diff_computes_fixed_new_persistent_risk_delta_and_redacts_secrets(
        self, tmp_path: Path
    ) -> None:
        base_md = tmp_path / "scan_v1.md"
        target_md = tmp_path / "scan_v2.md"
        base_md.write_text(BASE_REPORT_MD, encoding="utf-8")
        target_md.write_text(TARGET_REPORT_IMPROVED_MD, encoding="utf-8")

        engine = ReportDiffEngine(security_guard=SecurityGuard(env_file=None))
        diff = engine.compare_files(base_md, target_md)

        assert diff["summary"]["fixed_count"] == 1
        assert diff["summary"]["new_count"] == 1
        assert diff["summary"]["persistent_count"] == 1

        assert diff["fixed"][0]["rule_id"] == "PY-SQL-INJECTION"
        assert diff["new"][0]["rule_id"] == "CFG-INFO-NOTE"
        assert diff["persistent"][0]["rule_id"] == "PY-BIND-ALL"

        # Secret inside fixed finding message must be redacted
        serialized = json.dumps(diff, ensure_ascii=False)
        assert "sk-secret1234567890abcdef1234" not in serialized
        assert "***REDACTED***" in serialized

        # High dropped (-1), Low increased (+1) -> overall risk score improved (7 -> 3)
        assert diff["risk_delta"]["delta"]["high"] == -1
        assert diff["risk_delta"]["delta"]["medium"] == 0
        assert diff["risk_delta"]["delta"]["low"] == 1
        assert diff["risk_delta"]["status"] == "improved"

        # Reverse comparison must report regressed
        rev = engine.compare_files(target_md, base_md)
        assert rev["risk_delta"]["status"] == "regressed"

        # Self comparison must report unchanged
        same = engine.compare_files(base_md, base_md)
        assert same["risk_delta"]["status"] == "unchanged"
        assert same["summary"]["fixed_count"] == 0
        assert same["summary"]["new_count"] == 0
        assert same["summary"]["persistent_count"] == 2


class TestWebDiffEndpointAndPathTraversal:
    """Tests for GET /api/reports/diff, UI Diff controls, and strict Path Traversal protection."""

    def test_web_diff_endpoint_and_path_traversal_blocking(self, tmp_path: Path) -> None:
        reports_dir = tmp_path / "reports"
        reports_dir.mkdir(parents=True)
        audit_db = tmp_path / "logs" / "audit.db"

        (reports_dir / "v1.md").write_text(BASE_REPORT_MD, encoding="utf-8")
        (reports_dir / "v2.md").write_text(TARGET_REPORT_IMPROVED_MD, encoding="utf-8")
        (tmp_path / ".env").write_text("OMNIROUTE_API_KEY=do_not_expose_diff\n", encoding="utf-8")

        app = create_app(
            reports_dir=reports_dir,
            audit_db=audit_db,
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            auth_manager=AuthManager(enabled=False, load_env=False),
        )
        client = TestClient(app)

        # Dashboard UI includes Karşılaştır (Diff) controls
        home = client.get("/")
        assert home.status_code == 200
        assert "Karşılaştır (Diff)" in home.text

        # Valid diff request
        res = client.get("/api/reports/diff", params={"base": "v1.md", "target": "v2.md"})
        assert res.status_code == 200
        body = res.json()
        assert body["summary"]["fixed_count"] == 1
        assert body["summary"]["new_count"] == 1
        assert body["summary"]["persistent_count"] == 1
        assert body["risk_delta"]["status"] == "improved"
        assert "sk-secret1234567890abcdef1234" not in res.text

        events = AuditLogger(db_path=audit_db).get_events(limit=10)
        assert any(ev.action == "report_diff" for ev in events)

        # Path traversal in base or target strictly rejected with 400
        for bad_params in (
            {"base": "../.env", "target": "v2.md"},
            {"base": "v1.md", "target": r"..\.env"},
            {"base": "sub/v1.md", "target": "v2.md"},
        ):
            tr_res = client.get("/api/reports/diff", params=bad_params)
            assert tr_res.status_code == 400
            assert "do_not_expose_diff" not in tr_res.text


class TestRbacAndApiKeyEnforcement:
    """Verify viewer/analyst/admin RBAC matrix, 403 AUTH_FORBIDDEN audit log, and X-API-Key."""

    def _build_rbac_app(self, tmp_path: Path):
        reports_dir = tmp_path / "reports"
        reports_dir.mkdir(parents=True, exist_ok=True)
        (reports_dir / "r1.md").write_text(BASE_REPORT_MD, encoding="utf-8")
        (reports_dir / "r2.md").write_text(TARGET_REPORT_IMPROVED_MD, encoding="utf-8")

        sample_target = tmp_path / "target_code"
        sample_target.mkdir()
        (sample_target / "app.py").write_text("x = 1\n", encoding="utf-8")

        audit_db = tmp_path / "logs" / "audit.db"
        auth_mgr = AuthManager(
            enabled=True,
            username="admin",
            credential_hash=hash_password("AdminPass!2027", iterations=20_000),
            users=[
                {
                    "username": "alice_analyst",
                    "password_hash": hash_password("AnalystPass!2027", iterations=20_000),
                    "role": "analyst",
                },
                {
                    "username": "bob_viewer",
                    "password_hash": hash_password("ViewerPass!2027", iterations=20_000),
                    "role": "viewer",
                },
            ],
            api_keys={
                "ci-viewer-key-111": "viewer",
                "ci-analyst-key-222": "analyst",
                "ci-admin-key-333": "admin",
            },
            signing_key="rbac-test-signing-key-2027",
            load_env=False,
        )
        mock_llm = MagicMock()
        mock_llm.chat.return_value = "Mock Türkçe yanıt."

        app = create_app(
            reports_dir=reports_dir,
            audit_db=audit_db,
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            llm_client=mock_llm,
            auth_manager=auth_mgr,
            rate_limit_enabled=False,
        )
        return app, AuditLogger(db_path=audit_db), sample_target

    def test_viewer_blocked_from_analysis_with_403_and_auth_forbidden_audit(
        self, tmp_path: Path
    ) -> None:
        app, audit_logger, sample_target = self._build_rbac_app(tmp_path)
        client = TestClient(app)

        login_res = client.post(
            "/api/auth/login",
            json={"username": "bob_viewer", "password": "ViewerPass!2027"},
        )
        assert login_res.status_code == 200
        assert login_res.json()["role"] == "viewer"

        # Viewer allowed read-only endpoints
        assert client.get("/api/health").status_code == 200
        assert client.get("/api/reports").status_code == 200
        assert (
            client.get("/api/reports/diff", params={"base": "r1.md", "target": "r2.md"}).status_code
            == 200
        )
        assert client.get("/api/memory").status_code == 200
        assert client.get("/api/audit").status_code == 200

        # Viewer denied analysis / chat / KB seed -> 403 Forbidden + AUTH_FORBIDDEN log
        run_res = client.post(
            "/api/run",
            json={"mode": "scan-code", "path": str(sample_target), "multi_agent": True},
        )
        assert run_res.status_code == 403
        for header, expected_val in SECURITY_HEADERS.items():
            assert run_res.headers.get(header) == expected_val

        assert client.post("/api/chat", json={"question": "test"}).status_code == 403
        assert client.post("/api/memory/seed").status_code == 403

        forbidden_events = audit_logger.get_events(limit=20, status="AUTH_FORBIDDEN")
        assert len(forbidden_events) >= 3
        assert any(ev.target == "/api/run" for ev in forbidden_events)

    def test_analyst_can_run_analysis_and_chat_but_cannot_seed_kb(self, tmp_path: Path) -> None:
        app, audit_logger, sample_target = self._build_rbac_app(tmp_path)
        client = TestClient(app)

        login_res = client.post(
            "/api/auth/login",
            json={"username": "alice_analyst", "password": "AnalystPass!2027"},
        )
        assert login_res.status_code == 200
        assert login_res.json()["role"] == "analyst"

        # Analyst allowed to run analysis and chat
        run_res = client.post(
            "/api/run",
            json={"mode": "scan-code", "path": str(sample_target), "multi_agent": True},
        )
        assert run_res.status_code == 200
        assert client.post("/api/chat", json={"question": "SQLi triage?"}).status_code == 200

        # Analyst denied admin-only KB seed -> 403 + AUTH_FORBIDDEN
        seed_res = client.post("/api/memory/seed")
        assert seed_res.status_code == 403
        forbidden_events = audit_logger.get_events(limit=10, status="AUTH_FORBIDDEN")
        assert any(ev.target == "/api/memory/seed" for ev in forbidden_events)

    def test_x_api_key_authentication_and_role_enforcement(self, tmp_path: Path) -> None:
        app, audit_logger, sample_target = self._build_rbac_app(tmp_path)
        client = TestClient(app)

        # Invalid API key -> 401 AUTH_FAILED
        bad_key = client.get("/api/reports", headers={API_KEY_HEADER_NAME: "wrong-key"})
        assert bad_key.status_code == 401
        assert len(audit_logger.get_events(limit=5, status="AUTH_FAILED")) >= 1

        # Viewer API key -> can read diff (200), cannot start run (403)
        viewer_headers = {API_KEY_HEADER_NAME: "ci-viewer-key-111"}
        assert (
            client.get(
                "/api/reports/diff",
                params={"base": "r1.md", "target": "r2.md"},
                headers=viewer_headers,
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/run",
                json={"mode": "scan-code", "path": str(sample_target)},
                headers=viewer_headers,
            ).status_code
            == 403
        )

        # Admin API key -> allowed admin-only seed (200)
        admin_headers = {API_KEY_HEADER_NAME: "ci-admin-key-333"}
        assert client.post("/api/memory/seed", headers=admin_headers).status_code == 200


class TestV3Phase4SelfAudit:
    """Confirm V3 Phase 4 additions keep self-audit at 0 High/Medium findings."""

    def test_self_audit_passes_with_zero_high_or_medium_findings(self, tmp_path: Path) -> None:
        audit_logger = AuditLogger(db_path=tmp_path / "audit.db")
        verifier = VerificationAgent(llm_client=None, audit_logger=audit_logger, use_llm=False)

        for target_label, tool, scan_target in (
            ("src", CodeSecurityScanner(audit_logger=audit_logger), PROJECT_ROOT / "src"),
            (
                "requirements.txt",
                DependencyVulnerabilityScanner(audit_logger=audit_logger),
                PROJECT_ROOT / "requirements.txt",
            ),
        ):
            res = tool.run(str(scan_target))
            assert res.success is True
            ver = verifier.execute({"target": target_label, "findings": res.findings})
            blocking = [
                f
                for f in ver.findings
                if f.get("verified") and str(f.get("severity", "")).lower() in {"high", "medium"}
            ]
            assert blocking == [], f"Unexpected findings in {target_label}: {blocking}"
