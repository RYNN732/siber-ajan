"""Tests for V3 Phase 7: Quality Gate (Policy-as-Code), Suppression Engine, CLI --fail-on, and RBAC."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

# Ensure project root is on sys.path when invoked via bare `pytest`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.agents.verification_agent import VerificationAgent
from src.core.audit import AuditLogger
from src.core.auth import AuthManager, hash_password
from src.core.policy import (
    PolicyGate,
    SuppressionStore,
    compute_finding_fingerprint,
)
from src.core.security_guard import SecurityGuard
from src.main import run_cli
from src.tools.code_scanner import CodeSecurityScanner
from src.tools.dependency_scanner import DependencyVulnerabilityScanner
from src.web.app import SECURITY_HEADERS, create_app

SAMPLE_FAIL_REPORT_MD = """# Çoklu Ajan Güvenlik Değerlendirme Raporu

- **Hedef:** `app/`

## 3. Doğrulanmış Bulgular Tablosu

| Önem | Kural ID | Dosya:Satır | Güven | Açıklama | Doğrulama Notu |
| --- | --- | --- | --- | --- | --- |
| HIGH | `PY-EVAL` | `app/calc.py:12` | high | Güvensiz eval() kullanımı. | Doğrulandı. |
| MEDIUM | `PY-BIND-ALL` | `app/server.py:5` | medium | 0.0.0.0 bağlanması. | Doğrulandı. |
"""


class TestPolicyGateAndSuppressionStore:
    """Unit tests for PolicyGate thresholds, active vs expired suppressions, and redaction."""

    def test_policy_gate_pass_fail_thresholds(self) -> None:
        gate = PolicyGate(max_high=0, max_medium=2, max_low=-1, load_env=False)

        # Within thresholds -> PASS
        pass_res = gate.evaluate_findings(
            [
                {"rule_id": "M1", "severity": "medium", "file": "a.py", "line": 1, "verified": True},
                {"rule_id": "M2", "severity": "medium", "file": "a.py", "line": 2, "verified": True},
                {"rule_id": "L1", "severity": "low", "file": "a.py", "line": 3, "verified": True},
                {"rule_id": "FP", "severity": "high", "file": "tests/t.py", "line": 1, "verified": False},
            ]
        )
        assert pass_res["status"] == "PASS"
        assert pass_res["violations"] == []
        assert pass_res["counts"]["high"] == 0
        assert pass_res["counts"]["medium"] == 2
        assert pass_res["counts"]["low"] == 1

        # Exceeds max_high and max_medium -> FAIL with clear violations
        fail_res = gate.evaluate_findings(
            [
                {"rule_id": "H1", "severity": "high", "file": "a.py", "line": 1, "verified": True},
                {"rule_id": "M1", "severity": "medium", "file": "a.py", "line": 2, "verified": True},
                {"rule_id": "M2", "severity": "medium", "file": "a.py", "line": 3, "verified": True},
                {"rule_id": "M3", "severity": "medium", "file": "a.py", "line": 4, "verified": True},
            ]
        )
        assert fail_res["status"] == "FAIL"
        assert len(fail_res["violations"]) == 2

    def test_active_suppression_passes_gate_and_expired_suppression_fails_again(
        self, tmp_path: Path
    ) -> None:
        audit_db = tmp_path / "audit.db"
        audit_logger = AuditLogger(db_path=audit_db)
        store = SuppressionStore(
            db_path=tmp_path / "suppressions.db",
            audit_logger=audit_logger,
            security_guard=SecurityGuard(env_file=None),
        )
        gate = PolicyGate(max_high=0, max_medium=5, max_low=-1, load_env=False)

        finding = {
            "rule_id": "PY-EVAL",
            "severity": "high",
            "file": "app/calc.py",
            "line": 12,
            "message": "eval() detected",
            "verified": True,
        }
        fp = compute_finding_fingerprint(finding)

        # 1. Without suppression -> FAIL
        assert gate.evaluate_findings([finding], suppression_store=store)["status"] == "FAIL"

        # 2. Add active suppression (secret inside reason must be redacted)
        sup = store.add_suppression(
            fingerprint=fp,
            rule_id="PY-EVAL",
            reason="Lab sandbox only; ticket key sk-secret1234567890abcdef1234",
            approved_by="admin",
            expires_days=30,
        )
        assert sup.active is True
        assert "sk-secret1234567890abcdef1234" not in sup.reason
        assert "***REDACTED***" in sup.reason

        # Gate now PASSES while keeping suppressed count = 1 for audit trail
        eval_suppressed = gate.evaluate_findings([finding], suppression_store=store)
        assert eval_suppressed["status"] == "PASS"
        assert eval_suppressed["counts"]["high"] == 0
        assert eval_suppressed["counts"]["suppressed"] == 1
        assert len(eval_suppressed["suppressed_findings"]) == 1

        # Remove active suppression and add an EXPIRED suppression -> automatically inactive -> FAIL
        assert store.remove_suppression(sup.suppression_id) is True
        expired = store.add_suppression(
            fingerprint=fp,
            rule_id="PY-EVAL",
            reason="Old temporary exception",
            approved_by="admin",
            expires_at="2020-01-01T00:00:00+00:00",
        )
        assert expired.active is False

        eval_expired = gate.evaluate_findings([finding], suppression_store=store)
        assert eval_expired["status"] == "FAIL"
        assert eval_expired["counts"]["high"] == 1
        assert eval_expired["counts"]["suppressed"] == 0

        # Confirm audit log recorded SUPPRESSION_ADDED and SUPPRESSION_REMOVED
        assert len(audit_logger.get_events(limit=10, status="SUPPRESSION_ADDED")) == 2
        assert len(audit_logger.get_events(limit=10, status="SUPPRESSION_REMOVED")) == 1


class TestCliFailOnQualityGate:
    """Verify CLI --fail-on exits with code 2 on unsuppressed findings and 0 when suppressed."""

    def test_cli_fail_on_returns_exit_code_2_and_passes_when_suppressed(
        self, tmp_path: Path
    ) -> None:
        sample_src = tmp_path / "app"
        sample_src.mkdir()
        (sample_src / "calc.py").write_text("def danger(x):\n    return eval(x)\n", encoding="utf-8")

        out_dir = tmp_path / "reports"
        audit_db = tmp_path / "logs" / "audit.db"
        mem_db = tmp_path / "logs" / "memory.db"
        sup_db = tmp_path / "logs" / "suppressions.db"

        mock_llm = MagicMock()
        mock_llm.chat.return_value = "Mock özet."

        with patch("src.main.OmniRouteClient", return_value=mock_llm):
            rc_fail = run_cli(
                [
                    "--scan-code",
                    str(sample_src),
                    "--multi-agent",
                    "--fail-on",
                    "HIGH",
                    "--output-dir",
                    str(out_dir),
                    "--audit-db",
                    str(audit_db),
                    "--memory-db",
                    str(mem_db),
                    "--suppressions-db",
                    str(sup_db),
                ]
            )
        assert rc_fail == 2

        # Report contains Quality Gate status
        md_files = list(out_dir.glob("*.md"))
        assert md_files
        md_text = md_files[0].read_text(encoding="utf-8")
        assert "Quality Gate" in md_text
        assert "Susturulmuş Bulgu" in md_text

        # Suppress the exact PY-EVAL finding and re-run -> exit code 0!
        fp = compute_finding_fingerprint(
            {"rule_id": "PY-EVAL", "file": "calc.py", "line": 2}
        )
        SuppressionStore(db_path=sup_db).add_suppression(
            fingerprint=fp,
            rule_id="PY-EVAL",
            reason="Accepted in test fixture",
            approved_by="admin",
            expires_days=14,
        )

        with patch("src.main.OmniRouteClient", return_value=mock_llm):
            rc_pass = run_cli(
                [
                    "--scan-code",
                    str(sample_src),
                    "--multi-agent",
                    "--fail-on",
                    "HIGH",
                    "--output-dir",
                    str(out_dir),
                    "--audit-db",
                    str(audit_db),
                    "--memory-db",
                    str(mem_db),
                    "--suppressions-db",
                    str(sup_db),
                ]
            )
        assert rc_pass == 0


class TestWebPolicyAndSuppressionApiRbac:
    """Verify /api/suppressions, /api/policy/evaluate/{name}, RBAC (403), and Path Traversal (400)."""

    def test_web_policy_suppression_endpoints_rbac_and_path_traversal(
        self, tmp_path: Path
    ) -> None:
        reports_dir = tmp_path / "reports"
        reports_dir.mkdir(parents=True)
        audit_db = tmp_path / "logs" / "audit.db"

        (reports_dir / "gate_demo.md").write_text(SAMPLE_FAIL_REPORT_MD, encoding="utf-8")
        (tmp_path / ".env").write_text("OMNIROUTE_API_KEY=keep_hidden\n", encoding="utf-8")

        auth_mgr = AuthManager(
            enabled=True,
            username="admin",
            credential_hash=hash_password("AdminPass!2027", iterations=20_000),
            users=[
                {
                    "username": "analyst_u",
                    "password_hash": hash_password("AnalystPass!2027", iterations=20_000),
                    "role": "analyst",
                },
                {
                    "username": "viewer_u",
                    "password_hash": hash_password("ViewerPass!2027", iterations=20_000),
                    "role": "viewer",
                },
            ],
            signing_key="policy-rbac-key",
            load_env=False,
        )

        app = create_app(
            reports_dir=reports_dir,
            audit_db=audit_db,
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            suppressions_db=tmp_path / "logs" / "suppressions.db",
            auth_manager=auth_mgr,
            policy_gate=PolicyGate(max_high=0, max_medium=5, max_low=-1, load_env=False),
            rate_limit_enabled=False,
        )

        # Dashboard HTML contains Quality Gate badge & Suppression management section
        home = TestClient(app).get("/")
        assert home.status_code == 200
        assert "report-gate-badge" in home.text
        assert "Risk Kabul Yönetimi" in home.text

        admin_client = TestClient(app)
        assert (
            admin_client.post(
                "/api/auth/login",
                json={"username": "admin", "password": "AdminPass!2027"},
            ).status_code
            == 200
        )
        analyst_client = TestClient(app)
        assert (
            analyst_client.post(
                "/api/auth/login",
                json={"username": "analyst_u", "password": "AnalystPass!2027"},
            ).status_code
            == 200
        )
        viewer_client = TestClient(app)
        assert (
            viewer_client.post(
                "/api/auth/login",
                json={"username": "viewer_u", "password": "ViewerPass!2027"},
            ).status_code
            == 200
        )

        # 1. Viewer & Analyst can evaluate report policy & list suppressions
        eval1 = viewer_client.get("/api/policy/evaluate/gate_demo.md")
        assert eval1.status_code == 200
        assert eval1.json()["status"] == "FAIL"
        assert eval1.json()["counts"]["high"] == 1
        assert analyst_client.get("/api/suppressions").status_code == 200

        # 2. Path Traversal on /api/policy/evaluate strictly blocked with 400
        for bad_url in (
            "/api/policy/evaluate/..%2F.env",
            "/api/policy/evaluate/..%5C.env",
            "/api/policy/evaluate/subdir/gate_demo.md",
        ):
            tr = viewer_client.get(bad_url)
            assert tr.status_code == 400
            assert "keep_hidden" not in tr.text

        # 3. RBAC: viewer & analyst CANNOT create or delete suppressions -> 403 + AUTH_FORBIDDEN
        fp = compute_finding_fingerprint(
            {"rule_id": "PY-EVAL", "file": "app/calc.py", "line": 12}
        )
        sup_payload = {
            "fingerprint": fp,
            "rule_id": "PY-EVAL",
            "reason": "Temporarily accepted in lab environment",
            "expires_days": 30,
        }
        for unpriv in (viewer_client, analyst_client):
            res = unpriv.post("/api/suppressions", json=sup_payload)
            assert res.status_code == 403
            for h, v in SECURITY_HEADERS.items():
                assert res.headers.get(h) == v

        # 4. Admin creates suppression -> report policy flips to PASS with suppressed=1
        add_res = admin_client.post("/api/suppressions", json=sup_payload)
        assert add_res.status_code == 201
        sup_id = add_res.json()["suppression_id"]

        eval2 = viewer_client.get("/api/policy/evaluate/gate_demo.md")
        assert eval2.status_code == 200
        assert eval2.json()["status"] == "PASS"
        assert eval2.json()["counts"]["suppressed"] == 1

        # Viewer & Analyst CANNOT delete -> 403 + AUTH_FORBIDDEN
        assert viewer_client.delete(f"/api/suppressions/{sup_id}").status_code == 403
        assert analyst_client.delete(f"/api/suppressions/{sup_id}").status_code == 403

        forbidden = AuditLogger(db_path=audit_db).get_events(limit=20, status="AUTH_FORBIDDEN")
        assert len(forbidden) >= 4

        # 5. Admin deletes suppression -> policy flips back to FAIL
        assert admin_client.delete(f"/api/suppressions/{sup_id}").status_code == 200
        assert admin_client.delete(f"/api/suppressions/{sup_id}").status_code == 404
        assert viewer_client.get("/api/policy/evaluate/gate_demo.md").json()["status"] == "FAIL"


class TestV3Phase7SelfAudit:
    """Confirm V3 Phase 7 additions keep self-audit at 0 High/Medium findings."""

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
