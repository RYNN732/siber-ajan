"""Tests for Phase 6: Kali Lab Evidence Basket & Report Target Field Fix."""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient

# Ensure project root is on sys.path when invoked via bare `pytest`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.core.audit import AuditLogger
from src.core.auth import AuthManager, hash_password
from src.core.llm_client import OmniRouteClient
from src.web.app import create_app


class TestPhase6EvidenceBasketAndReportTarget:
    """Verify Evidence Basket UI, real target resolution in report exports, and Serbest Sohbet isolation."""

    def test_kali_ui_contains_evidence_basket_controls_and_transfer_logic(
        self, tmp_path: Path
    ) -> None:
        auth_mgr = AuthManager(
            enabled=True,
            username="admin",
            credential_hash=hash_password("AdminPass!2027", iterations=20_000),
            signing_key="phase6-kali-ui-key",
            load_env=False,
        )
        app = create_app(
            reports_dir=tmp_path / "reports",
            audit_db=tmp_path / "logs" / "audit.db",
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            auth_manager=auth_mgr,
            rate_limit_enabled=False,
        )

        admin = TestClient(app)
        assert (
            admin.post(
                "/api/auth/login",
                json={"username": "admin", "password": "AdminPass!2027"},
            ).status_code
            == 200
        )

        res = admin.get("/api/kali/ui")
        assert res.status_code == 200
        html = res.text

        for marker in (
            'id="addToBasketBtn"',
            "Vaka Sepetine Ekle",
            'id="evidenceBasketCard"',
            'id="basketCountBadge"',
            'id="clearBasketBtn"',
            'id="sendBasketToChatBtn"',
            "Tüm Sepeti Uzman Sohbete Gönder",
            "siber_ajan_evidence_basket",
            "siber_ajan_kali_transfer",
            "addCurrentToBasket",
            "removeBasketItem",
            "clearBasket",
            "sendBasketToExpertChat",
            "--- [${idx + 1}]",
            "/?tab=chat&from=kali",
        ):
            assert marker in html, f"Expected marker missing in /api/kali/ui: {marker}"

    def test_dashboard_html_binds_real_target_to_session_and_avoids_chat_id_as_target(
        self, tmp_path: Path
    ) -> None:
        app = create_app(
            reports_dir=tmp_path / "reports",
            audit_db=tmp_path / "logs" / "audit.db",
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            rate_limit_enabled=False,
        )
        client = TestClient(app)
        html = client.get("/").text

        for marker in (
            "siber_ajan_chat_targets",
            "setSessionTarget",
            "getSessionTarget",
            "setSessionTarget(getActiveChatSessionId(), parsed.target)",
            "const resolvedTarget = getSessionTarget(sessionId);",
        ):
            assert marker in html, f"Expected target-tracking marker missing in index.html: {marker}"

        # Regression check: report export payload must NOT use sessionId as target
        assert "target: sessionId" not in html

    def test_report_export_renders_real_target_and_filters_chat_session_ids(
        self, tmp_path: Path
    ) -> None:
        app = create_app(
            reports_dir=tmp_path / "reports",
            audit_db=tmp_path / "logs" / "audit.db",
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            rate_limit_enabled=False,
        )
        client = TestClient(app)

        # 1. Real IP:port target appears verbatim in both MD and HTML exports
        for fmt in ("md", "html"):
            res = client.post(
                "/api/reports/export",
                json={
                    "title": "Çoklu Çıktı Pentest Raporu",
                    "target": "127.0.0.1:3000",
                    "specialists": ["Web & API Güvenliği Uzmanı", "Ağ & Port/Protokol Güvenliği Uzmanı"],
                    "content": "Nmap ve Nikto bulguları birleştirildi.",
                    "format": fmt,
                },
            )
            assert res.status_code == 200
            assert "127.0.0.1:3000" in res.text
            assert "Belirtilmedi" not in res.text

        # 2. Accidental chat-... session IDs or empty target are normalized to "Belirtilmedi"
        for bad_target in ("chat-20270101_abcd1234", "CHAT-99999", "default", "", None):
            for fmt in ("md", "html"):
                res = client.post(
                    "/api/reports/export",
                    json={
                        "title": "Oturum Hedef Testi",
                        "target": bad_target,
                        "specialists": ["Web & API Güvenliği Uzmanı"],
                        "content": "Doğrulama notu.",
                        "format": fmt,
                    },
                )
                assert res.status_code == 200
                assert "Belirtilmedi" in res.text
                if bad_target and bad_target.lower().startswith("chat-"):
                    assert bad_target not in res.text

    def test_free_chat_remains_isolated_after_phase6(self, tmp_path: Path) -> None:
        audit_db = tmp_path / "logs" / "audit.db"
        mock_llm = OmniRouteClient(
            strong_model="mock-strong",
            fallback_models=[],
            audit_logger=AuditLogger(db_path=audit_db),
        )
        mock_llm.client = SimpleNamespace(
            chat=SimpleNamespace(
                completions=SimpleNamespace(
                    create=lambda **_kw: SimpleNamespace(
                        choices=[SimpleNamespace(message=SimpleNamespace(content="İzole serbest yanıt"))],
                        usage=SimpleNamespace(prompt_tokens=8, completion_tokens=4, total_tokens=12),
                    )
                )
            ),
            models=SimpleNamespace(list=lambda **_kw: SimpleNamespace(data=[])),
        )
        app = create_app(
            reports_dir=tmp_path / "reports",
            audit_db=audit_db,
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            llm_client=mock_llm,
            rate_limit_enabled=False,
        )
        client = TestClient(app)

        res = client.post(
            "/api/chat/free",
            json={"message": "Merhaba", "session_id": "free-phase6-check"},
        )
        assert res.status_code == 200
        body = res.json()
        assert body["answer"] == "İzole serbest yanıt"
        assert "siber_ajan_evidence_basket" not in body["answer"]
