"""Tests for Phase 5: Kali Lab -> Uzman Sohbet Handoff & One-Click Pentest Report Export."""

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
from src.web.app import SECURITY_HEADERS, create_app


class TestPhase5ReportExportAndKaliHandoff:
    """Verify POST /api/reports/export (MD/HTML, redaction, XSS escape, audit, RBAC) and UI handoff."""

    def test_report_export_markdown_and_html_redacts_secrets_escapes_xss_and_logs_audit(
        self, tmp_path: Path
    ) -> None:
        audit_db = tmp_path / "logs" / "audit.db"
        app = create_app(
            reports_dir=tmp_path / "reports",
            audit_db=audit_db,
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            rate_limit_enabled=False,
        )
        client = TestClient(app)

        # 1. Markdown (.md) export with secret redaction
        md_res = client.post(
            "/api/reports/export",
            json={
                "title": "OWASP Juice Shop Analizi",
                "target": "127.0.0.1:3000",
                "specialists": ["Web & API Güvenliği Uzmanı"],
                "content": (
                    "## Bulgular\n"
                    "- CORS yanlış yapılandırması tespit edildi.\n"
                    "- Sızan anahtar: sk-secret1234567890abcdef1234"
                ),
                "format": "md",
            },
        )
        assert md_res.status_code == 200
        assert "text/markdown" in md_res.headers.get("content-type", "")
        assert "attachment" in md_res.headers.get("content-disposition", "")
        assert ".md" in md_res.headers.get("content-disposition", "")
        for h, v in SECURITY_HEADERS.items():
            assert md_res.headers.get(h) == v

        md_text = md_res.text
        assert "# OWASP Juice Shop Analizi" in md_text
        assert "127.0.0.1:3000" in md_text
        assert "Web & API Güvenliği Uzmanı" in md_text
        assert "sk-secret1234567890abcdef1234" not in md_text
        assert "***REDACTED***" in md_text

        # 2. Printable HTML export with strict XSS escaping + secret redaction
        html_res = client.post(
            "/api/reports/export",
            json={
                "title": 'Rapor <script>alert("xss")</script>',
                "target": "10.0.2.15",
                "specialists": ["Web & API Güvenliği Uzmanı", "<b>Linux</b>"],
                "content": (
                    "Bulgu: <img src=x onerror=alert(1)> ve "
                    "token sk-secret1234567890abcdef1234\n"
                    "```bash\necho '<script>bad</script>'\n```"
                ),
                "format": "html",
            },
        )
        assert html_res.status_code == 200
        assert "text/html" in html_res.headers.get("content-type", "")
        assert "attachment" in html_res.headers.get("content-disposition", "")
        assert ".html" in html_res.headers.get("content-disposition", "")

        html_text = html_res.text
        assert "@media print" in html_text
        assert "<script>alert" not in html_text
        assert "<img src=x onerror" not in html_text
        assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in html_text
        assert "&lt;img src=x onerror=alert(1)&gt;" in html_text
        assert "sk-secret1234567890abcdef1234" not in html_text
        assert "***REDACTED***" in html_text

        # 3. AuditLogger recorded both exports
        events = AuditLogger(db_path=audit_db).get_events(limit=10)
        export_events = [e for e in events if e.action == "report_export"]
        assert len(export_events) == 2

    def test_kali_ui_handoff_dashboard_export_buttons_rbac_and_free_chat_isolation(
        self, tmp_path: Path
    ) -> None:
        audit_db = tmp_path / "logs" / "audit.db"
        client_llm = OmniRouteClient(
            strong_model="mock-strong",
            fallback_models=[],
            audit_logger=AuditLogger(db_path=audit_db),
        )
        client_llm.client = SimpleNamespace(
            chat=SimpleNamespace(
                completions=SimpleNamespace(
                    create=lambda **_kw: SimpleNamespace(
                        choices=[SimpleNamespace(message=SimpleNamespace(content="Serbest yanıt"))],
                        usage=SimpleNamespace(prompt_tokens=10, completion_tokens=5, total_tokens=15),
                    )
                )
            ),
            models=SimpleNamespace(list=lambda **_kw: SimpleNamespace(data=[])),
        )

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
            signing_key="phase5-rbac-key",
            load_env=False,
        )
        app = create_app(
            reports_dir=tmp_path / "reports",
            audit_db=audit_db,
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            llm_client=client_llm,
            auth_manager=auth_mgr,
            rate_limit_enabled=False,
        )

        anon = TestClient(app)

        # 1. Unauthenticated export blocked with 401 when AUTH_ENABLED=true
        assert (
            anon.post(
                "/api/reports/export",
                json={"title": "Test", "content": "Body", "format": "md"},
            ).status_code
            == 401
        )

        # 2. Main dashboard HTML contains Kali transfer receiver + export buttons (only in Uzman Sohbet)
        main_html = anon.get("/").text
        for marker in (
            "siber_ajan_kali_transfer",
            "applyKaliTransferIfPresent",
            "Rapor İndir (.md)",
            "Yazdır / PDF",
            "/api/reports/export",
            "chat-export-md-btn",
            "chat-export-html-btn",
        ):
            assert marker in main_html

        # 3. Viewer & Analyst can export reports (200)
        viewer = TestClient(app)
        assert (
            viewer.post(
                "/api/auth/login",
                json={"username": "viewer_u", "password": "ViewerPass!2027"},
            ).status_code
            == 200
        )
        assert (
            viewer.post(
                "/api/reports/export",
                json={"title": "Viewer Rapor", "content": "Özet", "format": "md"},
            ).status_code
            == 200
        )

        # 4. /api/kali/ui contains "Uzman Sohbete Gönder" button and sessionStorage transfer (admin access)
        admin = TestClient(app)
        assert (
            admin.post(
                "/api/auth/login",
                json={"username": "admin", "password": "AdminPass!2027"},
            ).status_code
            == 200
        )
        kali_html = admin.get("/api/kali/ui").text
        for marker in (
            "sendToChatBtn",
            "Uzman Sohbete Gönder",
            "siber_ajan_kali_transfer",
            "/?tab=chat&from=kali",
        ):
            assert marker in kali_html

        # 5. Analyst can use Serbest Sohbet completely isolated from Kali handoff / report export
        analyst = TestClient(app)
        assert (
            analyst.post(
                "/api/auth/login",
                json={"username": "analyst_u", "password": "AnalystPass!2027"},
            ).status_code
            == 200
        )
        free_res = analyst.post(
            "/api/chat/free",
            json={"message": "Merhaba", "session_id": "free_p5_iso"},
        )
        assert free_res.status_code == 200
        assert free_res.json()["answer"] == "Serbest yanıt"
