"""Tests for Phase 8: Persistent SQLite Engagement Manager, API/RBAC, Kali Lab UI & Free Chat Isolation."""

from __future__ import annotations

import sqlite3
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
from src.core.engagement_manager import EngagementManager
from src.core.llm_client import OmniRouteClient
from src.web.app import create_app


class TestPhase8EngagementManagerAndApi:
    """Verify SQLite CRUD, ON DELETE CASCADE, secret redaction, RBAC, Kali Lab UI, and Serbest Sohbet isolation."""

    def test_engagement_crud_secret_redaction_single_delete_and_cascade_delete(
        self, tmp_path: Path
    ) -> None:
        audit_db = tmp_path / "logs" / "audit.db"
        engagements_db = tmp_path / "logs" / "engagements.db"
        app = create_app(
            reports_dir=tmp_path / "reports",
            audit_db=audit_db,
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            engagements_db=engagements_db,
            rate_limit_enabled=False,
        )
        client = TestClient(app)

        # 1. Initially empty
        list_empty = client.get("/api/engagements")
        assert list_empty.status_code == 200
        assert list_empty.json() == {"count": 0, "engagements": []}

        # 2. Create engagement (notes contain secret that must be redacted)
        create_res = client.post(
            "/api/engagements",
            json={
                "name": "OWASP Juice Shop Lab",
                "target": "127.0.0.1:3000",
                "notes": "Test token sk-secret9876543210abcdef1234",
            },
        )
        assert create_res.status_code == 201
        eng = create_res.json()["engagement"]
        eng_id = eng["id"]
        assert eng["name"] == "OWASP Juice Shop Lab"
        assert eng["target"] == "127.0.0.1:3000"
        assert eng["status"] == "active"
        assert "sk-secret9876543210abcdef1234" not in eng["notes"]
        assert "***REDACTED***" in eng["notes"]

        # 3. Add two evidences (second contains Bearer secret -> must be redacted)
        ev1_res = client.post(
            f"/api/engagements/{eng_id}/evidences",
            json={
                "tool": "nmap",
                "target": "127.0.0.1",
                "command": "nmap -sV -p 3000 127.0.0.1",
                "output": "3000/tcp open http Node.js Express",
            },
        )
        assert ev1_res.status_code == 201
        ev1_id = ev1_res.json()["evidence"]["id"]
        assert ev1_res.json()["evidence_count"] == 1

        ev2_res = client.post(
            f"/api/engagements/{eng_id}/evidences",
            json={
                "tool": "nikto",
                "target": "127.0.0.1:3000",
                "command": "nikto -h http://127.0.0.1:3000",
                "output": "Authorization: Bearer super_secret_token_999999999\n+ /ftp/ exposed",
            },
        )
        assert ev2_res.status_code == 201
        ev2 = ev2_res.json()["evidence"]
        assert ev2_res.json()["evidence_count"] == 2
        assert "super_secret_token_999999999" not in ev2["output"]
        assert "***REDACTED***" in ev2["output"]

        # 4. List & detail show accurate evidence_count and ordered evidences
        list_res = client.get("/api/engagements")
        assert list_res.status_code == 200
        assert list_res.json()["count"] == 1
        assert list_res.json()["engagements"][0]["evidence_count"] == 2

        detail_res = client.get(f"/api/engagements/{eng_id}")
        assert detail_res.status_code == 200
        detail = detail_res.json()["engagement"]
        assert detail["evidence_count"] == 2
        assert [e["tool"] for e in detail["evidences"]] == ["nmap", "nikto"]

        # 5. Delete single evidence
        del_ev = client.delete(f"/api/engagements/{eng_id}/evidences/{ev1_id}")
        assert del_ev.status_code == 200
        detail_after = client.get(f"/api/engagements/{eng_id}").json()["engagement"]
        assert detail_after["evidence_count"] == 1
        assert detail_after["evidences"][0]["tool"] == "nikto"

        # 6. Delete engagement -> ON DELETE CASCADE removes remaining evidences in SQLite
        del_eng = client.delete(f"/api/engagements/{eng_id}")
        assert del_eng.status_code == 200
        assert client.get(f"/api/engagements/{eng_id}").status_code == 404

        with sqlite3.connect(engagements_db) as conn:
            remaining_ev = conn.execute("SELECT COUNT(*) FROM engagement_evidences").fetchone()[0]
            remaining_eng = conn.execute("SELECT COUNT(*) FROM engagements").fetchone()[0]
        assert remaining_ev == 0
        assert remaining_eng == 0

        # 7. AuditLogger captured lifecycle events
        events = AuditLogger(db_path=audit_db).get_events(limit=20)
        actions = {e.action for e in events}
        assert {
            "engagement_created",
            "engagement_evidence_added",
            "engagement_evidence_deleted",
            "engagement_deleted",
        }.issubset(actions)

    def test_kali_ui_contains_engagement_selector_rbac_and_free_chat_isolation(
        self, tmp_path: Path
    ) -> None:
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
                        choices=[SimpleNamespace(message=SimpleNamespace(content="İzole serbest faz8"))],
                        usage=SimpleNamespace(prompt_tokens=6, completion_tokens=4, total_tokens=10),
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
            signing_key="phase8-rbac-key",
            load_env=False,
        )
        app = create_app(
            reports_dir=tmp_path / "reports",
            audit_db=audit_db,
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            engagements_db=tmp_path / "logs" / "engagements.db",
            llm_client=mock_llm,
            auth_manager=auth_mgr,
            rate_limit_enabled=False,
        )

        # 1. Viewer can read engagements (200) but cannot create/delete (403)
        viewer = TestClient(app)
        assert (
            viewer.post(
                "/api/auth/login",
                json={"username": "viewer_u", "password": "ViewerPass!2027"},
            ).status_code
            == 200
        )
        assert viewer.get("/api/engagements").status_code == 200
        assert (
            viewer.post(
                "/api/engagements",
                json={"name": "Blocked", "target": "127.0.0.1"},
            ).status_code
            == 403
        )

        # 2. Analyst can create/manage engagements and use isolated Serbest Sohbet
        analyst = TestClient(app)
        assert (
            analyst.post(
                "/api/auth/login",
                json={"username": "analyst_u", "password": "AnalystPass!2027"},
            ).status_code
            == 200
        )
        created = analyst.post(
            "/api/engagements",
            json={"name": "Analyst Lab", "target": "10.0.2.15"},
        )
        assert created.status_code == 201
        eng_id = created.json()["engagement"]["id"]
        assert (
            analyst.post(
                f"/api/engagements/{eng_id}/evidences",
                json={"tool": "whatweb", "target": "10.0.2.15", "output": "Apache/2.4"},
            ).status_code
            == 201
        )
        assert analyst.delete(f"/api/engagements/{eng_id}").status_code == 200

        free_res = analyst.post(
            "/api/chat/free",
            json={"message": "Merhaba", "session_id": "free_p8_iso"},
        )
        assert free_res.status_code == 200
        assert free_res.json()["answer"] == "İzole serbest faz8"

        # 3. /api/kali/ui renders #engagementSelect, + Yeni Vaka, and persistent SQLite API hooks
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
            'id="engagementSelect"',
            'id="newEngagementBtn"',
            "+ Yeni Vaka",
            "/api/engagements",
            "/evidences",
            "createNewEngagement",
            "onEngagementChanged",
            "siber_ajan_evidence_basket",
        ):
            assert marker in kali_html, f"Missing marker in /api/kali/ui: {marker}"

        # 4. Dashboard index.html persists target in localStorage across restarts
        dash_html = admin.get("/").text
        assert "localStorage.setItem(CHAT_TARGETS_STORAGE_KEY" in dash_html
        assert "localStorage.getItem(CHAT_TARGETS_STORAGE_KEY)" in dash_html

    def test_direct_manager_parameterized_sql_handles_sqli_strings_safely(
        self, tmp_path: Path
    ) -> None:
        mgr = EngagementManager(db_path=tmp_path / "eng.db")
        payload_name = "Test'); DROP TABLE engagements; --"
        created = mgr.create_engagement(name=payload_name, target="127.0.0.1")
        assert created["name"] == payload_name
        assert len(mgr.list_engagements()) == 1
