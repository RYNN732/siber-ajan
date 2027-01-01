"""Tests for Persistent Categorized Knowledge Base Manager, Orchestrator Integration, RBAC, and Free Chat Isolation."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

# Ensure project root is on sys.path when invoked via bare `pytest`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.core.audit import AuditLogger
from src.core.auth import AuthManager, hash_password
from src.core.knowledge_manager import (
    ALLOWED_KB_CATEGORIES,
    KnowledgeBaseError,
    KnowledgeManager,
)
from src.core.llm_client import OmniRouteClient
from src.core.security_guard import SecurityGuard
from src.web.app import SECURITY_HEADERS, create_app


def _fake_completion(text: str):
    return SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content=text))],
        usage=SimpleNamespace(prompt_tokens=40, completion_tokens=20, total_tokens=60),
    )


class TestKnowledgeManagerUnit:
    """Unit tests for categorized CRUD, search ranking, secret redaction, and path traversal guards."""

    def test_add_update_search_delete_and_secret_redaction(self, tmp_path: Path) -> None:
        kb_dir = tmp_path / "knowledge_base"
        kb_dir.mkdir(parents=True)
        (kb_dir / "web_enum_methodology.md").write_text(
            "# Web Enumeration Checklist\nCheck HTTP security headers and backup files.\n",
            encoding="utf-8",
        )

        audit_logger = AuditLogger(db_path=tmp_path / "audit.db")
        km = KnowledgeManager(
            base_dir=kb_dir,
            audit_logger=audit_logger,
            security_guard=SecurityGuard(env_file=None),
        )

        # 1. Add card with an embedded secret -> automatically redacted on disk & in return value
        created = km.add_item(
            title="PHP Upload Kontrol Listesi",
            category="owasp",
            tags=["php", "upload", "hardening"],
            content=(
                "Dosya uzantısı beyaz listesi uygula ve webroot dışına kaydet. "
                "Örnek sızan anahtar: sk-secret1234567890abcdef1234"
            ),
        )
        card_id = created["id"]
        assert created["category"] == "owasp"
        assert "sk-secret1234567890abcdef1234" not in created["content"]
        assert "***REDACTED***" in created["content"]

        saved_file = kb_dir / "owasp" / f"{card_id}.json"
        assert saved_file.is_file()
        assert "sk-secret1234567890abcdef1234" not in saved_file.read_text(encoding="utf-8")

        # 2. Search ranks relevant card at top (top_k=3)
        hits = km.search_knowledge("PHP upload beyaz liste", top_k=3)
        assert len(hits) >= 1
        assert hits[0]["id"] == card_id

        # 3. Update card content & category
        updated = km.update_item(
            card_id,
            title="PHP Upload & MIME Kontrolü",
            category="custom_notes",
            content="MIME magic bytes ve rastgele dosya adı kullan.",
        )
        assert updated["category"] == "custom_notes"
        assert (kb_dir / "custom_notes" / f"{card_id}.json").is_file()
        assert not saved_file.exists()

        # 4. Built-in markdown doc cannot be deleted
        with pytest.raises(KnowledgeBaseError, match="Yerleşik"):
            km.delete_item("builtin_web_enum_methodology")

        # 5. Delete user card cleanly
        assert km.delete_item(card_id) is True
        assert km.get_item(card_id) is None

    def test_blocks_path_traversal_and_invalid_categories(self, tmp_path: Path) -> None:
        km = KnowledgeManager(
            base_dir=tmp_path / "knowledge_base",
            security_guard=SecurityGuard(env_file=None),
        )

        with pytest.raises(KnowledgeBaseError):
            km.add_item(title="Bad", category="../evil", content="x")

        with pytest.raises(KnowledgeBaseError):
            km.add_item(title="Bad", category="nonexistent_cat", content="x")

        for bad_id in ("../.env", "..\\secrets", "owasp/../../x", "bad id with spaces"):
            with pytest.raises(KnowledgeBaseError):
                km.delete_item(bad_id)


class TestKnowledgeApiOrchestratorAndIsolation:
    """Verify /api/knowledge CRUD, Orchestrator <knowledge_base_context>, RBAC, UI, and Free Chat isolation."""

    def test_orchestrator_injects_kb_context_while_free_chat_stays_isolated(
        self, tmp_path: Path
    ) -> None:
        kb_dir = tmp_path / "knowledge_base"
        kb_dir.mkdir(parents=True)
        audit_db = tmp_path / "logs" / "audit.db"

        captured_calls: list[dict] = []

        def fake_create(**kwargs):
            captured_calls.append(kwargs)
            return _fake_completion("Yanıt üretildi.")

        client_llm = OmniRouteClient(
            fast_model="mock-fast",
            strong_model="mock-strong",
            fallback_models=[],
            audit_logger=AuditLogger(db_path=audit_db),
        )
        client_llm.client = SimpleNamespace(
            chat=SimpleNamespace(completions=SimpleNamespace(create=fake_create)),
            models=SimpleNamespace(list=lambda **_kw: SimpleNamespace(data=[])),
        )

        app = create_app(
            reports_dir=tmp_path / "reports",
            audit_db=audit_db,
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            knowledge_dir=kb_dir,
            llm_client=client_llm,
            rate_limit_enabled=False,
        )
        client = TestClient(app)

        # Dashboard HTML contains Bilgi Tabanı tab and top-bar Kali Lab link
        html = client.get("/").text
        for marker in (
            'data-tab="knowledge"',
            "Bilgi Tabanı",
            "panel-knowledge",
            "/api/knowledge",
            'href="/api/kali/ui"',
            "Kali Lab",
        ):
            assert marker in html

        # 1. Add custom knowledge card via POST /api/knowledge
        create_res = client.post(
            "/api/knowledge",
            json={
                "title": "Kerberos Delegation Triage Rehberi",
                "category": "windows_ad",
                "tags": ["kerberos", "delegation", "ad"],
                "content": "KB_MARKER_KERBEROS_2027: Unconstrained delegation hesaplarını denetle ve korumalı kullanıcı grubunu etkinleştir.",
            },
        )
        assert create_res.status_code == 201
        for h, v in SECURITY_HEADERS.items():
            assert create_res.headers.get(h) == v
        item_id = create_res.json()["item"]["id"]

        # 2. Search via GET /api/knowledge?q=...&category=...
        search_res = client.get(
            "/api/knowledge",
            params={"q": "kerberos delegation", "category": "windows_ad"},
        )
        assert search_res.status_code == 200
        s_body = search_res.json()
        assert s_body["count"] == 1
        assert s_body["items"][0]["id"] == item_id
        assert set(s_body["categories"]) == set(ALLOWED_KB_CATEGORIES)

        # 3. Orchestrator injects <knowledge_base_context> ONLY when matching cards exist
        captured_calls.clear()
        orch_hit = client.post(
            "/api/agents/orchestrate",
            json={
                "task": "Windows Active Directory Kerberos delegation ayarlarını kontrol et.",
                "session_id": "orch-kb-hit",
            },
        )
        assert orch_hit.status_code == 200
        assert orch_hit.json()["knowledge_hits_count"] == 1
        hit_dump = json.dumps(captured_calls, ensure_ascii=False)
        assert "<knowledge_base_context>" in hit_dump
        assert "KB_MARKER_KERBEROS_2027" in hit_dump

        # Unrelated query -> zero KB hits, no wasted <knowledge_base_context> tokens
        captured_calls.clear()
        orch_miss = client.post(
            "/api/agents/orchestrate",
            json={
                "task": "Quantum fotonik sensör kalibrasyonu",
                "session_id": "orch-kb-miss",
            },
        )
        assert orch_miss.status_code == 200
        assert orch_miss.json()["knowledge_hits_count"] == 0
        assert "<knowledge_base_context>" not in json.dumps(captured_calls, ensure_ascii=False)

        # 4. Serbest Sohbet stays 100% isolated from Knowledge Base context
        captured_calls.clear()
        free_res = client.post(
            "/api/chat/free",
            json={
                "message": "Kerberos delegation nedir kısaca anlat?",
                "session_id": "free_kb_iso",
            },
        )
        assert free_res.status_code == 200
        free_dump = json.dumps(captured_calls, ensure_ascii=False)
        assert "<knowledge_base_context>" not in free_dump
        assert "KB_MARKER_KERBEROS_2027" not in free_dump

        # 5. Path traversal on DELETE returns 400
        assert client.delete("/api/knowledge/..%2F.env").status_code == 400

        # 6. Delete created card cleanly
        del_res = client.delete(f"/api/knowledge/{item_id}")
        assert del_res.status_code == 200
        assert del_res.json()["status"] == "DELETED"

    def test_rbac_blocks_viewer_writes_and_allows_analyst_crud(self, tmp_path: Path) -> None:
        audit_db = tmp_path / "logs" / "audit.db"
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
            signing_key="kb-rbac-key",
            load_env=False,
        )
        app = create_app(
            reports_dir=tmp_path / "reports",
            audit_db=audit_db,
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            knowledge_dir=tmp_path / "knowledge_base",
            auth_manager=auth_mgr,
            rate_limit_enabled=False,
        )

        viewer = TestClient(app)
        assert (
            viewer.post(
                "/api/auth/login",
                json={"username": "viewer_u", "password": "ViewerPass!2027"},
            ).status_code
            == 200
        )
        assert viewer.get("/api/knowledge").status_code == 200
        assert (
            viewer.post(
                "/api/knowledge",
                json={"title": "Test", "category": "custom_notes", "content": "Hello"},
            ).status_code
            == 403
        )
        assert viewer.delete("/api/knowledge/kb_demo_1234").status_code == 403

        analyst = TestClient(app)
        assert (
            analyst.post(
                "/api/auth/login",
                json={"username": "analyst_u", "password": "AnalystPass!2027"},
            ).status_code
            == 200
        )
        created = analyst.post(
            "/api/knowledge",
            json={"title": "Analist Notu", "category": "custom_notes", "content": "Detay"},
        )
        assert created.status_code == 201
        cid = created.json()["item"]["id"]
        assert analyst.delete(f"/api/knowledge/{cid}").status_code == 200
