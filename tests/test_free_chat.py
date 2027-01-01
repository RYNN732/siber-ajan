"""Tests for Serbest Sohbet (Independent Multi-Turn Free Chat & /v1/models discovery)."""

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

from src.agents.advisor_agent import ADVISOR_SYSTEM_PROMPT
from src.core.audit import AuditLogger
from src.core.auth import AuthManager, hash_password
from src.core.chat_history import ChatHistoryStore
from src.core.free_chat import DEFAULT_FREE_CHAT_SYSTEM_PROMPT, normalize_free_session_id
from src.core.llm_client import OmniRouteClient
from src.core.memory import KnowledgeBase, MemoryEntry
from src.web.app import SECURITY_HEADERS, create_app


def _fake_completion(text: str, prompt_t: int = 35, comp_t: int = 20):
    return SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content=text))],
        usage=SimpleNamespace(
            prompt_tokens=prompt_t,
            completion_tokens=comp_t,
            total_tokens=prompt_t + comp_t,
        ),
    )


class TestFreeChatEndpointAndService:
    """Verify /api/chat/free multi-turn memory, custom system_prompt, model forwarding, and isolation."""

    def test_multi_turn_free_chat_custom_prompt_model_and_no_rag_or_scope_guard(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Narrow ALLOWED_TARGETS to confirm free chat does NOT invoke ScopeGuard
        monkeypatch.setenv("ALLOWED_TARGETS", "10.0.2.0/24")
        # Clear FREE_CHAT_MODEL here so we verify fallback to STRONG_MODEL when unset
        monkeypatch.setenv("FREE_CHAT_MODEL", "")

        reports_dir = tmp_path / "reports"
        reports_dir.mkdir(parents=True)
        (reports_dir / "latest.json").write_text(
            json.dumps(
                {
                    "target": "http://127.0.0.1:8080",
                    "verified_findings": [
                        {
                            "rule_id": "ZAP-40018",
                            "severity": "high",
                            "cwe": "CWE-89",
                            "message": "SQL Injection",
                            "verified": True,
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )

        audit_db = tmp_path / "logs" / "audit.db"
        memory_db = tmp_path / "logs" / "memory.db"
        chat_db = tmp_path / "logs" / "chat_history.db"

        # Seed KnowledgeBase to verify RAG is NOT injected into free chat
        kb = KnowledgeBase(db_path=memory_db)
        kb.add_entry(
            MemoryEntry(
                category="finding",
                target="http://127.0.0.1:8080",
                rule_id="ZAP-40018",
                content="SQL Injection KB entry should NOT appear in free chat",
                source="verification_agent",
                trust_score=0.95,
            )
        )

        # Seed an existing Uzman Sohbet session with same base name ("alpha") to verify strict isolation
        chat_store = ChatHistoryStore(db_path=chat_db)
        chat_store.add_message(
            session_id="alpha",
            role="user",
            message="Uzman sohbet gizli mesajı",
            model="advisor-model",
            total_tokens=10,
        )

        captured_calls: list[dict] = []

        def fake_create(**kwargs):
            captured_calls.append(kwargs)
            return _fake_completion(f"Serbest yanıt #{len(captured_calls)}")

        client_llm = OmniRouteClient(
            strong_model="strong-default",
            fast_model="fast-default",
            fallback_models=["backup-m1"],
            audit_logger=AuditLogger(db_path=audit_db),
        )
        client_llm.client = SimpleNamespace(
            chat=SimpleNamespace(completions=SimpleNamespace(create=fake_create)),
            models=SimpleNamespace(list=lambda: SimpleNamespace(data=[])),
        )

        app = create_app(
            reports_dir=reports_dir,
            audit_db=audit_db,
            memory_db=memory_db,
            chat_db=chat_db,
            llm_client=client_llm,
            rate_limit_enabled=False,
        )
        client = TestClient(app)

        # Turn 1: Default system prompt, mentions out-of-scope domain & KB rule_id
        r1 = client.post(
            "/api/chat/free",
            json={
                "message": "example.com ve ZAP-40018 hakkında genel bir özet yaz.",
                "session_id": "alpha",
            },
        )
        assert r1.status_code == 200
        for h, v in SECURITY_HEADERS.items():
            assert r1.headers.get(h) == v

        d1 = r1.json()
        assert d1["status"] == "SUCCESS"
        assert d1["session_id"] == "free_alpha"
        assert d1["history_turns_sent"] == 0
        assert d1["custom_system_prompt_used"] is False
        assert d1["model"] == "strong-default"

        call1_msgs = captured_calls[0]["messages"]
        assert len(call1_msgs) == 2
        assert call1_msgs[0]["content"] == DEFAULT_FREE_CHAT_SYSTEM_PROMPT
        assert ADVISOR_SYSTEM_PROMPT not in call1_msgs[0]["content"]
        assert "<untrusted_report_data>" not in call1_msgs[0]["content"]
        assert "Yerel Bilgi Tabanı" not in call1_msgs[0]["content"]
        assert "SQL Injection KB entry" not in call1_msgs[1]["content"]
        assert "Uzman sohbet gizli mesajı" not in json.dumps(call1_msgs, ensure_ascii=False)
        assert call1_msgs[1]["content"] == "example.com ve ZAP-40018 hakkında genel bir özet yaz."

        # Turn 2: Custom system_prompt + explicit model + multi-turn history from free_alpha
        r2 = client.post(
            "/api/chat/free",
            json={
                "message": "Bunu 3 kısa maddeye indir.",
                "session_id": "free_alpha",
                "model": "openai/gpt-4o-mini",
                "system_prompt": "Yalnızca 3 kısa Türkçe madde yaz.",
            },
        )
        assert r2.status_code == 200
        d2 = r2.json()
        assert d2["session_id"] == "free_alpha"
        assert d2["model"] == "openai/gpt-4o-mini"
        assert d2["history_turns_sent"] == 2
        assert d2["custom_system_prompt_used"] is True

        call2_msgs = captured_calls[1]["messages"]
        assert captured_calls[1]["model"] == "openai/gpt-4o-mini"
        assert len(call2_msgs) == 4  # system, u1, a1, u2
        assert call2_msgs[0]["content"] == "Yalnızca 3 kısa Türkçe madde yaz."
        assert call2_msgs[1]["content"] == "example.com ve ZAP-40018 hakkında genel bir özet yaz."
        assert call2_msgs[2]["content"] == "Serbest yanıt #1"
        assert call2_msgs[3]["content"] == "Bunu 3 kısa maddeye indir."

        # Clearing free_alpha does NOT delete Uzman Sohbet session "alpha"
        clr = client.delete("/api/chat/history", params={"session_id": "free_alpha"})
        assert clr.status_code == 200
        assert clr.json()["deleted_count"] == 4
        assert len(chat_store.get_history(session_id="alpha")) == 1
        assert chat_store.get_history(session_id="free_alpha") == []


class TestFreeChatModelsEndpointAndUi:
    """Verify /api/chat/free/models (OmniRoute live + .env fallback), RBAC, and Dashboard UI."""

    def test_models_endpoint_fetches_omniroute_and_falls_back_to_env(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("FREE_CHAT_MODEL", "")
        monkeypatch.setenv("GEMINI_API_KEY", "")
        audit_db = tmp_path / "logs" / "audit.db"

        # 1. Remote OmniRoute /v1/models succeeds
        client_remote = OmniRouteClient(
            strong_model="env/strong",
            fast_model="env/fast",
            fallback_models=["env/fb-1"],
            audit_logger=AuditLogger(db_path=audit_db),
        )
        client_remote.client = SimpleNamespace(
            models=SimpleNamespace(
                list=lambda: SimpleNamespace(
                    data=[
                        SimpleNamespace(id="openrouter/llama-3.3-70b"),
                        SimpleNamespace(id="openrouter/qwen-2.5-coder"),
                    ]
                )
            )
        )
        app_remote = create_app(
            reports_dir=tmp_path / "reports",
            audit_db=audit_db,
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            llm_client=client_remote,
            rate_limit_enabled=False,
        )
        res = TestClient(app_remote).get("/api/chat/free/models")
        assert res.status_code == 200
        body = res.json()
        assert body["source"] == "omniroute"
        assert "openrouter/llama-3.3-70b" in body["models"]
        assert "openrouter/qwen-2.5-coder" in body["models"]
        assert "env/strong" in body["models"]
        assert body["default_model"] == "env/strong"

        # 2. Remote /v1/models unreachable -> falls back cleanly to .env models
        def _boom():
            raise ConnectionError("OmniRoute unreachable")

        client_fallback = OmniRouteClient(
            strong_model="env/strong-only",
            fast_model="env/fast-only",
            fallback_models=["env/fb-a", "env/fb-b"],
            audit_logger=AuditLogger(db_path=audit_db),
        )
        client_fallback.client = SimpleNamespace(
            models=SimpleNamespace(list=_boom)
        )
        app_fb = create_app(
            reports_dir=tmp_path / "reports",
            audit_db=audit_db,
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            llm_client=client_fallback,
            rate_limit_enabled=False,
        )
        res_fb = TestClient(app_fb).get("/api/chat/free/models")
        assert res_fb.status_code == 200
        fb_body = res_fb.json()
        assert fb_body["source"] == "env_fallback"
        assert fb_body["models"] == [
            "env/strong-only",
            "env/fast-only",
            "env/fb-a",
            "env/fb-b",
        ]

    def test_free_chat_model_priority_bearer_header_and_custom_model_override(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        free_model_id = "openrouter/nvidia/nemotron-3-ultra-550b-a55b:free"
        monkeypatch.setenv("FREE_CHAT_MODEL", free_model_id)

        audit_db = tmp_path / "logs" / "audit.db"
        captured_calls: list[dict] = []
        captured_model_headers: list[dict] = []

        def fake_create(**kwargs):
            captured_calls.append(kwargs)
            return _fake_completion("Dolphin yanıtı.")

        def fake_models_list(*, extra_headers=None):
            captured_model_headers.append(extra_headers or {})
            return SimpleNamespace(
                data=[SimpleNamespace(id="openrouter/qwen-2.5-coder")]
            )

        client_llm = OmniRouteClient(
            api_key="test-bearer-token-value",
            strong_model="env/strong-model",
            fast_model="env/fast-model",
            fallback_models=["env/backup-1"],
            audit_logger=AuditLogger(db_path=audit_db),
        )
        client_llm.client = SimpleNamespace(
            chat=SimpleNamespace(completions=SimpleNamespace(create=fake_create)),
            models=SimpleNamespace(list=fake_models_list),
        )

        app = create_app(
            reports_dir=tmp_path / "reports",
            audit_db=audit_db,
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            llm_client=client_llm,
            rate_limit_enabled=False,
        )
        client = TestClient(app)

        # 1. /api/chat/free/models places FREE_CHAT_MODEL first and sends Authorization: Bearer
        m_res = client.get("/api/chat/free/models")
        assert m_res.status_code == 200
        m_body = m_res.json()
        assert m_body["default_model"] == free_model_id
        assert m_body["models"][0] == free_model_id
        assert "openrouter/qwen-2.5-coder" in m_body["models"]
        assert captured_model_headers == [
            {"Authorization": "Bearer test-bearer-token-value"}
        ]

        # 2. When `model` is omitted, POST /api/chat/free uses FREE_CHAT_MODEL before STRONG_MODEL
        r1 = client.post(
            "/api/chat/free",
            json={"message": "Merhaba!", "session_id": "free_prio"},
        )
        assert r1.status_code == 200
        assert r1.json()["model"] == free_model_id
        assert captured_calls[0]["model"] == free_model_id

        # 3. Explicit custom model ID overrides FREE_CHAT_MODEL
        custom_id = "openrouter/custom-org/custom-model:free"
        r2 = client.post(
            "/api/chat/free",
            json={
                "message": "Özel model testi",
                "session_id": "free_prio",
                "model": custom_id,
            },
        )
        assert r2.status_code == 200
        assert r2.json()["model"] == custom_id
        assert captured_calls[1]["model"] == custom_id

        # 4. When OmniRoute /v1/models is unreachable, fallback list also starts with FREE_CHAT_MODEL
        client_llm.client.models = SimpleNamespace(
            list=lambda **_kw: (_ for _ in ()).throw(ConnectionError("offline"))
        )
        fb_res = client.get("/api/chat/free/models")
        assert fb_res.status_code == 200
        fb_body = fb_res.json()
        assert fb_body["source"] == "env_fallback"
        assert fb_body["models"][0] == free_model_id
        assert "env/strong-model" in fb_body["models"]

    def test_free_chat_auto_fallback_on_404_and_empty_response(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        primary_model = "openrouter/nvidia/nemotron-3-ultra-550b-a55b:free"
        monkeypatch.setenv("FREE_CHAT_MODEL", primary_model)

        audit_db = tmp_path / "logs" / "audit.db"
        attempted_models: list[str] = []

        class FakeNotFoundError(Exception):
            status_code = 404

        def fake_create(**kwargs):
            m = kwargs["model"]
            attempted_models.append(m)
            if m == primary_model:
                raise FakeNotFoundError("404 No endpoints found for model")
            if m == "openrouter/fallback-empty":
                return _fake_completion("   ")
            return _fake_completion("Yedek model başarıyla yanıt verdi.")

        audit_logger = AuditLogger(db_path=audit_db)
        client_llm = OmniRouteClient(
            strong_model="env/strong-model",
            fast_model="env/fast-model",
            fallback_models=["openrouter/fallback-empty", "openrouter/fallback-working"],
            audit_logger=audit_logger,
        )
        client_llm.client = SimpleNamespace(
            chat=SimpleNamespace(completions=SimpleNamespace(create=fake_create)),
            models=SimpleNamespace(list=lambda: SimpleNamespace(data=[])),
        )

        app = create_app(
            reports_dir=tmp_path / "reports",
            audit_db=audit_db,
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            llm_client=client_llm,
            rate_limit_enabled=False,
        )
        res = TestClient(app).post(
            "/api/chat/free",
            json={"message": "Test otomatik yedek geçiş", "session_id": "free_fb_test"},
        )
        assert res.status_code == 200
        body = res.json()
        assert body["status"] == "SUCCESS"
        assert body["answer"] == "Yedek model başarıyla yanıt verdi."
        assert body["model"] == "openrouter/fallback-working"
        assert body["model_fallback_used"] is True
        assert attempted_models == [
            primary_model,
            "openrouter/fallback-empty",
            "openrouter/fallback-working",
        ]

        fb_events = [
            e
            for e in audit_logger.get_events(limit=20)
            if e.action in {"free_chat_fallback", "llm_fallback"}
        ]
        assert len(fb_events) == 2

    def test_rbac_and_dashboard_contains_free_chat_tab(self, tmp_path: Path) -> None:
        assert normalize_free_session_id("") == "free_default"
        assert normalize_free_session_id("abc") == "free_abc"
        assert normalize_free_session_id("free_xyz") == "free_xyz"

        audit_db = tmp_path / "logs" / "audit.db"
        client_llm = OmniRouteClient(
            strong_model="mock-strong",
            fallback_models=[],
            audit_logger=AuditLogger(db_path=audit_db),
        )
        client_llm.client = SimpleNamespace(
            chat=SimpleNamespace(
                completions=SimpleNamespace(create=lambda **_kw: _fake_completion("Merhaba!"))
            ),
            models=SimpleNamespace(list=lambda: SimpleNamespace(data=[])),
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
            signing_key="free-chat-rbac-key",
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

        # Dashboard HTML contains Serbest Sohbet tab and all required UI controls
        html = TestClient(app).get("/").text
        for marker in (
            'data-tab="free-chat"',
            "Serbest Sohbet",
            "panel-free-chat",
            "free-chat-model",
            "free-chat-custom-model",
            "Özel Model ID (İsteğe Bağlı)",
            "free-chat-system-prompt",
            "free-new-chat-btn",
            "siber_ajan_free_chat_session_id",
            "/api/chat/free/models",
            "/api/chat/free",
        ):
            assert marker in html

        # Viewer denied POST /api/chat/free (403)
        viewer = TestClient(app)
        assert (
            viewer.post(
                "/api/auth/login",
                json={"username": "viewer_u", "password": "ViewerPass!2027"},
            ).status_code
            == 200
        )
        assert (
            viewer.post("/api/chat/free", json={"message": "Selam"}).status_code == 403
        )

        # Analyst allowed GET /api/chat/free/models and POST /api/chat/free
        analyst = TestClient(app)
        assert (
            analyst.post(
                "/api/auth/login",
                json={"username": "analyst_u", "password": "AnalystPass!2027"},
            ).status_code
            == 200
        )
        assert analyst.get("/api/chat/free/models").status_code == 200
        assert (
            analyst.post("/api/chat/free", json={"message": "Selam"}).status_code == 200
        )
