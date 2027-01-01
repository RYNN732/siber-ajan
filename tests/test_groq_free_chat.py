"""Tests for optional Groq provider in Free Chat with dynamic model list and strict isolation."""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

# Ensure project root is on sys.path when invoked via bare `pytest`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.core import llm_client as llm_client_mod
from src.core.audit import AuditLogger
from src.core.llm_client import (
    DEFAULT_GROQ_BASE_URL,
    DEFAULT_GROQ_MODEL,
    OmniRouteClient,
    clear_groq_models_cache,
)
from src.web.app import create_app


class TestGroqFreeChatProvider:
    """Verify Groq provider routing, minimal params, missing-key 400, /api/groq/models cache, and UI."""

    def setup_method(self) -> None:
        clear_groq_models_cache()

    def teardown_method(self) -> None:
        clear_groq_models_cache()

    def test_free_chat_groq_mocked_success_minimal_params_and_isolation(
        self, tmp_path: Path
    ) -> None:
        audit_db = tmp_path / "logs" / "audit.db"
        llm = OmniRouteClient(
            strong_model="default-strong",
            groq_api_key="gsk_test_dummy_key_12345",
            groq_default_model=DEFAULT_GROQ_MODEL,
            audit_logger=AuditLogger(db_path=audit_db),
        )
        assert llm.groq_configured is True
        assert str(llm.groq_client.base_url).rstrip("/") == DEFAULT_GROQ_BASE_URL
        assert llm.groq_client.max_retries == 0

        captured: dict[str, Any] = {}

        def _fake_groq_create(**kwargs: Any) -> Any:
            captured.update(kwargs)
            return SimpleNamespace(
                choices=[SimpleNamespace(message=SimpleNamespace(content="Groq hızlı yanıtı"))],
                usage=SimpleNamespace(prompt_tokens=11, completion_tokens=7, total_tokens=18),
            )

        llm.groq_client = SimpleNamespace(
            chat=SimpleNamespace(completions=SimpleNamespace(create=_fake_groq_create))
        )

        app = create_app(
            reports_dir=tmp_path / "reports",
            audit_db=audit_db,
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            llm_client=llm,
            rate_limit_enabled=False,
        )
        client = TestClient(app)

        res = client.post(
            "/api/chat/free",
            json={
                "message": "Groq üzerinden hızlı merhaba!",
                "session_id": "free_groq_test",
                "provider": "groq",
                "model": "llama-3.3-70b-versatile",
            },
        )
        assert res.status_code == 200
        body = res.json()
        assert body["provider"] == "groq"
        assert body["model"] == "llama-3.3-70b-versatile"
        assert body["answer"] == "Groq hızlı yanıtı"
        assert set(captured.keys()) == {"model", "messages"}
        assert "tools" not in captured
        assert "tool_choice" not in captured
        assert "response_format" not in captured
        assert "max_tokens" not in captured

        # Direct client call strips incompatible extra kwargs while keeping temperature
        reply = llm.chat(
            system_prompt="Sys",
            user_prompt="Ping",
            model="qwen/qwen3-32b",
            provider="groq",
            temperature=0.4,
            tools=[{"type": "function"}],
            tool_choice="auto",
            response_format={"type": "json_object"},
        )
        assert reply == "Groq hızlı yanıtı"
        assert captured["temperature"] == 0.4
        assert "tools" not in captured
        assert "tool_choice" not in captured
        assert "response_format" not in captured

    def test_groq_without_api_key_returns_400_and_upstream_errors_preserve_status(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("GROQ_API_KEY", raising=False)
        audit_db = tmp_path / "logs" / "audit.db"
        llm_nokey = OmniRouteClient(
            strong_model="default-strong",
            groq_api_key="",
            audit_logger=AuditLogger(db_path=audit_db),
        )
        assert llm_nokey.groq_configured is False

        app_nokey = create_app(
            reports_dir=tmp_path / "reports",
            audit_db=audit_db,
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            llm_client=llm_nokey,
            rate_limit_enabled=False,
        )
        err_res = TestClient(app_nokey).post(
            "/api/chat/free",
            json={
                "message": "Test",
                "session_id": "free_groq_nokey",
                "provider": "groq",
            },
        )
        assert err_res.status_code == 400
        assert err_res.json()["detail"] == "GROQ_API_KEY .env dosyasında tanımlı değil."

        # Upstream HTTP 429 returns real status and redacted message
        llm_err = OmniRouteClient(
            groq_api_key="gsk_err_dummy",
            audit_logger=AuditLogger(db_path=audit_db),
        )

        class _FakeGroq429(Exception):
            status_code = 429
            body = {"error": {"message": "Rate limit reached; secret sk-secret1234567890abcdef1234"}}

        llm_err.groq_client = SimpleNamespace(
            chat=SimpleNamespace(
                completions=SimpleNamespace(
                    create=lambda **_kw: (_ for _ in ()).throw(_FakeGroq429("429"))
                )
            )
        )
        app_err = create_app(
            reports_dir=tmp_path / "reports",
            audit_db=audit_db,
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            llm_client=llm_err,
            rate_limit_enabled=False,
        )
        r429 = TestClient(app_err).post(
            "/api/chat/free",
            json={"message": "Rate test", "session_id": "free_groq_429", "provider": "groq"},
        )
        assert r429.status_code == 429
        assert "Groq HTTP 429" in r429.json()["detail"]
        assert "sk-secret1234567890abcdef1234" not in r429.json()["detail"]

        # Timeout returns controlled 504
        llm_err.groq_client = SimpleNamespace(
            chat=SimpleNamespace(
                completions=SimpleNamespace(
                    create=lambda **_kw: (_ for _ in ()).throw(httpx.ReadTimeout("groq timeout"))
                )
            )
        )
        r504 = TestClient(app_err).post(
            "/api/chat/free",
            json={"message": "Timeout test", "session_id": "free_groq_504", "provider": "groq"},
        )
        assert r504.status_code == 504

    def test_get_groq_models_live_cache_fallback_and_dashboard_ui(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        call_count = 0

        def _fake_get(url: str, **kwargs: Any) -> Any:
            nonlocal call_count
            call_count += 1
            return SimpleNamespace(
                status_code=200,
                json=lambda: {
                    "data": [
                        {"id": "whisper-large-v3", "owned_by": "OpenAI", "active": True},
                        {"id": "qwen/qwen3-32b", "owned_by": "Alibaba", "active": True},
                        {"id": "llama-3.3-70b-versatile", "owned_by": "Meta", "active": True},
                        {"id": "llama-3.1-8b-instant", "owned_by": "Meta", "active": True},
                        {"id": "inactive-model", "owned_by": "Test", "active": False},
                    ]
                },
            )

        monkeypatch.setattr(llm_client_mod.httpx, "get", _fake_get)
        llm = OmniRouteClient(
            groq_api_key="gsk_models_test",
            audit_logger=AuditLogger(db_path=tmp_path / "logs" / "audit.db"),
        )
        app = create_app(
            reports_dir=tmp_path / "reports",
            audit_db=tmp_path / "logs" / "audit.db",
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            llm_client=llm,
            rate_limit_enabled=False,
        )
        client = TestClient(app)

        # 1. Live fetch filters whisper & inactive, orders llama-3.3-70b-versatile first
        r1 = client.get("/api/groq/models")
        assert r1.status_code == 200
        b1 = r1.json()
        assert call_count == 1
        assert b1["source"] == "groq"
        assert b1["cached"] is False
        ids = [m["id"] for m in b1["models"]]
        assert ids == ["llama-3.3-70b-versatile", "llama-3.1-8b-instant", "qwen/qwen3-32b"]

        # 2. Second request serves from 10-minute cache
        r2 = client.get("/api/groq/models")
        assert r2.status_code == 200
        assert call_count == 1
        assert r2.json()["cached"] is True

        # 3. Network error falls back cleanly to safe default 3 models
        clear_groq_models_cache()
        monkeypatch.setattr(
            llm_client_mod.httpx,
            "get",
            lambda *_a, **_kw: (_ for _ in ()).throw(httpx.ConnectError("offline")),
        )
        r_fb = client.get("/api/groq/models")
        assert r_fb.status_code == 200
        fb_body = r_fb.json()
        assert fb_body["source"] == "fallback"
        assert [m["id"] for m in fb_body["models"]] == [
            "llama-3.3-70b-versatile",
            "llama-3.1-8b-instant",
            "qwen/qwen3-32b",
        ]

        # 4. Dashboard HTML includes Groq provider option, /api/groq/models, and abort button
        html = client.get("/").text
        for marker in (
            'value="groq"',
            "Groq (Hızlı / Yüksek Ücretsiz Kota)",
            "/api/groq/models",
            "llama-3.3-70b-versatile",
            'id="cancelFreeChatBtn"',
        ):
            assert marker in html, f"Missing Groq UI marker in index.html: {marker}"
