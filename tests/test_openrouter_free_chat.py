"""Tests for optional OpenRouter provider in Free Chat (isolated from cybersecurity agents)."""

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
    DEFAULT_OPENROUTER_BASE_URL,
    OmniRouteClient,
    clear_openrouter_models_cache,
)
from src.web.app import create_app


class TestOpenRouterFreeChatProvider:
    """Verify OpenRouter routing, headers, missing-key 400, timeout 504, and UI controls."""

    def test_free_chat_openrouter_mocked_response_headers_and_isolation(
        self, tmp_path: Path
    ) -> None:
        audit_db = tmp_path / "logs" / "audit.db"
        llm = OmniRouteClient(
            strong_model="default-strong",
            openrouter_api_key="or-test-dummy-key",
            openrouter_default_model="cognitivecomputations/dolphin-mistral-24b-venice-edition:free",
            audit_logger=AuditLogger(db_path=audit_db),
        )
        assert llm.openrouter_configured is True
        assert str(llm.openrouter_client.base_url).rstrip("/") == DEFAULT_OPENROUTER_BASE_URL
        assert llm.openrouter_client.max_retries == 0

        captured: dict[str, Any] = {}

        def _fake_or_create(**kwargs: Any) -> Any:
            captured.update(kwargs)
            return SimpleNamespace(
                choices=[SimpleNamespace(message=SimpleNamespace(content="OpenRouter serbest yanıtı"))],
                usage=SimpleNamespace(prompt_tokens=14, completion_tokens=9, total_tokens=23),
            )

        llm.openrouter_client = SimpleNamespace(
            chat=SimpleNamespace(completions=SimpleNamespace(create=_fake_or_create))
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
                "message": "Merhaba, bana kısa bir fıkra anlat.",
                "session_id": "free_or_test",
                "provider": "openrouter",
                "model": "deepseek/deepseek-chat-v3-0324:free",
            },
        )
        assert res.status_code == 200
        body = res.json()
        assert body["provider"] == "openrouter"
        assert body["model"] == "deepseek/deepseek-chat-v3-0324:free"
        assert body["answer"] == "OpenRouter serbest yanıtı"
        assert captured["model"] == "deepseek/deepseek-chat-v3-0324:free"
        assert captured["extra_headers"]["X-Title"] == "Siber Ajan"
        assert "HTTP-Referer" in captured["extra_headers"]
        # OpenRouter payload must stay minimal (no tools, tool_choice, response_format, max_tokens)
        assert set(captured.keys()) == {"model", "messages", "extra_headers"}
        # Free chat system prompt stays isolated from security advisor prompt
        sys_msg = captured["messages"][0]["content"]
        assert "untrusted_report_data" not in sys_msg
        assert "ScopeGuard" not in sys_msg

    def test_openrouter_without_api_key_returns_400_while_default_provider_works(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
        audit_db = tmp_path / "logs" / "audit.db"
        llm = OmniRouteClient(
            strong_model="default-strong",
            openrouter_api_key="",
            fallback_models=[],
            audit_logger=AuditLogger(db_path=audit_db),
        )
        assert llm.openrouter_configured is False
        llm.client = SimpleNamespace(
            chat=SimpleNamespace(
                completions=SimpleNamespace(
                    create=lambda **_kw: SimpleNamespace(
                        choices=[SimpleNamespace(message=SimpleNamespace(content="Varsayılan yanıt"))],
                        usage=SimpleNamespace(prompt_tokens=5, completion_tokens=5, total_tokens=10),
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
            llm_client=llm,
            rate_limit_enabled=False,
        )
        client = TestClient(app)

        # Missing key -> controlled 400 with exact Turkish error
        err_res = client.post(
            "/api/chat/free",
            json={
                "message": "Test",
                "session_id": "free_or_nokey",
                "provider": "openrouter",
            },
        )
        assert err_res.status_code == 400
        assert err_res.json()["detail"] == "OPENROUTER_API_KEY .env dosyasında tanımlı değil."

        # Default provider continues working completely unaffected
        ok_res = client.post(
            "/api/chat/free",
            json={
                "message": "Test",
                "session_id": "free_default_ok",
                "provider": "default",
            },
        )
        assert ok_res.status_code == 200
        assert ok_res.json()["provider"] == "default"
        assert ok_res.json()["answer"] == "Varsayılan yanıt"

    def test_openrouter_timeout_returns_504_and_dashboard_contains_provider_ui(
        self, tmp_path: Path
    ) -> None:
        audit_db = tmp_path / "logs" / "audit.db"
        llm = OmniRouteClient(
            strong_model="default-strong",
            openrouter_api_key="or-timeout-dummy-key",
            audit_logger=AuditLogger(db_path=audit_db),
        )

        def _raise_or_timeout(**_kw: Any) -> Any:
            raise httpx.ReadTimeout("Simulated OpenRouter timeout")

        llm.openrouter_client = SimpleNamespace(
            chat=SimpleNamespace(completions=SimpleNamespace(create=_raise_or_timeout))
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
                "message": "Timeout testi",
                "session_id": "free_or_timeout",
                "provider": "openrouter",
            },
        )
        assert res.status_code == 504
        assert "zaman aşımı" in res.json()["detail"].lower()

        events = AuditLogger(db_path=audit_db).get_events(limit=10)
        assert any(e.action == "free_chat_turn" and e.status == "TIMEOUT" for e in events)

        html = client.get("/").text
        for marker in (
            'id="freeChatProvider"',
            'id="freeChatModel"',
            "OpenRouter (Esnek / Açık Modeller)",
            "cognitivecomputations/dolphin-mistral-24b-venice-edition:free",
            "deepseek/deepseek-chat-v3-0324:free",
            "mistralai/mistral-small-3.1-24b-instruct:free",
            'id="cancelFreeChatBtn"',
        ):
            assert marker in html, f"Missing OpenRouter UI marker in index.html: {marker}"

    def test_openrouter_upstream_http_error_returns_real_status_and_redacted_message(
        self, tmp_path: Path
    ) -> None:
        audit_db = tmp_path / "logs" / "audit.db"
        llm = OmniRouteClient(
            strong_model="default-strong",
            openrouter_api_key="or-err-dummy-key",
            audit_logger=AuditLogger(db_path=audit_db),
        )

        class _FakeUpstreamError(Exception):
            status_code = 429
            body = {
                "error": {
                    "message": "Rate limit exceeded for model; key sk-secret1234567890abcdef1234"
                }
            }

        def _raise_429(**_kw: Any) -> Any:
            raise _FakeUpstreamError("429 upstream")

        llm.openrouter_client = SimpleNamespace(
            chat=SimpleNamespace(completions=SimpleNamespace(create=_raise_429))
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
                "message": "Hata detayı testi",
                "session_id": "free_or_429",
                "provider": "openrouter",
            },
        )
        assert res.status_code == 429
        detail = res.json()["detail"]
        assert "OpenRouter HTTP 429" in detail
        assert "Rate limit exceeded" in detail
        assert "sk-secret1234567890abcdef1234" not in detail
        assert "***REDACTED***" in detail

    def test_openrouter_minimal_params_filters_tools_and_preserves_temperature(
        self, tmp_path: Path
    ) -> None:
        llm = OmniRouteClient(
            openrouter_api_key="or-min-key",
            audit_logger=AuditLogger(db_path=tmp_path / "logs" / "audit.db"),
        )
        captured: dict[str, Any] = {}

        def _fake_create(**kwargs: Any) -> Any:
            captured.update(kwargs)
            return SimpleNamespace(
                choices=[SimpleNamespace(message=SimpleNamespace(content="OK"))],
                usage=SimpleNamespace(prompt_tokens=2, completion_tokens=2, total_tokens=4),
            )

        llm.openrouter_client = SimpleNamespace(
            chat=SimpleNamespace(completions=SimpleNamespace(create=_fake_create))
        )

        reply = llm.chat(
            system_prompt="Sys",
            user_prompt="Hi",
            model="meta-llama/llama-3.3-70b-instruct:free",
            provider="openrouter",
            temperature=0.7,
            tools=[{"type": "function"}],
            tool_choice="auto",
            response_format={"type": "json_object"},
        )
        assert reply == "OK"
        assert captured["temperature"] == 0.7
        assert "tools" not in captured
        assert "tool_choice" not in captured
        assert "response_format" not in captured
        assert "max_tokens" not in captured

    def test_get_openrouter_free_models_filters_zero_cost_caches_and_refreshes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        clear_openrouter_models_cache()
        call_count = 0

        def _fake_get(url: str, **kwargs: Any) -> Any:
            nonlocal call_count
            call_count += 1
            return SimpleNamespace(
                status_code=200,
                json=lambda: {
                    "data": [
                        {
                            "id": "openrouter/free",
                            "name": "Meta Free Router",
                            "pricing": {"prompt": "0", "completion": "0"},
                        },
                        {
                            "id": "meta-llama/llama-3.3-70b-instruct:free",
                            "name": "Llama 3.3 70B Instruct (Free)",
                            "pricing": {"prompt": "0", "completion": "0"},
                        },
                        {
                            "id": "openai/gpt-4o",
                            "name": "GPT-4o Paid",
                            "pricing": {"prompt": "0.000005", "completion": "0.000015"},
                        },
                        {
                            "id": "qwen/qwen3-235b-a22b:free",
                            "name": "Qwen3 235B (Free)",
                            "pricing": {"prompt": "0", "completion": "0"},
                        },
                        {
                            "id": "fake/half-free:free",
                            "name": "Half Paid",
                            "pricing": {"prompt": "0", "completion": "0.001"},
                        },
                    ]
                },
            )

        monkeypatch.setattr(llm_client_mod.httpx, "get", _fake_get)
        app = create_app(
            reports_dir=tmp_path / "reports",
            audit_db=tmp_path / "logs" / "audit.db",
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            rate_limit_enabled=False,
        )
        client = TestClient(app)

        # 1. Live fetch returns only true zero-cost :free models (never openrouter/free or paid)
        r1 = client.get("/api/openrouter/free-models")
        assert r1.status_code == 200
        b1 = r1.json()
        assert call_count == 1
        assert b1["source"] == "openrouter"
        assert b1["cached"] is False
        ids = [m["id"] for m in b1["models"]]
        assert ids == [
            "meta-llama/llama-3.3-70b-instruct:free",
            "qwen/qwen3-235b-a22b:free",
        ]

        # 2. Second request serves from 10-minute cache
        r2 = client.get("/api/openrouter/free-models")
        assert r2.status_code == 200
        assert call_count == 1
        assert r2.json()["cached"] is True

        # 3. ?refresh=true bypasses cache
        r3 = client.get("/api/openrouter/free-models?refresh=true")
        assert r3.status_code == 200
        assert call_count == 2
        assert r3.json()["cached"] is False

        # 4. Dashboard HTML wires #refreshOpenRouterModelsBtn and /api/openrouter/free-models
        html = client.get("/").text
        assert 'id="refreshOpenRouterModelsBtn"' in html
        assert "/api/openrouter/free-models" in html
        clear_openrouter_models_cache()
