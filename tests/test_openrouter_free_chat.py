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

from src.core.audit import AuditLogger
from src.core.llm_client import (
    DEFAULT_OPENROUTER_BASE_URL,
    OmniRouteClient,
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
