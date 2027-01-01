"""Tests for Phase 7: Chat AbortController, Smart Timeout Resilience & Dynamic Report Version."""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import httpx
from fastapi.testclient import TestClient
from openai import Timeout as OpenAITimeout

# Ensure project root is on sys.path when invoked via bare `pytest`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.core.audit import AuditLogger
from src.core.llm_client import (
    DEFAULT_CONNECT_TIMEOUT_SECONDS,
    DEFAULT_READ_TIMEOUT_SECONDS,
    OmniRouteClient,
    is_timeout_error,
)
from src.web.app import APP_VERSION, create_app


class TestPhase7ResilienceAndDynamicVersion:
    """Verify frontend AbortController/cancel UI, dynamic APP_VERSION export, and LLM timeout resilience."""

    def test_dashboard_html_contains_abort_controller_cancel_buttons_and_timeout(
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
            "new AbortController()",
            'id="cancelChatBtn"',
            'id="cancelFreeChatBtn"',
            "FRONTEND_CHAT_TIMEOUT_MS",
            "signal: controller.signal",
            "activeChatAbortController.abort()",
            "activeFreeChatAbortController.abort()",
            "İstek kullanıcı tarafından iptal edildi.",
            "İstek zaman aşımına uğradı (120 sn)",
        ):
            assert marker in html, f"Expected Phase 7 UI marker missing in index.html: {marker}"

    def test_report_export_and_health_use_dynamic_app_version_not_v3_3(
        self, tmp_path: Path
    ) -> None:
        assert APP_VERSION == "3.5.0"

        app = create_app(
            reports_dir=tmp_path / "reports",
            audit_db=tmp_path / "logs" / "audit.db",
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            rate_limit_enabled=False,
        )
        client = TestClient(app)

        health_res = client.get("/api/health")
        assert health_res.status_code == 200
        assert health_res.json() == {"status": "ok", "version": APP_VERSION}

        for fmt in ("md", "html"):
            res = client.post(
                "/api/reports/export",
                json={
                    "title": "Sürüm Kontrol Raporu",
                    "target": "127.0.0.1:3000",
                    "specialists": ["Web & API Güvenliği Uzmanı"],
                    "content": "Dinamik sürüm doğrulaması.",
                    "format": fmt,
                },
            )
            assert res.status_code == 200
            assert f"Siber Ajan v{APP_VERSION}" in res.text
            assert "Siber Ajan v3.3" not in res.text

    def test_llm_client_configures_explicit_connect_and_read_timeout(
        self, tmp_path: Path
    ) -> None:
        client = OmniRouteClient(
            base_url="http://127.0.0.1:20128/v1",
            api_key="test-key",
            strong_model="mock-strong",
            timeout_seconds=90.0,
            audit_logger=AuditLogger(db_path=tmp_path / "logs" / "audit.db"),
        )
        assert isinstance(client.http_timeout, OpenAITimeout)
        assert client.http_timeout.connect == DEFAULT_CONNECT_TIMEOUT_SECONDS
        assert client.http_timeout.read == DEFAULT_READ_TIMEOUT_SECONDS
        assert client.client.max_retries == 0
        assert is_timeout_error(TimeoutError("timed out")) is True
        assert is_timeout_error(httpx.ReadTimeout("read timed out")) is True
        assert is_timeout_error(ValueError("bad input")) is False

    def test_mock_llm_timeout_returns_controlled_504_and_preserves_free_chat_isolation(
        self, tmp_path: Path
    ) -> None:
        audit_db = tmp_path / "logs" / "audit.db"
        timeout_llm = OmniRouteClient(
            strong_model="mock-slow-model",
            fallback_models=[],
            timeout_seconds=5.0,
            audit_logger=AuditLogger(db_path=audit_db),
        )

        def _raise_timeout(**_kw):
            raise httpx.ReadTimeout("Simulated upstream read timeout")

        timeout_llm.client = SimpleNamespace(
            chat=SimpleNamespace(completions=SimpleNamespace(create=_raise_timeout)),
            models=SimpleNamespace(list=lambda **_kw: SimpleNamespace(data=[])),
        )

        app = create_app(
            reports_dir=tmp_path / "reports",
            audit_db=audit_db,
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            llm_client=timeout_llm,
            rate_limit_enabled=False,
        )
        client = TestClient(app)

        # 1. Free chat returns controlled 504 Gateway Timeout (no hang, no stack trace)
        free_timeout_res = client.post(
            "/api/chat/free",
            json={"message": "Uzun analiz testi", "session_id": "free_timeout_test"},
        )
        assert free_timeout_res.status_code == 504
        detail = free_timeout_res.json().get("detail", "")
        assert "zaman aşımı" in detail.lower()
        assert "Traceback" not in detail

        events = AuditLogger(db_path=audit_db).get_events(limit=10)
        assert any(e.action == "free_chat_turn" and e.status == "TIMEOUT" for e in events)

        # 2. Expert chat / orchestrator also returns controlled response on LLM timeout without hanging
        orch_res = client.post(
            "/api/agents/orchestrate",
            json={"task": "SQLi analizi", "session_id": "chat-timeout-check"},
        )
        assert orch_res.status_code in {200, 504}
        assert "Traceback" not in orch_res.text

        # 3. Working Serbest Sohbet remains isolated and unaffected after timeout recovery
        ok_llm = OmniRouteClient(
            strong_model="mock-fast",
            fallback_models=[],
            audit_logger=AuditLogger(db_path=audit_db),
        )
        ok_llm.client = SimpleNamespace(
            chat=SimpleNamespace(
                completions=SimpleNamespace(
                    create=lambda **_kw: SimpleNamespace(
                        choices=[SimpleNamespace(message=SimpleNamespace(content="Temiz serbest yanıt"))],
                        usage=SimpleNamespace(prompt_tokens=6, completion_tokens=4, total_tokens=10),
                    )
                )
            ),
            models=SimpleNamespace(list=lambda **_kw: SimpleNamespace(data=[])),
        )
        app_ok = create_app(
            reports_dir=tmp_path / "reports",
            audit_db=audit_db,
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            llm_client=ok_llm,
            rate_limit_enabled=False,
        )
        ok_res = TestClient(app_ok).post(
            "/api/chat/free",
            json={"message": "Selam", "session_id": "free_iso_p7"},
        )
        assert ok_res.status_code == 200
        assert ok_res.json()["answer"] == "Temiz serbest yanıt"
