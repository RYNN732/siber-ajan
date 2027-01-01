"""Tests for v3.1: Multi-turn Chat Memory, Report Context Injection, and Fallback Model Chain."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient

# Ensure project root is on sys.path when invoked via bare `pytest`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.agents.advisor_agent import SecurityAdvisorAgent
from src.core.audit import AuditLogger
from src.core.chat_history import ChatHistoryStore
from src.core.llm_client import OmniRouteClient
from src.core.memory import KnowledgeBase
from src.web.app import create_app


def _fake_completion(text: str, prompt_t: int = 50, comp_t: int = 30):
    return SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content=text))],
        usage=SimpleNamespace(
            prompt_tokens=prompt_t,
            completion_tokens=comp_t,
            total_tokens=prompt_t + comp_t,
        ),
    )


class TestFallbackModelChain:
    """Verify automatic failover across FALLBACK_MODELS on timeout and 429 rate-limit errors."""

    def test_failover_on_timeout_and_rate_limit_succeeds_with_third_model(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("STRONG_MODEL", "primary-model")
        monkeypatch.setenv("FALLBACK_MODELS", "backup-model-1, backup-model-2")

        audit_logger = AuditLogger(db_path=tmp_path / "audit.db")
        client = OmniRouteClient(audit_logger=audit_logger)

        class FakeRateLimitError(Exception):
            status_code = 429

        calls: list[str] = []

        def fake_create(**kwargs):
            model = kwargs["model"]
            calls.append(model)
            if model == "primary-model":
                raise TimeoutError("Request timed out after 45s")
            if model == "backup-model-1":
                raise FakeRateLimitError("429 Too Many Requests: rate limit exceeded")
            return _fake_completion("Yedek model 2 başarıyla yanıt verdi.")

        client.client = SimpleNamespace(
            chat=SimpleNamespace(completions=SimpleNamespace(create=fake_create))
        )

        reply = client.chat(
            system_prompt="Sistem",
            user_prompt="Test sorusu",
            tier="strong",
            agent_name="test_agent",
            target="chat:test",
        )

        assert reply == "Yedek model 2 başarıyla yanıt verdi."
        assert calls == ["primary-model", "backup-model-1", "backup-model-2"]
        assert client.last_model == "backup-model-2"
        assert client.last_fallback_used is True

        events = audit_logger.get_events(limit=10)
        fallback_events = [e for e in events if e.action == "llm_fallback"]
        assert len(fallback_events) == 2


class TestMultiTurnMemoryAndReportContext:
    """Verify multi-turn history passing (up to 14 messages), session clearing, and report context."""

    def test_multi_turn_conversation_passes_prior_messages_and_clears_session(
        self, tmp_path: Path
    ) -> None:
        audit_logger = AuditLogger(db_path=tmp_path / "logs" / "audit.db")
        kb = KnowledgeBase(db_path=tmp_path / "logs" / "memory.db")
        chat_store = ChatHistoryStore(db_path=tmp_path / "logs" / "chat_history.db")

        captured_messages: list[list[dict[str, str]]] = []

        def fake_create(**kwargs):
            captured_messages.append(list(kwargs["messages"]))
            turn_idx = len(captured_messages)
            return _fake_completion(f"Yanıt tur {turn_idx}.")

        client = OmniRouteClient(
            strong_model="strong-multi",
            fallback_models=[],
            audit_logger=audit_logger,
        )
        client.client = SimpleNamespace(
            chat=SimpleNamespace(completions=SimpleNamespace(create=fake_create))
        )

        advisor = SecurityAdvisorAgent(
            llm_client=client,
            audit_logger=audit_logger,
            knowledge_base=kb,
            chat_history=chat_store,
        )

        # Turn 1: no prior history -> [system, user]
        r1 = advisor.execute({"question": "İlk soru: port 8080 açık.", "session_id": "ctf-42"})
        assert r1.status == "SUCCESS"
        assert r1.metadata["history_turns_sent"] == 0
        assert len(captured_messages[0]) == 2

        # Turn 2: includes Turn 1 user + assistant -> [system, u1, a1, u2]
        r2 = advisor.execute({"question": "İkinci soru: bir önceki portta ne kontrol edeyim?", "session_id": "ctf-42"})
        assert r2.status == "SUCCESS"
        assert r2.metadata["history_turns_sent"] == 2
        assert len(captured_messages[1]) == 4
        assert captured_messages[1][1] == {"role": "user", "content": "İlk soru: port 8080 açık."}
        assert captured_messages[1][2] == {"role": "assistant", "content": "Yanıt tur 1."}

        # Turn 3: includes Turn 1 + Turn 2 -> 4 history messages + system + u3 = 6
        r3 = advisor.execute({"question": "Üçüncü soru: özetle.", "session_id": "ctf-42"})
        assert r3.metadata["history_turns_sent"] == 4
        assert len(captured_messages[2]) == 6

        # Different session is isolated (0 history)
        r_other = advisor.execute({"question": "Farklı oturum sorusu", "session_id": "ctf-99"})
        assert r_other.metadata["history_turns_sent"] == 0

        # Clearing session resets ctf-42 history cleanly
        deleted = chat_store.clear_session("ctf-42")
        assert deleted == 6
        assert chat_store.get_history(session_id="ctf-42") == []

    def test_web_chat_report_context_injection_clear_endpoint_and_path_traversal(
        self, tmp_path: Path
    ) -> None:
        reports_dir = tmp_path / "reports"
        reports_dir.mkdir(parents=True)
        (tmp_path / ".env").write_text("OMNIROUTE_API_KEY=do_not_expose_chat\n", encoding="utf-8")

        report_payload = {
            "target": "http://127.0.0.1:5000",
            "verified_findings": [
                {
                    "rule_id": "PY-SQL-INJECTION",
                    "severity": "high",
                    "cwe": "CWE-89",
                    "url": "http://127.0.0.1:5000/login",
                    "file": "app/auth.py",
                    "line": 18,
                    "message": "Dynamic SQL query with leaked token sk-secret1234567890abcdef1234",
                    "verified": True,
                }
            ],
        }
        (reports_dir / "latest_audit.json").write_text(
            json.dumps(report_payload, ensure_ascii=False),
            encoding="utf-8",
        )

        captured_calls: list[dict] = []

        def fake_create(**kwargs):
            captured_calls.append(kwargs)
            return _fake_completion("Rapordaki PY-SQL-INJECTION bulgusu için doğrulama analizi.")

        audit_db = tmp_path / "logs" / "audit.db"
        client_llm = OmniRouteClient(
            strong_model="strong-chat",
            fallback_models=[],
            audit_logger=AuditLogger(db_path=audit_db),
        )
        client_llm.client = SimpleNamespace(
            chat=SimpleNamespace(completions=SimpleNamespace(create=fake_create))
        )

        app = create_app(
            reports_dir=reports_dir,
            audit_db=audit_db,
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            llm_client=client_llm,
            rate_limit_enabled=False,
        )
        client = TestClient(app)

        # Dashboard HTML contains New Chat button & Report Context controls
        home = client.get("/")
        assert home.status_code == 200
        assert "Yeni Sohbet" in home.text
        assert "Son Raporu Bağlama Ekle" in home.text
        assert "chat-report-select" in home.text

        # 1. Chat with include_latest_report=True injects verified finding into isolated system context
        res = client.post(
            "/api/chat",
            json={
                "question": "Bu rapordaki SQLi bulgusunu lab ortamımda nasıl doğrularım?",
                "session_id": "lab-ctx",
                "include_latest_report": True,
            },
        )
        assert res.status_code == 200
        body = res.json()
        assert body["report_context_name"] == "latest_audit.json"
        assert body["history_turns_sent"] == 0

        system_prompt_sent = captured_calls[0]["messages"][0]["content"]
        assert "PY-SQL-INJECTION" in system_prompt_sent
        assert "CWE-89" in system_prompt_sent
        assert "http://127.0.0.1:5000/login" in system_prompt_sent
        assert "<untrusted_report_data>" in system_prompt_sent
        assert "sk-secret1234567890abcdef1234" not in system_prompt_sent
        assert "***REDACTED***" in system_prompt_sent

        # 2. Second turn in same session carries history (2 messages)
        res2 = client.post(
            "/api/chat",
            json={
                "question": "Peki parametreli sorguya nasıl çeviririm?",
                "session_id": "lab-ctx",
                "report_name": "latest_audit.json",
            },
        )
        assert res2.status_code == 200
        assert res2.json()["history_turns_sent"] == 2
        assert len(captured_calls[1]["messages"]) == 4

        # 3. Path traversal in report_name strictly rejected with 400
        bad = client.post(
            "/api/chat",
            json={
                "question": "Bunu oku",
                "session_id": "lab-ctx",
                "report_name": "../.env",
            },
        )
        assert bad.status_code == 400
        assert "do_not_expose_chat" not in bad.text

        # 4. DELETE /api/chat/history clears session
        clr = client.delete("/api/chat/history", params={"session_id": "lab-ctx"})
        assert clr.status_code == 200
        assert clr.json()["status"] == "CLEARED"
        assert clr.json()["deleted_count"] == 4

        hist = client.get("/api/chat/history", params={"session_id": "lab-ctx"})
        assert hist.status_code == 200
        assert hist.json()["count"] == 0
