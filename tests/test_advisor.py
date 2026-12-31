"""Unit and Web API tests for Phase 15 (SecurityAdvisorAgent & Chat History)."""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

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
from src.core.memory import KnowledgeBase, MemoryEntry
from src.main import run_cli
from src.web.app import create_app


class TestSecurityAdvisorAgent:
    """Tests for RAG retrieval, tier='strong' routing, and chat history persistence."""

    def test_advisor_retrieves_rag_uses_strong_tier_and_persists_history(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("FAST_MODEL", "fast-tier-model")
        monkeypatch.setenv("STRONG_MODEL", "strong-advisor-model")

        audit_logger = AuditLogger(db_path=tmp_path / "logs" / "audit.db")
        kb = KnowledgeBase(db_path=tmp_path / "logs" / "memory.db")
        chat_store = ChatHistoryStore(db_path=tmp_path / "logs" / "chat_history.db")

        kb.add_entry(
            MemoryEntry(
                category="remediation",
                target="web/headers",
                rule_id="WEB-HEADERS-CSP",
                content="Content-Security-Policy, HSTS ve X-Frame-Options başlıklarını ekleyin.",
                source="manual",
                trust_score=0.95,
            )
        )

        client = OmniRouteClient(audit_logger=audit_logger)
        fake_completion = SimpleNamespace(
            choices=[
                SimpleNamespace(
                    message=SimpleNamespace(
                        content="1) Teknik Analiz\nEksik güvenlik başlıkları tespit edildi."
                    )
                )
            ],
            usage=SimpleNamespace(prompt_tokens=140, completion_tokens=60, total_tokens=200),
        )
        mock_create = MagicMock(return_value=fake_completion)
        client.client = SimpleNamespace(
            chat=SimpleNamespace(completions=SimpleNamespace(create=mock_create))
        )

        advisor = SecurityAdvisorAgent(
            llm_client=client,
            audit_logger=audit_logger,
            knowledge_base=kb,
            chat_history=chat_store,
        )

        result = advisor.execute(
            {
                "question": "Bu HTTP başlıklarında eksik güvenlik başlıkları nelerdir?",
                "tool_output": "HTTP/1.1 200 OK\nServer: nginx/1.18\n",
                "session_id": "lab-1",
            }
        )

        assert result.status == "SUCCESS"
        assert result.metadata["model_tier"] == "strong"
        assert result.metadata["rag_hits"] >= 1
        assert result.metadata["token_usage"]["total_tokens"] == 200
        assert "Eksik güvenlik başlıkları" in result.summary

        # Verify tier="strong" selected STRONG_MODEL, default max_tokens=8192, and injected RAG context
        mock_create.assert_called_once()
        call_kwargs = mock_create.call_args.kwargs
        assert call_kwargs["model"] == "strong-advisor-model"
        assert call_kwargs["max_tokens"] == 8192
        user_msg = call_kwargs["messages"][1]["content"]
        assert "WEB-HEADERS-CSP" in user_msg
        assert "nginx/1.18" in user_msg

        # Verify chat history persisted both user and assistant messages
        history = chat_store.get_history(session_id="lab-1")
        assert len(history) == 2
        assert history[0].role == "user"
        assert history[1].role == "assistant"
        assert history[1].total_tokens == 200

        # Verify AuditLogger recorded advisor_chat COMPLETED
        events = audit_logger.get_events()
        assert any(e.action == "advisor_chat" and e.status == "COMPLETED" for e in events)


class TestAdvisorCliAndWebApi:
    """Tests for CLI `--ask` and Web `/api/chat` + `/api/chat/history` endpoints."""

    def test_cli_ask_prints_advisor_answer(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        with patch(
            "src.main.OmniRouteClient.chat",
            return_value="CLI uzman danışman yanıtı: En az ayrıcalık uygulayın.",
        ):
            rc = run_cli(
                [
                    "--ask",
                    "SSH yapılandırmasını nasıl sertleştiririm?",
                    "--session-id",
                    "cli-test",
                    "--audit-db",
                    str(tmp_path / "audit.db"),
                    "--memory-db",
                    str(tmp_path / "memory.db"),
                ]
            )

        assert rc == 0
        out = capsys.readouterr().out
        assert "CLI uzman danışman yanıtı" in out

    def test_web_chat_endpoints_and_dashboard_tab(self, tmp_path: Path) -> None:
        reports_dir = tmp_path / "reports"
        reports_dir.mkdir()
        mock_llm = MagicMock()
        mock_llm.chat.return_value = "Web paneli uzman danışman teknik değerlendirmesi."
        mock_llm.strong_model = "strong-mock"
        mock_llm.last_model = "strong-mock"
        mock_llm.last_usage = {"prompt_tokens": 90, "completion_tokens": 40, "total_tokens": 130}

        web_app = create_app(
            reports_dir=reports_dir,
            audit_db=tmp_path / "logs" / "audit.db",
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            llm_client=mock_llm,
        )
        client = TestClient(web_app)

        # Dashboard HTML exposes the new tab
        home = client.get("/")
        assert home.status_code == 200
        assert "Uzman Sohbet (CTF &amp; Lab)" in home.text

        # Empty chat payload rejected with HTTP 400
        bad = client.post("/api/chat", json={"question": "", "tool_output": ""})
        assert bad.status_code == 400

        # Valid chat turn succeeds
        res = client.post(
            "/api/chat",
            json={
                "question": "Bu logdaki 403 yoğunluğunu nasıl yorumlamalıyım?",
                "tool_output": "GET /admin HTTP/1.1 403\nGET /admin HTTP/1.1 403",
                "session_id": "soc-session",
            },
        )
        assert res.status_code == 200
        payload = res.json()
        assert payload["status"] == "SUCCESS"
        assert payload["session_id"] == "soc-session"
        assert payload["model_tier"] == "strong"
        assert "teknik değerlendirmesi" in payload["answer"]

        # History endpoint returns persisted turns
        hist = client.get("/api/chat/history", params={"session_id": "soc-session"})
        assert hist.status_code == 200
        hist_data = hist.json()
        assert hist_data["count"] == 2
        assert hist_data["messages"][0]["role"] == "user"
        assert hist_data["messages"][1]["role"] == "assistant"
