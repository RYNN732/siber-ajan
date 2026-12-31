"""Unit and integration tests for Phase 16 (Cybersecurity Knowledge Base Seeder)."""

from __future__ import annotations

import sys
from pathlib import Path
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
from src.core.kb_seeder import (
    get_all_methodology_entries,
    load_markdown_methodologies,
    seed_knowledge_base,
)
from src.core.memory import KnowledgeBase
from src.main import run_cli
from src.web.app import create_app


class TestKnowledgeBaseSeeder:
    """Tests for idempotent seeding, trust_score=1.0, category='methodology', and search."""

    def test_seed_is_idempotent_and_searchable(self, tmp_path: Path) -> None:
        kb = KnowledgeBase(db_path=tmp_path / "logs" / "memory.db")
        audit_logger = AuditLogger(db_path=tmp_path / "logs" / "audit.db")

        first = seed_knowledge_base(kb, audit_logger=audit_logger)
        expected_count = len(get_all_methodology_entries())

        assert len(load_markdown_methodologies()) >= 3
        assert first["entries_processed"] == expected_count
        assert first["inserted_count"] == expected_count
        assert first["updated_count"] == 0
        assert first["total_kb_entries"] == expected_count

        # Second call must NOT duplicate rows (idempotent deduplication)
        second = seed_knowledge_base(kb, audit_logger=audit_logger)
        assert second["entries_processed"] == expected_count
        assert second["inserted_count"] == 0
        assert second["updated_count"] == expected_count
        assert second["total_kb_entries"] == expected_count
        assert kb.count_entries() == expected_count

        # Verify all seeded entries have trust_score=1.0 and category="methodology"
        all_entries = kb.list_recent(limit=50, min_trust=0.0)
        assert len(all_entries) == expected_count
        assert all(e.category == "methodology" and e.trust_score == pytest.approx(1.0) for e in all_entries)

        # Verify search hits across OWASP, Nmap, Linux/Windows, CTF workflow, and the 3 Markdown KB files
        assert any(e.rule_id == "METH-OWASP-IDOR" for e in kb.search("IDOR", min_trust=0.9))
        assert any(e.rule_id == "METH-NET-SERVICE-TRIAGE" for e in kb.search("Nmap", min_trust=0.9))
        assert any(e.rule_id == "METH-OS-LINUX-HARDENING" for e in kb.search("sudoers", min_trust=0.9))
        assert any(e.rule_id == "METH-LAB-WORKFLOW" for e in kb.search("hipotez", min_trust=0.9))
        assert any(e.rule_id == "KB-WEB-ENUM-METHODOLOGY" for e in kb.search("LFI", min_trust=0.9))
        assert any(e.rule_id == "KB-PRIVESC-CHECKLIST" for e in kb.search("AlwaysInstallElevated", min_trust=0.9))
        assert any(e.rule_id == "KB-NETWORK-SERVICE-TRIAGE" for e in kb.search("SNMP", min_trust=0.9))

        events = audit_logger.get_events()
        assert sum(1 for e in events if e.action == "kb_seed" and e.status == "COMPLETED") == 2

    def test_advisor_uses_seeded_methodology_as_rag_context(self, tmp_path: Path) -> None:
        kb = KnowledgeBase(db_path=tmp_path / "memory.db")
        audit_logger = AuditLogger(db_path=tmp_path / "audit.db")
        chat_store = ChatHistoryStore(db_path=tmp_path / "chat.db")
        seed_knowledge_base(kb, audit_logger=audit_logger)

        mock_llm = MagicMock()
        mock_llm.chat.return_value = "OWASP SSRF doğrulama ve savunma adımları."
        mock_llm.strong_model = "strong-mock"
        mock_llm.last_model = "strong-mock"
        mock_llm.last_usage = {"prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150}

        advisor = SecurityAdvisorAgent(
            llm_client=mock_llm,
            audit_logger=audit_logger,
            knowledge_base=kb,
            chat_history=chat_store,
        )
        res = advisor.execute({"question": "SSRF riskini nasıl doğrular ve önlerim?"})

        assert res.status == "SUCCESS"
        assert res.metadata["rag_hits"] >= 1
        rag_rule_ids = {item["rule_id"] for item in res.metadata["rag_context"]}
        assert "METH-OWASP-SSRF" in rag_rule_ids


class TestSeederCliAndWebApi:
    """Tests for CLI `--seed-kb` and Web `POST /api/memory/seed`."""

    def test_cli_seed_kb_runs_idempotently(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        mem_db = tmp_path / "memory.db"
        audit_db = tmp_path / "audit.db"

        expected_count = len(get_all_methodology_entries())
        rc1 = run_cli(["--seed-kb", "--memory-db", str(mem_db), "--audit-db", str(audit_db)])
        out1 = capsys.readouterr().out
        assert rc1 == 0
        assert f"{expected_count} yeni eklendi" in out1

        rc2 = run_cli(["--seed-kb", "--memory-db", str(mem_db), "--audit-db", str(audit_db)])
        out2 = capsys.readouterr().out
        assert rc2 == 0
        assert "0 yeni eklendi" in out2

    def test_web_api_memory_seed_endpoint(self, tmp_path: Path) -> None:
        reports_dir = tmp_path / "reports"
        reports_dir.mkdir()
        web_app = create_app(
            reports_dir=reports_dir,
            audit_db=tmp_path / "logs" / "audit.db",
            memory_db=tmp_path / "logs" / "memory.db",
        )
        client = TestClient(web_app)

        expected_count = len(get_all_methodology_entries())
        res1 = client.post("/api/memory/seed")
        assert res1.status_code == 200
        data1 = res1.json()
        assert data1["status"] == "SUCCESS"
        assert data1["inserted_count"] == expected_count

        res2 = client.post("/api/memory/seed")
        assert res2.status_code == 200
        data2 = res2.json()
        assert data2["inserted_count"] == 0
        assert data2["total_kb_entries"] == expected_count

        # Seeded entries appear via GET /api/memory
        search_res = client.get("/api/memory", params={"q": "OWASP", "min_trust": 0.9})
        assert search_res.status_code == 200
        assert search_res.json()["count"] >= 1
