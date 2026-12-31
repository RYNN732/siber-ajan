"""Unit and end-to-end tests for Phase 7 (Local Memory & Controlled Knowledge Base)."""

from __future__ import annotations

import sys
import time
from pathlib import Path
from unittest.mock import MagicMock

import pytest

# Ensure project root is on sys.path when invoked via bare `pytest`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.agents.orchestrator import OrchestratorAgent
from src.core.audit import AuditLogger
from src.core.memory import KnowledgeBase, MemoryEntry
from src.main import run_cli


class TestKnowledgeBase:
    """Tests for KnowledgeBase CRUD, deduplication, trust filtering, and FTS5 search."""

    def test_add_deduplicate_and_get_target_history(self, tmp_path: Path) -> None:
        kb = KnowledgeBase(db_path=tmp_path / "logs" / "memory.db")

        first_entry = MemoryEntry(
            category="finding",
            target="app/service.py",
            rule_id="PY-EVAL",
            content="Initial eval() finding detected on line 10.",
            source="verification_agent",
            trust_score=0.9,
        )
        first_id = kb.add_entry(first_entry)
        history_after_first = kb.get_target_history("app/service.py")
        assert len(history_after_first) == 1
        original_created = history_after_first[0].created_at
        original_updated = history_after_first[0].updated_at

        # Wait briefly so updated_at timestamp strictly advances
        time.sleep(0.01)

        # Adding same target + rule_id + category must update in-place instead of duplicating
        updated_entry = MemoryEntry(
            category="finding",
            target="app/service.py",
            rule_id="PY-EVAL",
            content="Updated eval() finding still present on line 10.",
            source="verification_agent",
            trust_score=0.95,
        )
        second_id = kb.add_entry(updated_entry)

        assert second_id == first_id
        history = kb.get_target_history("app/service.py")
        assert len(history) == 1
        assert history[0].content == "Updated eval() finding still present on line 10."
        assert history[0].trust_score == pytest.approx(0.95)
        assert history[0].created_at == original_created
        assert history[0].updated_at >= original_updated

    def test_search_respects_min_trust_and_matches_keywords(self, tmp_path: Path) -> None:
        kb = KnowledgeBase(db_path=tmp_path / "memory.db")

        kb.add_entry(
            MemoryEntry(
                category="finding",
                target="infra/Dockerfile",
                rule_id="CFG-DOCKER-ROOT-USER",
                content="Container runs as USER root; switch to non-root user.",
                source="verification_agent",
                trust_score=0.9,
            )
        )
        kb.add_entry(
            MemoryEntry(
                category="note",
                target="infra/Dockerfile",
                rule_id="NOTE-UNVERIFIED",
                content="Unverified rumor about root user configuration.",
                source="manual_note",
                trust_score=0.2,
            )
        )
        kb.add_entry(
            MemoryEntry(
                category="remediation",
                target="infra/sshd_config",
                rule_id="CFG-SSH-PERMIT-ROOT-LOGIN",
                content="Disable PermitRootLogin and enforce SSH key authentication.",
                source="verification_agent",
                trust_score=0.85,
            )
        )

        # Default min_trust=0.5 should exclude trust_score=0.2 entry
        results = kb.search("root", limit=5, min_trust=0.5)
        assert len(results) == 2
        assert all(entry.trust_score >= 0.5 for entry in results)
        # Highest trust score comes first
        assert results[0].rule_id == "CFG-DOCKER-ROOT-USER"

        # Rule ID search should work cleanly
        rule_results = kb.search("CFG-SSH-PERMIT-ROOT-LOGIN", limit=5, min_trust=0.5)
        assert len(rule_results) == 1
        assert rule_results[0].target == "infra/sshd_config"

        # Lowering min_trust includes the low-trust note as well
        all_root = kb.search("root", limit=5, min_trust=0.1)
        assert len(all_root) == 3


class TestOrchestratorMemoryIntegration:
    """End-to-end tests confirming historical context carryover and report comparison."""

    def test_second_run_carries_historical_context_and_highlights_recurring_findings(
        self, tmp_path: Path
    ) -> None:
        repo = tmp_path / "service_repo"
        (repo / "app").mkdir(parents=True)
        (repo / "tests").mkdir(parents=True)

        # Real production findings (verified=True -> saved to memory with trust_score=0.9)
        (repo / "app" / "core.py").write_text(
            'API_KEY = "sk-prod55556666777788889999"\n'
            "def compute(expr):\n"
            "    return eval(expr)\n",
            encoding="utf-8",
        )
        # False positive in test file (verified=False -> must NOT be saved to memory)
        (repo / "tests" / "test_core_fake.py").write_text(
            "def test_dummy_eval():\n"
            "    assert eval('1 + 1') == 2\n",
            encoding="utf-8",
        )

        db_path = tmp_path / "logs" / "audit.db"
        mem_db = tmp_path / "logs" / "memory.db"
        reports_dir = tmp_path / "reports"

        audit_logger = AuditLogger(db_path=db_path)
        kb = KnowledgeBase(db_path=mem_db)
        mock_llm = MagicMock()
        mock_llm.chat.return_value = "Mock Türkçe değerlendirme özeti."

        orchestrator = OrchestratorAgent(
            llm_client=mock_llm,
            audit_logger=audit_logger,
            knowledge_base=kb,
        )

        # --- First run: memory is empty before start ---
        first_result = orchestrator.run(
            {
                "scan_path": str(repo),
                "task": "First security scan",
                "output_dir": str(reports_dir),
            }
        )
        assert first_result.status == "SUCCESS"
        assert first_result.metadata["historical_context_count"] == 0
        assert first_result.metadata["verified_count"] == 2
        assert first_result.metadata["false_positive_count"] == 1

        first_report_text = Path(first_result.metadata["report_path"]).read_text(encoding="utf-8")
        assert "Geçmiş Bulgularla Karşılaştırma" not in first_report_text

        # Only verified findings (2) should be stored in KnowledgeBase with trust_score=0.9
        stored_after_first = kb.get_target_history(str(repo))
        assert len(stored_after_first) == 2
        assert all(entry.trust_score == pytest.approx(0.9) for entry in stored_after_first)
        assert {entry.rule_id for entry in stored_after_first} == {
            "PY-EVAL",
            "SECRET-TOKEN-PREFIX",
        }
        assert all("test_core_fake.py" not in entry.content for entry in stored_after_first)

        # --- Second run: historical_context should be injected and shown in report ---
        second_result = orchestrator.run(
            {
                "scan_path": str(repo),
                "task": "Second security scan",
                "output_dir": str(reports_dir),
            }
        )
        assert second_result.status == "SUCCESS"
        assert second_result.metadata["historical_context_count"] == 2

        second_report_text = Path(second_result.metadata["report_path"]).read_text(encoding="utf-8")
        assert "## 6. Geçmiş Bulgularla Karşılaştırma" in second_report_text
        assert "Tekrarlayan Bulgu" in second_report_text
        assert "PY-EVAL" in second_report_text

        # KnowledgeBase must deduplicate (still 2 entries, not 4)
        stored_after_second = kb.get_target_history(str(repo))
        assert len(stored_after_second) == 2


class TestCliMemorySearch:
    """Tests for `src/main.py --memory-search`."""

    def test_cli_memory_search_prints_matching_entries(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        mem_db = tmp_path / "memory.db"
        audit_db = tmp_path / "audit.db"
        kb = KnowledgeBase(db_path=mem_db)
        kb.add_entry(
            MemoryEntry(
                category="finding",
                target="src/app.py",
                rule_id="PY-EVAL",
                content="Insecure eval() call in request handler.",
                source="verification_agent",
                trust_score=0.9,
            )
        )

        exit_code = run_cli(
            [
                "--memory-search",
                "PY-EVAL",
                "--memory-db",
                str(mem_db),
                "--audit-db",
                str(audit_db),
            ]
        )

        assert exit_code == 0
        captured = capsys.readouterr()
        assert "PY-EVAL" in captured.out
        assert "src/app.py" in captured.out
        assert "0.90" in captured.out

        events = AuditLogger(audit_db).get_events()
        assert any(e.action == "memory_search" and e.status == "COMPLETED" for e in events)
