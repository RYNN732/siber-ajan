"""Tests for Phase 9 (Tiered Model Routing, Token Tracking, and Dashboard Status)."""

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

from src.agents.orchestrator import OrchestratorAgent
from src.core.audit import AuditLogger
from src.core.llm_client import OmniRouteClient
from src.web.app import create_app


def _make_fake_completion(
    text: str,
    prompt_tokens: int | None = 100,
    completion_tokens: int | None = 50,
    total_tokens: int | None = 150,
) -> SimpleNamespace:
    usage = (
        None
        if prompt_tokens is None and completion_tokens is None and total_tokens is None
        else SimpleNamespace(
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            total_tokens=total_tokens,
        )
    )
    return SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content=text))],
        usage=usage,
    )


class TestTieredModelRouting:
    """Tests for OmniRouteClient fast/strong tier selection and token usage logging."""

    def test_selects_fast_and_strong_models_with_default_fallback(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("DEFAULT_MODEL", "model-default")
        monkeypatch.setenv("FAST_MODEL", "model-fast-mini")
        monkeypatch.setenv("STRONG_MODEL", "model-strong-pro")

        client = OmniRouteClient()
        assert client.resolve_model(tier="fast") == "model-fast-mini"
        assert client.resolve_model(tier="strong") == "model-strong-pro"
        assert client.resolve_model() == "model-default"
        assert client.resolve_model(model="explicit-override", tier="fast") == "explicit-override"

        # Fallback to DEFAULT_MODEL when FAST_MODEL / STRONG_MODEL are unset
        monkeypatch.delenv("FAST_MODEL", raising=False)
        monkeypatch.delenv("STRONG_MODEL", raising=False)
        fallback_client = OmniRouteClient()
        assert fallback_client.resolve_model(tier="fast") == "model-default"
        assert fallback_client.resolve_model(tier="strong") == "model-default"

    def test_captures_token_usage_and_logs_to_audit(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("FAST_MODEL", "fast-tier-v1")
        monkeypatch.setenv("STRONG_MODEL", "strong-tier-v1")

        audit_logger = AuditLogger(db_path=tmp_path / "audit.db")
        client = OmniRouteClient(audit_logger=audit_logger)

        mock_create = MagicMock(
            side_effect=[
                _make_fake_completion("Fast response", 120, 45, 165),
                _make_fake_completion("No usage response", None, None, None),
            ]
        )
        client.client = SimpleNamespace(
            chat=SimpleNamespace(completions=SimpleNamespace(create=mock_create))
        )

        reply1 = client.chat("sys", "usr", tier="fast", agent_name="verifier", target="src/a.py")
        assert reply1 == "Fast response"
        assert client.last_model == "fast-tier-v1"
        assert client.last_usage == {
            "prompt_tokens": 120,
            "completion_tokens": 45,
            "total_tokens": 165,
        }
        assert mock_create.call_args_list[0].kwargs["model"] == "fast-tier-v1"

        # Missing usage in API response safely defaults to zeros
        reply2 = client.chat("sys", "usr", tier="strong", agent_name="reporter", target="src/a.py")
        assert reply2 == "No usage response"
        assert client.last_model == "strong-tier-v1"
        assert client.last_usage == {
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "total_tokens": 0,
        }
        assert mock_create.call_args_list[1].kwargs["model"] == "strong-tier-v1"

        # Verify AuditLogger stored both llm_chat events and sums tokens accurately
        llm_events = [e for e in audit_logger.get_events() if e.action == "llm_chat"]
        assert len(llm_events) == 2
        assert audit_logger.get_total_tokens_logged() == 165

    def test_orchestrator_uses_fast_for_verification_strong_for_reporting_and_logs_total_tokens(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("FAST_MODEL", "fast-verifier-model")
        monkeypatch.setenv("STRONG_MODEL", "strong-reporter-model")

        repo = tmp_path / "app_repo"
        repo.mkdir()
        (repo / "service.py").write_text("def run(x):\n    return eval(x)\n", encoding="utf-8")

        audit_logger = AuditLogger(db_path=tmp_path / "logs" / "audit.db")
        client = OmniRouteClient(audit_logger=audit_logger)

        mock_create = MagicMock(
            side_effect=[
                _make_fake_completion("Hızlı doğrulama özeti.", 80, 20, 100),
                _make_fake_completion("Derin teknik yönetici özeti.", 210, 90, 300),
            ]
        )
        client.client = SimpleNamespace(
            chat=SimpleNamespace(completions=SimpleNamespace(create=mock_create))
        )

        orchestrator = OrchestratorAgent(
            llm_client=client,
            audit_logger=audit_logger,
        )
        result = orchestrator.run(
            {
                "scan_path": str(repo),
                "task": "Tiered routing end-to-end check",
                "output_dir": str(tmp_path / "reports"),
            }
        )

        assert result.status == "SUCCESS"
        # Call 0 = VerificationAgent (fast), Call 1 = ReportingAgent (strong)
        assert mock_create.call_count == 2
        assert mock_create.call_args_list[0].kwargs["model"] == "fast-verifier-model"
        assert mock_create.call_args_list[1].kwargs["model"] == "strong-reporter-model"

        assert result.metadata["total_tokens"] == 400
        assert result.metadata["token_usage"] == {
            "prompt_tokens": 290,
            "completion_tokens": 110,
            "total_tokens": 400,
        }

        # Orchestrator COMPLETED audit entry includes aggregated total_tokens
        orch_events = [
            e
            for e in audit_logger.get_events(limit=100)
            if e.agent_name == "orchestrator_agent"
            and e.action == "orchestration"
            and e.status == "COMPLETED"
        ]
        assert len(orch_events) == 1
        orch_details = json.loads(orch_events[0].details)
        assert orch_details["total_tokens"] == 400
        assert audit_logger.get_total_tokens_logged() == 400


class TestDashboardStatusModelsAndTokens:
    """Verify `/api/status` returns configured model tiers and total logged tokens."""

    def test_api_status_includes_models_and_total_tokens_logged(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("FAST_MODEL", "omni-fast-8b")
        monkeypatch.setenv("STRONG_MODEL", "omni-strong-70b")

        audit_db = tmp_path / "logs" / "audit.db"
        memory_db = tmp_path / "logs" / "memory.db"
        reports_dir = tmp_path / "reports"
        reports_dir.mkdir(parents=True)

        audit_logger = AuditLogger(db_path=audit_db)
        audit_logger.log_event(
            agent_name="verification_agent",
            action="llm_chat",
            target="src/app.py",
            status="COMPLETED",
            details={
                "model": "omni-fast-8b",
                "tier": "fast",
                "prompt_tokens": 50,
                "completion_tokens": 25,
                "total_tokens": 75,
            },
        )
        audit_logger.log_event(
            agent_name="reporting_agent",
            action="llm_chat",
            target="src/app.py",
            status="COMPLETED",
            details={
                "model": "omni-strong-70b",
                "tier": "strong",
                "prompt_tokens": 200,
                "completion_tokens": 125,
                "total_tokens": 325,
            },
        )

        web_app = create_app(
            reports_dir=reports_dir,
            audit_db=audit_db,
            memory_db=memory_db,
        )
        client = TestClient(web_app)

        res = client.get("/api/status")
        assert res.status_code == 200
        data = res.json()
        assert data["models"] == {
            "fast_model": "omni-fast-8b",
            "strong_model": "omni-strong-70b",
        }
        assert data["total_tokens_logged"] == 400
