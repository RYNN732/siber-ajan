"""Tests for v3.1.1 fixes:
1. Multi-turn chat follow-up focus (session_id persistence, report_context/RAG in system prompt,
   rich recent history retention, and offline-fallback turn filtering).
2. Granular CWE / ZAP web remediation playbooks (eliminating generic Dockerfile fallback on web findings).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

from fastapi.testclient import TestClient

# Ensure project root is on sys.path when invoked via bare `pytest`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.agents.advisor_agent import SecurityAdvisorAgent
from src.agents.reporting_agent import ReportingAgent
from src.core.audit import AuditLogger
from src.core.chat_history import ChatHistoryStore
from src.core.llm_client import OmniRouteClient
from src.core.memory import KnowledgeBase, MemoryEntry
from src.core.security_guard import SecurityGuard
from src.reporting.impact_remediation import ImpactRemediationEngine
from src.web.app import create_app


def _fake_completion(text: str, prompt_t: int = 80, comp_t: int = 40):
    return SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content=text))],
        usage=SimpleNamespace(
            prompt_tokens=prompt_t,
            completion_tokens=comp_t,
            total_tokens=prompt_t + comp_t,
        ),
    )


class TestMultiTurnFollowUpFocusFix:
    """Verify follow-up questions stay anchored on Turn 1's topic rather than drifting to other report findings."""

    def test_followup_keeps_report_context_and_rag_in_system_prompt_and_preserves_full_turn1(
        self, tmp_path: Path
    ) -> None:
        audit_logger = AuditLogger(db_path=tmp_path / "logs" / "audit.db")
        kb = KnowledgeBase(db_path=tmp_path / "logs" / "memory.db")
        chat_store = ChatHistoryStore(db_path=tmp_path / "logs" / "chat_history.db")

        # Seed KB with both SQLi and CSRF notes to ensure RAG doesn't hijack the final user turn
        kb.add_entry(
            MemoryEntry(
                category="finding",
                target="http://127.0.0.1:8080",
                rule_id="ZAP-10202",
                content="Absence of Anti-CSRF Tokens (CWE-352) on /profile form.",
                source="verification_agent",
                trust_score=0.9,
            )
        )
        kb.add_entry(
            MemoryEntry(
                category="finding",
                target="http://127.0.0.1:8080",
                rule_id="ZAP-40018",
                content="SQL Injection (CWE-89) on /artists.php?artist=1 parameter.",
                source="verification_agent",
                trust_score=0.9,
            )
        )

        # Simulate a prior broken offline-fallback error turn that must NOT pollute history
        chat_store.add_message(
            session_id="sess-sqli-focus",
            role="assistant",
            message=(
                "⚠️ LLM sunucusuna (OmniRoute) şu anda erişilemediği için "
                "yerel bilgi tabanı (RAG) tabanlı çevrimdışı analiz sunulmaktadır."
            ),
            model="offline-fallback",
            total_tokens=0,
        )

        captured_messages: list[list[dict[str, str]]] = []
        long_sqli_reply = (
            "ZAP-40018 (SQL Injection) analizi: /artists.php?artist=1 parametresinde "
            "dinamik SQL birleştirme tespit edildi. "
            + ("Detaylı SQLi teknik bağlamı. " * 110)
            + "SON_SQLI_ISARETI"
        )
        assert len(long_sqli_reply) > 2500

        def fake_create(**kwargs):
            captured_messages.append(list(kwargs["messages"]))
            if len(captured_messages) == 1:
                return _fake_completion(long_sqli_reply)
            return _fake_completion("ZAP-40018 SQL Injection için PDO/parametreli sorgu çözümü.")

        client = OmniRouteClient(
            strong_model="strong-focus",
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

        report_context = {
            "report_name": "zap_scan.json",
            "target": "http://127.0.0.1:8080",
            "findings": [
                {
                    "rule_id": "ZAP-40018",
                    "severity": "high",
                    "cwe": "CWE-89",
                    "url": "http://127.0.0.1:8080/artists.php?artist=1",
                    "message": "SQL Injection on artist parameter",
                },
                {
                    "rule_id": "ZAP-10202",
                    "severity": "medium",
                    "cwe": "CWE-352",
                    "url": "http://127.0.0.1:8080/profile",
                    "message": "Absence of Anti-CSRF Tokens",
                },
            ],
        }

        # Turn 1: User asks specifically about SQL Injection (ZAP-40018)
        r1 = advisor.execute(
            {
                "question": "Bu rapordaki ZAP-40018 SQL Injection bulgusunu analiz et.",
                "session_id": "sess-sqli-focus",
                "report_context": report_context,
            }
        )
        assert r1.status == "SUCCESS"
        # Broken offline-fallback turn was skipped -> 0 prior valid history turns
        assert r1.metadata["history_turns_sent"] == 0

        # Turn 2: Follow-up pronouns ("bunun") with same session_id + report_context
        r2 = advisor.execute(
            {
                "question": "Peki bunun kod tarafındaki kesin çözümü nedir?",
                "session_id": "sess-sqli-focus",
                "report_context": report_context,
            }
        )
        assert r2.status == "SUCCESS"
        assert r2.metadata["history_turns_sent"] == 2

        turn2_msgs = captured_messages[1]
        assert len(turn2_msgs) == 4  # system, user1, assistant1, user2
        system_msg = turn2_msgs[0]["content"]
        prev_user_msg = turn2_msgs[1]["content"]
        prev_assistant_msg = turn2_msgs[2]["content"]
        final_user_msg = turn2_msgs[3]["content"]

        # 1. report_context and RAG live inside system prompt, NOT inside the final user message
        assert "<untrusted_report_data>" in system_msg
        assert "ZAP-40018" in system_msg
        assert "Çok Turlu Konuşma Sadakati" in system_msg
        assert "<untrusted_report_data>" not in final_user_msg
        assert "Yerel Bilgi Tabanı Bağlamı (RAG)" not in final_user_msg
        assert "ZAP-10202" not in final_user_msg
        assert "Peki bunun kod tarafındaki kesin çözümü nedir?" in final_user_msg

        # 2. Previous Turn 1 assistant message (>2500 chars) preserved beyond old 2000-char cutoff
        assert "ZAP-40018" in prev_user_msg
        assert "SON_SQLI_ISARETI" in prev_assistant_msg
        assert "LLM sunucusuna (OmniRoute" not in prev_assistant_msg

    def test_frontend_persists_session_id_and_rotates_only_on_new_chat(self, tmp_path: Path) -> None:
        app = create_app(
            reports_dir=tmp_path / "reports",
            audit_db=tmp_path / "logs" / "audit.db",
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            rate_limit_enabled=False,
        )
        html = TestClient(app).get("/").text
        assert "siber_ajan_chat_session_id" in html
        assert "getActiveChatSessionId" in html
        assert "generateNewSessionId" in html
        assert "new-chat-btn" in html


class TestGranularWebCweRemediationPlaybooks:
    """Verify web/CWE medium findings never receive the generic 'Dockerfile: USER appuser' fallback."""

    def test_zap_and_cwe_web_findings_map_to_specific_playbooks_without_dockerfile(self) -> None:
        engine = ImpactRemediationEngine(security_guard=SecurityGuard(env_file=None))

        cases = [
            (
                {
                    "rule_id": "ZAP-10202",
                    "cwe": "CWE-352",
                    "severity": "medium",
                    "alert_name": "Absence of Anti-CSRF Tokens",
                    "message": "[Medium] Absence of Anti-CSRF Tokens (CWE-352)",
                    "verified": True,
                },
                "csrf",
                ("Anti-CSRF", "SameSite"),
            ),
            (
                {
                    "rule_id": "ZAP-10038",
                    "cwe": "CWE-693",
                    "severity": "medium",
                    "alert_name": "Content Security Policy (CSP) Header Not Set",
                    "message": "[Medium] Content Security Policy (CSP) Header Not Set (CWE-693)",
                    "verified": True,
                },
                "csp_header",
                ("Content-Security-Policy",),
            ),
            (
                {
                    "rule_id": "ZAP-10055",
                    "cwe": "CWE-693",
                    "severity": "medium",
                    "alert_name": "CSP: script-src unsafe-eval",
                    "message": "[Medium] CSP: script-src unsafe-eval (CWE-693)",
                    "verified": True,
                },
                "csp_header",
                ("Content-Security-Policy",),
            ),
            (
                {
                    "rule_id": "ZAP-10020",
                    "cwe": "CWE-1021",
                    "severity": "medium",
                    "alert_name": "Missing Anti-clickjacking Header",
                    "message": "[Medium] Missing Anti-clickjacking Header (CWE-1021)",
                    "verified": True,
                },
                "clickjacking",
                ("X-Frame-Options", "frame-ancestors"),
            ),
            (
                {
                    "rule_id": "ZAP-10040",
                    "cwe": "CWE-311",
                    "severity": "medium",
                    "alert_name": "Secure Pages Include Mixed Content",
                    "message": "[Medium] Secure Pages Include Mixed Content (CWE-311)",
                    "verified": True,
                },
                "mixed_content",
                ("HTTPS", "Strict-Transport-Security"),
            ),
            (
                {
                    "rule_id": "ZAP-90003",
                    "cwe": "CWE-345",
                    "severity": "medium",
                    "alert_name": "Sub Resource Integrity Attribute Missing",
                    "message": "[Medium] Sub Resource Integrity Attribute Missing (CWE-345)",
                    "verified": True,
                },
                "sri_integrity",
                ("integrity=", "crossorigin"),
            ),
            (
                {
                    "rule_id": "ZAP-10010",
                    "cwe": "CWE-1004",
                    "severity": "medium",
                    "alert_name": "Cookie No HttpOnly Flag",
                    "message": "[Medium] Cookie No HttpOnly Flag (CWE-1004)",
                    "verified": True,
                },
                "cookie_security",
                ("HttpOnly", "SameSite"),
            ),
            (
                {
                    "rule_id": "JS-INSECURE-CORS",
                    "cwe": "CWE-942",
                    "severity": "medium",
                    "message": "CORS wildcard Access-Control-Allow-Origin: *",
                    "verified": True,
                },
                "cors_misconfig",
                ("Access-Control-Allow-Origin",),
            ),
            (
                {
                    "rule_id": "CUSTOM-UNKNOWN-999",
                    "cwe": "CWE-9999",
                    "severity": "medium",
                    "message": "Unclassified generic application configuration notice",
                    "verified": True,
                },
                "misconfig",
                ("X-Content-Type-Options",),
            ),
        ]

        for finding, expected_category, expected_tokens in cases:
            result = engine.analyze_findings([finding], target="http://127.0.0.1:8080")
            assert result["analyzed_count"] == 1
            item = result["items"][0]
            assert item["category"] == expected_category, (
                f"{finding['rule_id']} mapped to {item['category']} instead of {expected_category}"
            )
            serialized = json.dumps(item, ensure_ascii=False)
            assert "Dockerfile" not in serialized
            assert "USER appuser" not in serialized
            for token in expected_tokens:
                assert token in serialized

    def test_actual_dockerfile_finding_still_maps_to_container_hardening(self) -> None:
        engine = ImpactRemediationEngine(security_guard=SecurityGuard(env_file=None))
        result = engine.analyze_findings(
            [
                {
                    "rule_id": "CFG-DOCKER-ROOT-USER",
                    "severity": "high",
                    "file": "Dockerfile",
                    "line": 5,
                    "message": "Dockerfile USER root kullanımı tespit edildi.",
                    "verified": True,
                }
            ],
            target="Dockerfile",
        )
        assert result["analyzed_count"] == 1
        item = result["items"][0]
        assert item["category"] == "container_hardening"
        assert "USER appuser" in item["remediation_plan"]["secure_code_example"]

    def test_reporting_agent_llm_timeout_fallback_renders_specific_web_remediations(
        self, tmp_path: Path
    ) -> None:
        audit_logger = AuditLogger(db_path=tmp_path / "audit.db")
        mock_llm = MagicMock()
        mock_llm.chat.side_effect = TimeoutError("Simulated LLM timeout")

        reporter = ReportingAgent(
            llm_client=mock_llm,
            audit_logger=audit_logger,
            use_llm=True,
        )
        res = reporter.execute(
            {
                "target": "http://127.0.0.1:8080",
                "task": "OWASP ZAP Report Analysis",
                "output_dir": str(tmp_path / "reports"),
                "findings": [
                    {
                        "rule_id": "ZAP-10202",
                        "cwe": "CWE-352",
                        "severity": "medium",
                        "file": "http://127.0.0.1:8080/form",
                        "line": 0,
                        "message": "Absence of Anti-CSRF Tokens (CWE-352)",
                        "verified": True,
                    },
                    {
                        "rule_id": "ZAP-10038",
                        "cwe": "CWE-693",
                        "severity": "medium",
                        "file": "http://127.0.0.1:8080/",
                        "line": 0,
                        "message": "Content Security Policy (CSP) Header Not Set (CWE-693)",
                        "verified": True,
                    },
                    {
                        "rule_id": "ZAP-10020",
                        "cwe": "CWE-1021",
                        "severity": "medium",
                        "file": "http://127.0.0.1:8080/",
                        "line": 0,
                        "message": "Missing Anti-clickjacking Header (CWE-1021)",
                        "verified": True,
                    },
                    {
                        "rule_id": "ZAP-90003",
                        "cwe": "CWE-345",
                        "severity": "medium",
                        "file": "http://127.0.0.1:8080/app.js",
                        "line": 0,
                        "message": "Sub Resource Integrity Attribute Missing (CWE-345)",
                        "verified": True,
                    },
                ],
            }
        )
        assert res.status == "SUCCESS"
        md = res.metadata["report_content"]
        assert "Dockerfile" not in md
        assert "USER appuser" not in md
        assert "Anti-CSRF" in md
        assert "Content-Security-Policy" in md
        assert "X-Frame-Options" in md
        assert "integrity=" in md
