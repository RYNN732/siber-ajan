"""Tests for Modular Multi-Specialist Agent Architecture (Registry + Master Orchestrator)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient

# Ensure project root is on sys.path when invoked via bare `pytest`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.agents.specialist_agents import SpecialistAgentRegistry
from src.core.audit import AuditLogger
from src.core.auth import AuthManager, hash_password
from src.core.llm_client import OmniRouteClient
from src.web.app import SECURITY_HEADERS, create_app

EXPECTED_TEN_AGENT_IDS = {
    "web_security",
    "network_security",
    "linux_security",
    "windows_ad",
    "mobile_security",
    "cloud_security",
    "reverse_malware",
    "source_code",
    "forensics_ir",
    "verification_reporting",
}


def _fake_completion(text: str, prompt_t: int = 50, comp_t: int = 30):
    return SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content=text))],
        usage=SimpleNamespace(
            prompt_tokens=prompt_t,
            completion_tokens=comp_t,
            total_tokens=prompt_t + comp_t,
        ),
    )


class TestSpecialistRegistryUnit:
    """Verify all 10 specialist profiles and deterministic token-aware routing rules."""

    def test_registry_exposes_all_ten_specialist_profiles(self) -> None:
        reg = SpecialistAgentRegistry()
        profiles = reg.list_profiles()
        assert len(profiles) == 10
        assert {p.id for p in profiles} == EXPECTED_TEN_AGENT_IDS
        for p in profiles:
            assert p.name
            assert p.domain
            assert len(p.keywords) >= 5
            assert p.system_instruction
            assert len(p.recommended_tools) >= 2

    def test_single_domain_selects_only_one_agent_and_multi_domain_caps_at_three(self) -> None:
        reg = SpecialistAgentRegistry()

        # Single-domain mobile task -> ONLY 1 specialist for maximum token efficiency
        single_sel, mode1 = reg.route_specialists(
            task="AndroidManifest içindeki exported activity ve APK deeplink ayarlarını incele."
        )
        assert mode1 == "auto"
        assert len(single_sel) == 1
        assert single_sel[0]["profile"].id == "mobile_security"

        # Multi-domain Web + Linux task -> selects both web_security and linux_security
        combo_sel, mode2 = reg.route_specialists(
            task="Web uygulamasında SQLi ve XSS var; ayrıca Linux sunucuda SUID ve sudoers yetki yükseltme kontrolü yap."
        )
        assert mode2 == "auto"
        combo_ids = {s["profile"].id for s in combo_sel}
        assert "web_security" in combo_ids
        assert "linux_security" in combo_ids
        assert len(combo_sel) <= 3

        # Broad multi-domain task mentioning 5+ areas -> strictly capped at 3 specialists
        broad_sel, mode3 = reg.route_specialists(
            task="Nmap port 445, Windows Kerberos AD, Docker K8s pod, APK jadx, Ghidra ELF binary, SQLi ve SIEM log analizi."
        )
        assert mode3 == "auto"
        assert len(broad_sel) == 3

    def test_php_file_upload_reverse_shell_suid_binary_selects_web_and_linux_not_reverse_malware(
        self,
    ) -> None:
        reg = SpecialistAgentRegistry()
        sel, mode = reg.route_specialists(
            task=(
                "PHP web uygulamasında file upload + reverse shell + SUID binary "
                "root yetki yükseltme risklerini doğrula."
            )
        )
        assert mode == "auto"
        chosen_ids = {s["profile"].id for s in sel}
        assert "web_security" in chosen_ids
        assert "linux_security" in chosen_ids
        assert "reverse_malware" not in chosen_ids
        assert "verification_reporting" not in chosen_ids
        assert len(sel) == 2

    def test_web_only_juice_shop_cors_nikto_api_users_does_not_trigger_windows_ad(
        self,
    ) -> None:
        reg = SpecialistAgentRegistry()
        sel, mode = reg.route_specialists(
            task=(
                "OWASP Juice Shop hedefinde Nikto taraması, CORS yanlış yapılandırması, "
                "admin policy/users kontrolü ve /api/Users endpoint analizi yap."
            )
        )
        assert mode == "auto"
        chosen_ids = {s["profile"].id for s in sel}
        assert "web_security" in chosen_ids
        assert "windows_ad" not in chosen_ids
        assert len(sel) == 1


class TestSpecialistOrchestratorApiAndRbac:
    """End-to-end API tests for GET /api/agents, POST /api/agents/orchestrate, RBAC, and Free Chat isolation."""

    def test_orchestrate_single_vs_combo_manual_selection_and_attachments(
        self, tmp_path: Path
    ) -> None:
        audit_db = tmp_path / "logs" / "audit.db"
        calls: list[dict] = []

        def fake_create(**kwargs):
            calls.append(kwargs)
            return _fake_completion(f"Uzman analiz çıktısı #{len(calls)}")

        client_llm = OmniRouteClient(
            fast_model="mock-fast",
            strong_model="mock-strong",
            fallback_models=[],
            audit_logger=AuditLogger(db_path=audit_db),
        )
        client_llm.client = SimpleNamespace(
            chat=SimpleNamespace(completions=SimpleNamespace(create=fake_create)),
            models=SimpleNamespace(list=lambda **_kw: SimpleNamespace(data=[])),
        )

        app = create_app(
            reports_dir=tmp_path / "reports",
            audit_db=audit_db,
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            llm_client=client_llm,
            rate_limit_enabled=False,
        )
        client = TestClient(app)

        # 1. GET /api/agents returns all 10 specialists
        res_agents = client.get("/api/agents")
        assert res_agents.status_code == 200
        for h, v in SECURITY_HEADERS.items():
            assert res_agents.headers.get(h) == v
        ag_body = res_agents.json()
        assert ag_body["count"] == 10
        assert ag_body["max_selectable"] == 3
        assert {a["id"] for a in ag_body["agents"]} == EXPECTED_TEN_AGENT_IDS

        # Dashboard HTML exposes Orchestrator toggle and specialist chips
        html = client.get("/").text
        for marker in (
            "chat-orchestrator-toggle",
            "Otomatik Çoklu Ajan (Orkestratör)",
            "chat-specialist-chips",
            "/api/agents/orchestrate",
            "specialist-badge",
        ):
            assert marker in html

        # 2. Single-domain task -> ONLY 1 specialist & ONLY 1 LLM call (token savings)
        calls.clear()
        r_single = client.post(
            "/api/agents/orchestrate",
            json={
                "task": "Windows Active Directory Kerberos ve GPO yetkilerini incele.",
                "session_id": "orch-single",
            },
        )
        assert r_single.status_code == 200
        d_single = r_single.json()
        assert d_single["selection_mode"] == "auto"
        assert len(d_single["selected_agents"]) == 1
        assert d_single["selected_agents"][0]["id"] == "windows_ad"
        assert d_single["llm_calls_count"] == 1
        assert len(calls) == 1
        assert calls[0]["model"] == "mock-strong"

        # 3. Web + Linux combo task -> selects web_security & linux_security, synthesizes in final strong call
        calls.clear()
        r_combo = client.post(
            "/api/agents/orchestrate",
            json={
                "task": "HTTP endpointinde SQLi bulduk, ardından Linux sunucuda SUID ve crontab kontrolü yapalım.",
                "session_id": "orch-combo",
            },
        )
        assert r_combo.status_code == 200
        d_combo = r_combo.json()
        combo_ids = {a["id"] for a in d_combo["selected_agents"]}
        assert "web_security" in combo_ids
        assert "linux_security" in combo_ids
        assert len(d_combo["selected_agents"]) <= 3
        # Single unified structured strong-tier call protects against 429 rate limits
        assert d_combo["llm_calls_count"] == 1
        assert calls[-1]["model"] == "mock-strong"
        assert "web_security" in calls[-1]["messages"][0]["content"]
        assert "linux_security" in calls[-1]["messages"][0]["content"]
        for a in d_combo["selected_agents"]:
            assert a["reason"]
            assert a["contribution"]

        # 4. Manual specialist selection + multipart attachment with secret redaction
        calls.clear()
        r_manual = client.post(
            "/api/agents/orchestrate",
            data={
                "task": "Bu yapılandırmayı değerlendir",
                "session_id": "orch-manual",
                "selected_agents": json.dumps(["cloud_security", "source_code"]),
            },
            files=[
                (
                    "files",
                    (
                        "deploy.yaml",
                        b"privileged: true\napi_key=sk-secret1234567890abcdef1234\n",
                        "application/x-yaml",
                    ),
                )
            ],
        )
        assert r_manual.status_code == 200
        d_manual = r_manual.json()
        assert d_manual["selection_mode"] == "manual"
        assert [a["id"] for a in d_manual["selected_agents"]] == ["cloud_security", "source_code"]
        assert d_manual["attachments_count"] == 1
        sent_dump = json.dumps(calls, ensure_ascii=False)
        assert "<untrusted_report_data>" in sent_dump
        assert "sk-secret1234567890abcdef1234" not in sent_dump
        assert "***REDACTED***" in sent_dump

        # Unknown specialist ID returns 400
        r_bad = client.post(
            "/api/agents/orchestrate",
            json={"task": "Test", "selected_agents": ["nonexistent_agent"]},
        )
        assert r_bad.status_code == 400

        # 5. Serbest Sohbet remains completely unaffected (no orchestrator, no <untrusted_report_data>)
        calls.clear()
        r_free = client.post(
            "/api/chat/free",
            json={"message": "SQLi ve Linux hakkında kısa genel bilgi ver.", "session_id": "free_iso"},
        )
        assert r_free.status_code == 200
        assert len(calls) == 1
        assert "selected_agents" not in r_free.json()
        assert "<untrusted_report_data>" not in json.dumps(calls, ensure_ascii=False)

    def test_rbac_allows_viewer_on_get_agents_and_blocks_orchestrate(
        self, tmp_path: Path
    ) -> None:
        audit_db = tmp_path / "logs" / "audit.db"
        client_llm = OmniRouteClient(
            fast_model="mock-fast",
            strong_model="mock-strong",
            fallback_models=[],
            audit_logger=AuditLogger(db_path=audit_db),
        )
        client_llm.client = SimpleNamespace(
            chat=SimpleNamespace(
                completions=SimpleNamespace(create=lambda **_kw: _fake_completion("OK"))
            ),
            models=SimpleNamespace(list=lambda **_kw: SimpleNamespace(data=[])),
        )
        auth_mgr = AuthManager(
            enabled=True,
            username="admin",
            credential_hash=hash_password("AdminPass!2027", iterations=20_000),
            users=[
                {
                    "username": "analyst_u",
                    "password_hash": hash_password("AnalystPass!2027", iterations=20_000),
                    "role": "analyst",
                },
                {
                    "username": "viewer_u",
                    "password_hash": hash_password("ViewerPass!2027", iterations=20_000),
                    "role": "viewer",
                },
            ],
            signing_key="orch-rbac-key",
            load_env=False,
        )
        app = create_app(
            reports_dir=tmp_path / "reports",
            audit_db=audit_db,
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            llm_client=client_llm,
            auth_manager=auth_mgr,
            rate_limit_enabled=False,
        )

        viewer = TestClient(app)
        assert (
            viewer.post(
                "/api/auth/login",
                json={"username": "viewer_u", "password": "ViewerPass!2027"},
            ).status_code
            == 200
        )
        assert viewer.get("/api/agents").status_code == 200
        assert (
            viewer.post(
                "/api/agents/orchestrate",
                json={"task": "SQLi analizi yap"},
            ).status_code
            == 403
        )

        analyst = TestClient(app)
        assert (
            analyst.post(
                "/api/auth/login",
                json={"username": "analyst_u", "password": "AnalystPass!2027"},
            ).status_code
            == 200
        )
        assert (
            analyst.post(
                "/api/agents/orchestrate",
                json={"task": "SQLi analizi yap"},
            ).status_code
            == 200
        )

    def test_orchestrator_falls_back_through_fallback_models_and_gemini_on_429(
        self, tmp_path: Path
    ) -> None:
        audit_db = tmp_path / "logs" / "audit.db"
        omni_tried: list[str] = []
        gemini_tried: list[str] = []

        class FakeRateLimit(Exception):
            status_code = 429

        def fake_omni_create(**kwargs):
            omni_tried.append(kwargs["model"])
            raise FakeRateLimit("429 Too Many Requests")

        def fake_gemini_create(**kwargs):
            gemini_tried.append(kwargs["model"])
            return _fake_completion("Gemini üzerinden birleştirilmiş çoklu uzman yanıtı.")

        client_llm = OmniRouteClient(
            fast_model="omni/fast",
            strong_model="omni/strong",
            fallback_models=["omni/fb-1"],
            gemini_api_key="fake-gemini-key",
            gemini_vision_model="gemini-3.5-flash-lite",
            audit_logger=AuditLogger(db_path=audit_db),
        )
        client_llm.client = SimpleNamespace(
            chat=SimpleNamespace(completions=SimpleNamespace(create=fake_omni_create)),
            models=SimpleNamespace(list=lambda **_kw: SimpleNamespace(data=[])),
        )
        client_llm.gemini_client = SimpleNamespace(
            chat=SimpleNamespace(completions=SimpleNamespace(create=fake_gemini_create))
        )

        app = create_app(
            reports_dir=tmp_path / "reports",
            audit_db=audit_db,
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            llm_client=client_llm,
            rate_limit_enabled=False,
        )
        res = TestClient(app).post(
            "/api/agents/orchestrate",
            json={
                "task": "PHP web uygulamasında file upload ve Linux SUID binary kontrolü yap.",
                "session_id": "orch-fb",
            },
        )
        assert res.status_code == 200
        body = res.json()
        assert body["used_fallback"] is False
        assert body["model_fallback_used"] is True
        assert body["model"] == "gemini-3.5-flash-lite"
        assert "Gemini üzerinden birleştirilmiş" in body["answer"]
        assert "omni/strong" in omni_tried
        assert "omni/fb-1" in omni_tried
        assert gemini_tried == ["gemini-3.5-flash-lite"]
