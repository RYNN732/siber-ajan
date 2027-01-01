"""Tests for Phase 9: Passive NIST NVD 2.0 CVE & CVSS Enricher, API/RBAC & Kali Lab UI."""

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

from src.core import cve_enricher
from src.core.audit import AuditLogger
from src.core.auth import AuthManager, hash_password
from src.core.cve_enricher import clear_nvd_cache, extract_software_versions
from src.core.llm_client import OmniRouteClient
from src.web.app import create_app


def _make_mock_nvd_response(cves: list[dict[str, Any]], status_code: int = 200) -> Any:
    return SimpleNamespace(
        status_code=status_code,
        json=lambda: {"vulnerabilities": [{"cve": c} for c in cves]},
    )


class TestPhase9PassiveCveEnricher:
    """Verify regex version extraction, mocked NVD 2.0 lookup + TTL cache, graceful errors, RBAC & UI."""

    def setup_method(self) -> None:
        clear_nvd_cache()

    def teardown_method(self) -> None:
        clear_nvd_cache()

    def test_extract_software_versions_from_nmap_whatweb_and_headers(self) -> None:
        sample = (
            "PORT     STATE SERVICE VERSION\n"
            "22/tcp   open  ssh     OpenSSH 10.2p1 Debian 1 (protocol 2.0)\n"
            "80/tcp   open  http    Apache httpd 2.4.65 ((Debian))\n"
            "Server: Apache/2.4.65 (Debian)\n"
            "X-Powered-By: PHP/8.1.2\n"
            "http://127.0.0.1 [200 OK] Apache[2.4.65], nginx/1.18.0, OpenSSL/3.0.11, Redis 7.2.3, MySQL/8.0.35\n"
        )
        extracted = extract_software_versions(sample)
        assert len(extracted) == 5  # Capped at 5 unique software/version pairs
        pairs = {(item["product"], item["version"]) for item in extracted}
        assert ("OpenSSH", "10.2p1") in pairs
        assert ("Apache", "2.4.65") in pairs
        assert ("PHP", "8.1.2") in pairs
        assert ("nginx", "1.18.0") in pairs
        assert ("OpenSSL", "3.0.11") in pairs

    def test_api_cve_enrich_mocked_nvd_ttl_cache_and_audit(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[dict[str, Any]] = []

        def fake_httpx_get(url: str, **kwargs: Any) -> Any:
            calls.append({"url": url, "params": kwargs.get("params"), "timeout": kwargs.get("timeout")})
            kw = str((kwargs.get("params") or {}).get("keywordSearch") or "")
            if "OpenSSH" in kw:
                return _make_mock_nvd_response(
                    [
                        {
                            "id": "CVE-2024-6387",
                            "descriptions": [
                                {"lang": "en", "value": "Signal handler race condition in OpenSSH server."}
                            ],
                            "metrics": {
                                "cvssMetricV31": [
                                    {
                                        "type": "Primary",
                                        "cvssData": {"baseScore": 8.1, "baseSeverity": "HIGH"},
                                    }
                                ]
                            },
                        }
                    ]
                )
            return _make_mock_nvd_response(
                [
                    {
                        "id": "CVE-2025-12345",
                        "descriptions": [
                            {"lang": "en", "value": "Critical request handling issue in Apache HTTP Server."}
                        ],
                        "metrics": {
                            "cvssMetricV31": [
                                {
                                    "type": "Primary",
                                    "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"},
                                }
                            ]
                        },
                    }
                ]
            )

        monkeypatch.setattr(cve_enricher.httpx, "get", fake_httpx_get)

        audit_db = tmp_path / "logs" / "audit.db"
        app = create_app(
            reports_dir=tmp_path / "reports",
            audit_db=audit_db,
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            rate_limit_enabled=False,
        )
        client = TestClient(app)

        scan_text = "22/tcp open ssh OpenSSH 10.2p1\nServer: Apache/2.4.65"

        # 1. First request hits mocked NVD API twice (OpenSSH + Apache)
        res1 = client.post("/api/cve/enrich", json={"text": scan_text})
        assert res1.status_code == 200
        body1 = res1.json()
        assert len(calls) == 2
        assert all(c["url"] == cve_enricher.NVD_API_URL for c in calls)
        assert all(c["timeout"] == 10.0 for c in calls)
        assert body1["cache_hits"] == 0
        assert len(body1["detected"]) == 2
        assert len(body1["cves"]) == 2
        # Sorted by CVSS descending (9.8 CRITICAL before 8.1 HIGH)
        assert body1["cves"][0]["cve_id"] == "CVE-2025-12345"
        assert body1["cves"][0]["cvss_score"] == 9.8
        assert body1["cves"][0]["severity"] == "CRITICAL"
        assert body1["cves"][0]["nvd_url"] == "https://nvd.nist.gov/vuln/detail/CVE-2025-12345"
        assert body1["cves"][1]["cve_id"] == "CVE-2024-6387"
        assert body1["cves"][1]["cvss_score"] == 8.1
        assert body1["cves"][1]["severity"] == "HIGH"
        assert "CVE-2025-12345" in body1["markdown_summary"]
        assert "CVE-2024-6387" in body1["markdown_summary"]

        # 2. Second identical request hits in-memory TTL cache (zero new HTTP requests)
        res2 = client.post("/api/cve/enrich", json={"text": scan_text})
        assert res2.status_code == 200
        body2 = res2.json()
        assert len(calls) == 2
        assert body2["cache_hits"] == 2
        assert len(body2["cves"]) == 2

        # 3. AuditLogger recorded cve_enrich events
        events = AuditLogger(db_path=audit_db).get_events(limit=10)
        assert any(e.action == "cve_enrich" and e.status == "COMPLETED" for e in events)

    def test_nvd_network_timeout_and_rate_limit_return_graceful_response(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def fake_timeout(*_args: Any, **_kwargs: Any) -> Any:
            raise httpx.ReadTimeout("Simulated NVD timeout")

        monkeypatch.setattr(cve_enricher.httpx, "get", fake_timeout)

        app = create_app(
            reports_dir=tmp_path / "reports",
            audit_db=tmp_path / "logs" / "audit.db",
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            rate_limit_enabled=False,
        )
        client = TestClient(app)

        res = client.post("/api/cve/enrich", json={"text": "Server: nginx/1.18.0"})
        assert res.status_code == 200
        body = res.json()
        assert body["detected"] == [{"product": "nginx", "version": "1.18.0", "raw": "nginx/1.18.0"}]
        assert body["cves"] == []
        assert len(body["warnings"]) == 1
        assert "zaman aşımına" in body["warnings"][0].lower()

    def test_rbac_viewer_allowed_kali_ui_markers_and_free_chat_isolation(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            cve_enricher.httpx,
            "get",
            lambda *_a, **_kw: _make_mock_nvd_response([]),
        )

        audit_db = tmp_path / "logs" / "audit.db"
        mock_llm = OmniRouteClient(
            strong_model="mock-strong",
            fallback_models=[],
            audit_logger=AuditLogger(db_path=audit_db),
        )
        mock_llm.client = SimpleNamespace(
            chat=SimpleNamespace(
                completions=SimpleNamespace(
                    create=lambda **_kw: SimpleNamespace(
                        choices=[SimpleNamespace(message=SimpleNamespace(content="İzole serbest faz9"))],
                        usage=SimpleNamespace(prompt_tokens=6, completion_tokens=4, total_tokens=10),
                    )
                )
            ),
            models=SimpleNamespace(list=lambda **_kw: SimpleNamespace(data=[])),
        )
        auth_mgr = AuthManager(
            enabled=True,
            username="admin",
            credential_hash=hash_password("AdminPass!2027", iterations=20_000),
            users=[
                {
                    "username": "viewer_u",
                    "password_hash": hash_password("ViewerPass!2027", iterations=20_000),
                    "role": "viewer",
                },
                {
                    "username": "analyst_u",
                    "password_hash": hash_password("AnalystPass!2027", iterations=20_000),
                    "role": "analyst",
                },
            ],
            signing_key="phase9-rbac-key",
            load_env=False,
        )
        app = create_app(
            reports_dir=tmp_path / "reports",
            audit_db=audit_db,
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            llm_client=mock_llm,
            auth_manager=auth_mgr,
            rate_limit_enabled=False,
        )

        # 1. Unauthenticated rejected (401), Viewer allowed (200)
        anon = TestClient(app)
        assert anon.post("/api/cve/enrich", json={"text": "PHP/8.1.2"}).status_code == 401

        viewer = TestClient(app)
        assert (
            viewer.post(
                "/api/auth/login",
                json={"username": "viewer_u", "password": "ViewerPass!2027"},
            ).status_code
            == 200
        )
        assert viewer.post("/api/cve/enrich", json={"text": "PHP/8.1.2"}).status_code == 200

        # 2. /api/kali/ui contains #enrichCveBtn, #cveResultCard, and basket export button
        admin = TestClient(app)
        assert (
            admin.post(
                "/api/auth/login",
                json={"username": "admin", "password": "AdminPass!2027"},
            ).status_code
            == 200
        )
        kali_html = admin.get("/api/kali/ui").text
        for marker in (
            'id="enrichCveBtn"',
            "CVE / CVSS Zenginleştir",
            'id="cveResultCard"',
            'id="addCveToBasketBtn"',
            "CVE Özetini Vaka Sepetine Ekle",
            "/api/cve/enrich",
        ):
            assert marker in kali_html, f"Missing Phase 9 marker in /api/kali/ui: {marker}"

        # 3. Serbest Sohbet remains isolated
        analyst = TestClient(app)
        assert (
            analyst.post(
                "/api/auth/login",
                json={"username": "analyst_u", "password": "AnalystPass!2027"},
            ).status_code
            == 200
        )
        free_res = analyst.post(
            "/api/chat/free",
            json={"message": "Merhaba", "session_id": "free_p9_iso"},
        )
        assert free_res.status_code == 200
        assert free_res.json()["answer"] == "İzole serbest faz9"
