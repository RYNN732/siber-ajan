"""Tests for POST /api/lab/kali/full-scan (4-layer local lab analysis + multi-agent pipeline + Kali UI)."""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient

# Ensure project root is on sys.path when invoked via bare `pytest`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.core.audit import AuditLogger
from src.core.auth import AuthManager, hash_password
from src.core.llm_client import OmniRouteClient
from src.web import kali_orchestrator
from src.web.app import create_app


class TestKali4LayerFullScan:
    """Verify /api/lab/kali/full-scan validation, orchestration, report persistence, RBAC & UI."""

    def test_full_scan_pipes_4_layers_into_verification_advisor_reporting_and_saves_report(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _fake_4_layer_scan(target: str, profile: str = "fast") -> dict[str, Any]:
            assert target == "http://127.0.0.1:8000"
            assert profile == "deep"
            return {
                "target": "http://127.0.0.1:8000",
                "host": "127.0.0.1",
                "profile": "deep",
                "started_at": "2027-01-02 11:50:00",
                "finished_at": "2027-01-02 11:51:10",
                "layers": {
                    "layer_1_nmap": {
                        "tool": "nmap",
                        "command": "nmap -sV -sC -T4 127.0.0.1",
                        "ok": True,
                        "stdout": "PORT STATE SERVICE VERSION\n8000/tcp open http uvicorn\n22/tcp open ssh OpenSSH 9.6p1",
                        "stderr": "",
                        "returncode": 0,
                    },
                    "layer_2_whatweb": {
                        "tool": "whatweb",
                        "command": "whatweb --color=never http://127.0.0.1:8000",
                        "ok": True,
                        "stdout": "http://127.0.0.1:8000 [200 OK] Python, Uvicorn",
                        "stderr": "",
                        "returncode": 0,
                    },
                    "layer_3_nuclei": {
                        "tool": "nuclei",
                        "command": "nuclei -u http://127.0.0.1:8000 -severity critical,high,medium,low -silent -nc",
                        "ok": True,
                        "stdout": "[missing-csp] [http] [medium] http://127.0.0.1:8000",
                        "stderr": "",
                        "returncode": 0,
                        "findings": ["[missing-csp] [http] [medium] http://127.0.0.1:8000"],
                    },
                    "layer_4_zap": {
                        "tool": "owasp_zap",
                        "ok": True,
                        "alert_count": 1,
                        "alerts": [
                            {
                                "pluginId": "10038",
                                "alert": "Content Security Policy (CSP) Header Not Set",
                                "risk": "Medium",
                                "cweid": "693",
                                "url": "http://127.0.0.1:8000/",
                                "description": "CSP header missing on local lab endpoint.",
                                "solution": "Add a strict Content-Security-Policy header.",
                            }
                        ],
                    },
                },
            }

        monkeypatch.setattr(kali_orchestrator, "run_4_layer_scan", _fake_4_layer_scan)

        audit_db = tmp_path / "logs" / "audit.db"
        reports_dir = tmp_path / "reports"
        mock_llm = OmniRouteClient(
            strong_model="mock-strong",
            fast_model="mock-fast",
            fallback_models=[],
            audit_logger=AuditLogger(db_path=audit_db),
        )
        mock_llm.client = SimpleNamespace(
            chat=SimpleNamespace(
                completions=SimpleNamespace(
                    create=lambda **_kw: SimpleNamespace(
                        choices=[
                            SimpleNamespace(
                                message=SimpleNamespace(
                                    content="Öncelikli doğrulama ve CSP/SSH sertleştirme özeti."
                                )
                            )
                        ],
                        usage=SimpleNamespace(prompt_tokens=20, completion_tokens=15, total_tokens=35),
                    )
                )
            ),
            models=SimpleNamespace(list=lambda **_kw: SimpleNamespace(data=[])),
        )

        app = create_app(
            reports_dir=reports_dir,
            audit_db=audit_db,
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            llm_client=mock_llm,
            rate_limit_enabled=False,
        )
        client = TestClient(app)

        res = client.post(
            "/api/lab/kali/full-scan",
            json={"target": "http://127.0.0.1:8000", "profile": "deep"},
        )
        assert res.status_code == 200
        body = res.json()
        assert body["status"] == "SUCCESS"
        assert body["profile"] == "deep"
        assert body["findings_count"] >= 4
        assert body["verified_count"] >= 1
        assert set(body["layers_summary"].keys()) == {
            "layer_1_nmap",
            "layer_2_whatweb",
            "layer_3_nuclei",
            "layer_4_zap",
        }
        assert body["report_filename"] is not None
        assert (reports_dir / body["report_filename"]).is_file()
        assert body["report_download_url"] == f"/api/reports/{body['report_filename']}/download"
        assert body["report_pdf_url"] == f"/api/reports/{body['report_filename']}/pdf"

        events = AuditLogger(db_path=audit_db).get_events(limit=20)
        assert any(e.action == "kali_full_scan" and e.status == "COMPLETED" for e in events)

    def test_full_scan_rejects_public_target_shell_injection_enforces_rbac_and_renders_ui(
        self, tmp_path: Path
    ) -> None:
        auth_mgr = AuthManager(
            enabled=True,
            username="admin",
            credential_hash=hash_password("AdminPass!2027", iterations=20_000),
            users=[
                {
                    "username": "viewer_u",
                    "password_hash": hash_password("ViewerPass!2027", iterations=20_000),
                    "role": "viewer",
                }
            ],
            signing_key="kali-4layer-rbac-key",
            load_env=False,
        )
        app = create_app(
            reports_dir=tmp_path / "reports",
            audit_db=tmp_path / "logs" / "audit.db",
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            auth_manager=auth_mgr,
            rate_limit_enabled=False,
        )

        # 1. Viewer blocked (403)
        viewer = TestClient(app)
        assert (
            viewer.post(
                "/api/auth/login",
                json={"username": "viewer_u", "password": "ViewerPass!2027"},
            ).status_code
            == 200
        )
        assert (
            viewer.post(
                "/api/lab/kali/full-scan",
                json={"target": "http://127.0.0.1:8000", "profile": "fast"},
            ).status_code
            == 403
        )

        # 2. Admin: public IP and shell metacharacters rejected with HTTP 400
        admin = TestClient(app)
        assert (
            admin.post(
                "/api/auth/login",
                json={"username": "admin", "password": "AdminPass!2027"},
            ).status_code
            == 200
        )
        pub_res = admin.post(
            "/api/lab/kali/full-scan",
            json={"target": "8.8.8.8", "profile": "fast"},
        )
        assert pub_res.status_code == 400
        assert "yerel/lab" in pub_res.json()["detail"].lower()

        inj_res = admin.post(
            "/api/lab/kali/full-scan",
            json={"target": "http://127.0.0.1:8000/;id", "profile": "fast"},
        )
        assert inj_res.status_code == 400

        # 3. /api/kali/ui includes 4-layer local lab section, status pills, and start button
        kali_html = admin.get("/api/kali/ui").text
        for marker in (
            'id="fourLayerScanCard"',
            "4 Katmanlı Yerel Lab Analizi",
            'id="fullScanTargetInput"',
            'id="fullScanProfileSelect"',
            'id="startFullScanBtn"',
            "4 Katmanlı Analizi Başlat",
            'id="layerStatus1"',
            'id="layerStatus2"',
            'id="layerStatus3"',
            'id="layerStatus4"',
            "/api/lab/kali/full-scan",
        ):
            assert marker in kali_html, f"Missing 4-layer UI marker in /api/kali/ui: {marker}"
