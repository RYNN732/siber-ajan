"""Tests for v3.1 Real-Time Progress Tracking (SSE + Polling + Sync /api/analyze compatibility)."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

# Ensure project root is on sys.path when invoked via bare `pytest`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.core.audit import AuditLogger
from src.core.auth import AuthManager, hash_password
from src.core.llm_client import OmniRouteClient
from src.core.progress_tracker import AnalysisProgressTracker
from src.web.app import SECURITY_HEADERS, create_app

SAMPLE_ZAP_JSON = json.dumps(
    {
        "@version": "2.15.0",
        "site": [
            {
                "@name": "http://127.0.0.1:8080",
                "alerts": [
                    {
                        "pluginid": "40018",
                        "alertRef": "40018",
                        "alert": "SQL Injection",
                        "riskcode": "3",
                        "riskdesc": "High (Medium)",
                        "cweid": "89",
                        "desc": "<p>SQL injection possible on artist parameter.</p>",
                        "solution": "<p>Use parameterized queries.</p>",
                        "instances": [
                            {"uri": "http://127.0.0.1:8080/artists.php?artist=1", "method": "GET"}
                        ],
                    },
                    {
                        "pluginid": "10202",
                        "alertRef": "10202",
                        "alert": "Absence of Anti-CSRF Tokens",
                        "riskcode": "2",
                        "riskdesc": "Medium (Low)",
                        "cweid": "352",
                        "desc": "<p>No Anti-CSRF tokens found in form.</p>",
                        "solution": "<p>Add synchronizer CSRF tokens and SameSite cookies.</p>",
                        "instances": [
                            {"uri": "http://127.0.0.1:8080/profile", "method": "POST"}
                        ],
                    },
                ],
            }
        ],
    }
)

XXE_MALICIOUS_XML = """<?xml version="1.0"?>
<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<nmaprun><host><address addr="&xxe;"/></host></nmaprun>
"""


def _mock_llm_client(audit_db: Path) -> OmniRouteClient:
    def fake_create(**_kwargs):
        return SimpleNamespace(
            choices=[
                SimpleNamespace(
                    message=SimpleNamespace(
                        content="Test LLM değerlendirme özeti: SQLi öncelikli olarak kapatılmalıdır."
                    )
                )
            ],
            usage=SimpleNamespace(prompt_tokens=60, completion_tokens=25, total_tokens=85),
        )

    client = OmniRouteClient(
        fast_model="mock-fast",
        strong_model="mock-strong",
        fallback_models=[],
        audit_logger=AuditLogger(db_path=audit_db),
    )
    client.client = SimpleNamespace(
        chat=SimpleNamespace(completions=SimpleNamespace(create=fake_create))
    )
    return client


def _parse_sse_events(raw_body: str) -> list[tuple[str, dict]]:
    events: list[tuple[str, dict]] = []
    for block in raw_body.strip().split("\n\n"):
        if not block.strip():
            continue
        event_name = "message"
        data_lines: list[str] = []
        for line in block.splitlines():
            if line.startswith("event:"):
                event_name = line.split(":", 1)[1].strip()
            elif line.startswith("data:"):
                data_lines.append(line.split(":", 1)[1].strip())
        if data_lines:
            events.append((event_name, json.loads("\n".join(data_lines))))
    return events


class TestAnalysisProgressTrackerUnit:
    """Direct unit tests for thread-safe stage updates and SSE event iteration."""

    def test_stage_transitions_and_completion(self) -> None:
        tracker = AnalysisProgressTracker(max_workers=1)
        initial = tracker.create_job(filename="scan.json")
        job_id = initial["job_id"]
        assert initial["status"] == "queued"
        assert initial["percent"] == 0
        assert initial["total_stages"] == 5

        s1 = tracker.update_stage(
            job_id,
            stage_index=1,
            stage_name="Dosya & XXE/Güvenlik Doğrulama",
            percent=15,
            message="Güvenlik kontrolü yapılıyor...",
        )
        assert s1 is not None
        assert s1["status"] == "running"
        assert s1["percent"] == 15
        assert s1["stage_index"] == 1

        done = tracker.complete_job(
            job_id,
            result={"status": "SUCCESS", "verified_count": 2},
            message="Tamamlandı.",
        )
        assert done is not None
        assert done["status"] == "completed"
        assert done["percent"] == 100
        assert done["result"]["verified_count"] == 2
        assert len(done["history"]) == 3

        streamed = list(tracker.iter_updates(job_id))
        assert len(streamed) == 1
        assert streamed[0][0] == "done"
        assert streamed[0][1]["percent"] == 100


class TestLiveAnalysisProgressEndpoints:
    """End-to-end tests for /api/analyze (sync), /api/analyze/start, /status, /stream (SSE), and UI."""

    def test_sync_analyze_and_async_sse_plus_polling_full_lifecycle(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("ALLOWED_TARGETS", "127.0.0.1,10.0.2.0/24,192.168.56.0/24")
        audit_db = tmp_path / "logs" / "audit.db"
        app = create_app(
            reports_dir=tmp_path / "reports",
            audit_db=audit_db,
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            llm_client=_mock_llm_client(audit_db),
            rate_limit_enabled=False,
        )
        client = TestClient(app)

        # 1. Dashboard UI includes live progress bar, timer, stage chips, and Quality Gate slot
        home = client.get("/")
        assert home.status_code == 200
        for marker in (
            "import-progress-card",
            "import-progress-bar",
            "import-progress-timer",
            "imp-quality-gate",
            "/api/analyze/start",
            "/api/analyze/stream/",
            "/api/analyze/status/",
        ):
            assert marker in home.text

        # 2. Backward-compatible synchronous POST /api/analyze still works cleanly
        sync_res = client.post(
            "/api/analyze",
            json={
                "filename": "zap_sync.json",
                "content": SAMPLE_ZAP_JSON,
                "target_scope": "127.0.0.1",
            },
        )
        assert sync_res.status_code == 200
        sync_data = sync_res.json()
        assert sync_data["status"] == "SUCCESS"
        assert sync_data["verified_count"] == 2
        assert sync_data["quality_gate"]["status"] == "FAIL"  # 1 High > default max 0
        assert sync_data["report_filename"]

        # 3. Async POST /api/analyze/start returns 202 with job_id + URLs
        start_res = client.post(
            "/api/analyze/start",
            json={
                "filename": "zap_live.json",
                "content": SAMPLE_ZAP_JSON,
                "target_scope": "127.0.0.1",
            },
        )
        assert start_res.status_code == 202
        start_data = start_res.json()
        job_id = start_data["job_id"]
        assert job_id.startswith("anl-")
        assert start_data["status_url"] == f"/api/analyze/status/{job_id}"
        assert start_data["stream_url"] == f"/api/analyze/stream/{job_id}"

        # 4. SSE GET /api/analyze/stream/{job_id} streams progress and finishes with event: done
        stream_res = client.get(f"/api/analyze/stream/{job_id}")
        assert stream_res.status_code == 200
        assert "text/event-stream" in stream_res.headers.get("content-type", "")
        for h, v in SECURITY_HEADERS.items():
            assert stream_res.headers.get(h) == v

        sse_events = _parse_sse_events(stream_res.text)
        assert len(sse_events) >= 1
        final_event_name, final_payload = sse_events[-1]
        assert final_event_name == "done"
        assert final_payload["status"] == "completed"
        assert final_payload["percent"] == 100
        assert final_payload["result"]["verified_count"] == 2
        assert final_payload["result"]["quality_gate"]["status"] == "FAIL"

        # Verify all 5 pipeline stages were recorded in history
        stage_indices = {entry["stage_index"] for entry in final_payload["history"]}
        assert {1, 2, 3, 4, 5}.issubset(stage_indices)

        # 5. Polling GET /api/analyze/status/{job_id} returns completed state + elapsed_seconds
        poll_res = client.get(f"/api/analyze/status/{job_id}")
        assert poll_res.status_code == 200
        poll_data = poll_res.json()
        assert poll_data["status"] == "completed"
        assert poll_data["percent"] == 100
        assert isinstance(poll_data["elapsed_seconds"], float)
        assert poll_data["result"]["filename"] == "zap_live.json"

        # 6. Unknown job_id returns 404 on both status and stream endpoints
        assert client.get("/api/analyze/status/anl-doesnotexist").status_code == 404
        assert client.get("/api/analyze/stream/anl-doesnotexist").status_code == 404

    def test_xxe_payload_fails_tracked_job_cleanly_with_sse_error_event(
        self, tmp_path: Path
    ) -> None:
        audit_db = tmp_path / "logs" / "audit.db"
        app = create_app(
            reports_dir=tmp_path / "reports",
            audit_db=audit_db,
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            llm_client=_mock_llm_client(audit_db),
            rate_limit_enabled=False,
        )
        client = TestClient(app)

        start_res = client.post(
            "/api/analyze/start",
            json={"filename": "evil_xxe.xml", "content": XXE_MALICIOUS_XML},
        )
        assert start_res.status_code == 202
        job_id = start_res.json()["job_id"]

        stream_res = client.get(f"/api/analyze/stream/{job_id}")
        assert stream_res.status_code == 200
        sse_events = _parse_sse_events(stream_res.text)
        assert sse_events[-1][0] == "error"
        err_payload = sse_events[-1][1]
        assert err_payload["status"] == "failed"
        assert "XXE" in err_payload["error"] or "ENTITY" in err_payload["error"]
        assert "Traceback" not in err_payload["error"]

        # Wait briefly and confirm status endpoint reflects failure cleanly
        time.sleep(0.05)
        st = client.get(f"/api/analyze/status/{job_id}").json()
        assert st["status"] == "failed"
        assert st["http_status"] == 400

    def test_rbac_blocks_viewer_from_starting_analysis_but_allows_status_read(
        self, tmp_path: Path
    ) -> None:
        audit_db = tmp_path / "logs" / "audit.db"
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
            signing_key="progress-rbac-key",
            load_env=False,
        )
        app = create_app(
            reports_dir=tmp_path / "reports",
            audit_db=audit_db,
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            llm_client=_mock_llm_client(audit_db),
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
        # Viewer cannot start analysis
        assert (
            viewer.post(
                "/api/analyze/start",
                json={"filename": "zap.json", "content": SAMPLE_ZAP_JSON},
            ).status_code
            == 403
        )
        assert (
            viewer.post(
                "/api/analyze",
                json={"filename": "zap.json", "content": SAMPLE_ZAP_JSON},
            ).status_code
            == 403
        )

        # Analyst starts job; viewer can read its status
        analyst = TestClient(app)
        assert (
            analyst.post(
                "/api/auth/login",
                json={"username": "analyst_u", "password": "AnalystPass!2027"},
            ).status_code
            == 200
        )
        res = analyst.post(
            "/api/analyze/start",
            json={"filename": "zap.json", "content": SAMPLE_ZAP_JSON},
        )
        assert res.status_code == 202
        job_id = res.json()["job_id"]

        assert viewer.get(f"/api/analyze/status/{job_id}").status_code == 200
