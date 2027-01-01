"""Tests for free Flux image generation in Free Chat via Pollinations (POST /api/chat/image)."""

from __future__ import annotations

import base64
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

from src.core.audit import AuditLogger
from src.web.app import create_app


class TestFreeChatImageGeneration:
    """Verify POST /api/chat/image mocked success, empty prompt 400, timeout 504, and UI controls."""

    def test_generate_image_mocked_success_returns_base64_data_url(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake_png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRfake_flux_image_bytes"
        captured: dict[str, Any] = {}

        def _fake_httpx_get(url: str, **kwargs: Any) -> Any:
            captured["url"] = url
            captured.update(kwargs)
            return SimpleNamespace(
                status_code=200,
                content=fake_png,
                headers={"content-type": "image/png; charset=binary"},
            )

        monkeypatch.setattr(httpx, "get", _fake_httpx_get)

        audit_db = tmp_path / "logs" / "audit.db"
        app = create_app(
            reports_dir=tmp_path / "reports",
            audit_db=audit_db,
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            rate_limit_enabled=False,
        )
        client = TestClient(app)

        res = client.post(
            "/api/chat/image",
            json={
                "prompt": "cyberpunk neon city skyline at night",
                "aspect_ratio": "16:9",
                "model": "flux",
            },
        )
        assert res.status_code == 200
        body = res.json()
        expected_b64 = base64.b64encode(fake_png).decode("ascii")
        assert body["image_data_url"] == f"data:image/png;base64,{expected_b64}"
        assert body["prompt"] == "cyberpunk neon city skyline at night"
        assert body["width"] == 1280
        assert body["height"] == 720
        assert body["model"] == "flux"
        assert captured["timeout"] == 60.0
        assert captured["follow_redirects"] is True
        assert "https://image.pollinations.ai/prompt/" in captured["url"]
        assert "width=1280&height=720&model=flux&nologo=true&seed=" in captured["url"]

        events = AuditLogger(db_path=audit_db).get_events(limit=10)
        assert any(e.action == "image_generate" and e.status == "COMPLETED" for e in events)

    def test_empty_prompt_returns_400_and_timeout_returns_504(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        app = create_app(
            reports_dir=tmp_path / "reports",
            audit_db=tmp_path / "logs" / "audit.db",
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            rate_limit_enabled=False,
        )
        client = TestClient(app)

        # 1. Empty / whitespace prompt -> 400
        bad_res = client.post("/api/chat/image", json={"prompt": "   ", "aspect_ratio": "1:1"})
        assert bad_res.status_code == 400
        assert "prompt" in bad_res.json()["detail"].lower()

        # 2. Upstream timeout -> controlled 504
        monkeypatch.setattr(
            httpx,
            "get",
            lambda *_a, **_kw: (_ for _ in ()).throw(httpx.ReadTimeout("pollinations timeout")),
        )
        timeout_res = client.post(
            "/api/chat/image",
            json={"prompt": "a calm mountain lake", "aspect_ratio": "9:16"},
        )
        assert timeout_res.status_code == 504
        assert "zaman aşımına" in timeout_res.json()["detail"].lower()

    def test_dashboard_html_contains_image_generation_controls(self, tmp_path: Path) -> None:
        app = create_app(
            reports_dir=tmp_path / "reports",
            audit_db=tmp_path / "logs" / "audit.db",
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            rate_limit_enabled=False,
        )
        html = TestClient(app).get("/").text
        for marker in (
            'id="generateImageBtn"',
            'id="imageAspectRatio"',
            "Görsel Üret",
            "/api/chat/image",
            "16:9",
            "9:16",
            "download=",
        ):
            assert marker in html, f"Missing image generation UI marker in index.html: {marker}"
