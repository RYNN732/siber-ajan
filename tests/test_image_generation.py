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
from src.web.app import HF_FLUX_IMAGE_URL, HF_FLUX_MODEL_NAME, create_app


class TestFreeChatImageGeneration:
    """Verify POST /api/chat/image mocked success, empty prompt 400, timeout 504, and UI controls."""

    def test_generate_image_mocked_success_returns_base64_data_url(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("HF_API_KEY", raising=False)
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
        assert body["provider"] == "pollinations"
        assert captured["timeout"] == 60.0
        assert captured["follow_redirects"] is True
        assert "https://image.pollinations.ai/prompt/" in captured["url"]
        assert "width=1280&height=720&model=flux&nologo=true&seed=" in captured["url"]

        events = AuditLogger(db_path=audit_db).get_events(limit=10)
        assert any(e.action == "image_generate" and e.status == "COMPLETED" for e in events)

    def test_empty_prompt_returns_400_and_timeout_returns_504(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("HF_API_KEY", raising=False)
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

    def test_huggingface_primary_flux_schnell_and_automatic_pollinations_fallback(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("HF_API_KEY", "hf_dummy_test_token_12345")
        fake_jpeg = b"\xff\xd8\xff\xe0\x00\x10JFIFfake_hf_flux_schnell_bytes"
        captured_post: dict[str, Any] = {}

        def _fake_hf_post(url: str, **kwargs: Any) -> Any:
            captured_post["url"] = url
            captured_post.update(kwargs)
            return SimpleNamespace(
                status_code=200,
                content=fake_jpeg,
                headers={"content-type": "image/jpeg"},
            )

        monkeypatch.setattr(httpx, "post", _fake_hf_post)

        audit_db = tmp_path / "logs" / "audit.db"
        app = create_app(
            reports_dir=tmp_path / "reports",
            audit_db=audit_db,
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            rate_limit_enabled=False,
        )
        client = TestClient(app)

        # 1. Primary path: HF_API_KEY set -> calls Hugging Face FLUX.1-schnell
        hf_res = client.post(
            "/api/chat/image",
            json={
                "prompt": "futuristic minimalist architectural glass house in pine forest",
                "aspect_ratio": "1:1",
            },
        )
        assert hf_res.status_code == 200
        body = hf_res.json()
        expected_b64 = base64.b64encode(fake_jpeg).decode("ascii")
        assert body["provider"] == "huggingface"
        assert body["model"] == HF_FLUX_MODEL_NAME
        assert body["width"] == 1024
        assert body["height"] == 1024
        assert body["image_data_url"] == f"data:image/jpeg;base64,{expected_b64}"
        assert captured_post["url"] == HF_FLUX_IMAGE_URL
        assert captured_post["headers"]["Authorization"] == "Bearer hf_dummy_test_token_12345"
        assert captured_post["json"] == {
            "inputs": "futuristic minimalist architectural glass house in pine forest",
            "parameters": {"width": 1024, "height": 1024},
        }

        # 2. When HF returns 429 quota error -> falls back automatically to Pollinations
        fake_fallback_png = b"\x89PNG\r\n\x1a\nfallback_pollinations_bytes"
        monkeypatch.setattr(
            httpx,
            "post",
            lambda *_a, **_kw: SimpleNamespace(
                status_code=429,
                content=b'{"error":"quota exceeded"}',
                headers={"content-type": "application/json"},
            ),
        )
        monkeypatch.setattr(
            httpx,
            "get",
            lambda *_a, **_kw: SimpleNamespace(
                status_code=200,
                content=fake_fallback_png,
                headers={"content-type": "image/png"},
            ),
        )

        fb_res = client.post(
            "/api/chat/image",
            json={"prompt": "fallback sunset over ocean", "aspect_ratio": "16:9"},
        )
        assert fb_res.status_code == 200
        fb_body = fb_res.json()
        assert fb_body["provider"] == "pollinations"
        assert fb_body["model"] == "flux"
        assert fb_body["image_data_url"].startswith("data:image/png;base64,")
