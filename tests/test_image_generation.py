"""Tests for free Flux image generation in Free Chat via Pollinations (POST /api/chat/image)."""

from __future__ import annotations

import base64
import json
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
        monkeypatch.setenv("CLOUDFLARE_ACCOUNT_ID", "")
        monkeypatch.setenv("CLOUDFLARE_API_TOKEN", "")
        monkeypatch.setenv("HF_API_KEY", "")
        monkeypatch.setenv("GROQ_API_KEY", "")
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
        monkeypatch.setenv("CLOUDFLARE_ACCOUNT_ID", "")
        monkeypatch.setenv("CLOUDFLARE_API_TOKEN", "")
        monkeypatch.setenv("HF_API_KEY", "")
        monkeypatch.setenv("GROQ_API_KEY", "")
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
            'id="enhanceImagePrompt"',
            "Prompt İyileştir",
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
        monkeypatch.setenv("CLOUDFLARE_ACCOUNT_ID", "")
        monkeypatch.setenv("CLOUDFLARE_API_TOKEN", "")
        monkeypatch.setenv("HF_API_KEY", "hf_dummy_test_token_12345")
        monkeypatch.setenv("GROQ_API_KEY", "")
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
        assert body["hf_error"] is None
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
        assert fb_body["hf_error"] == "Hugging Face HTTP 429: quota exceeded"
        assert fb_body["image_data_url"].startswith("data:image/png;base64,")

    def test_cloudflare_primary_flux_schnell_json_binary_and_pollinations_fallback(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("CLOUDFLARE_ACCOUNT_ID", "cf_acc_1234567890abcdef")
        monkeypatch.setenv("CLOUDFLARE_API_TOKEN", "cf_token_dummy_secret_98765")
        monkeypatch.setenv("HF_API_KEY", "")
        monkeypatch.setenv("GROQ_API_KEY", "")

        fake_jpeg = b"\xff\xd8\xff\xe0\x00\x10JFIFcloudflare_flux_bytes"
        fake_b64 = base64.b64encode(fake_jpeg).decode("ascii")
        captured_post: dict[str, Any] = {}

        def _fake_cf_json_post(url: str, **kwargs: Any) -> Any:
            captured_post["url"] = url
            captured_post.update(kwargs)
            payload = json.dumps({"result": {"image": fake_b64}, "success": True}).encode("utf-8")
            return SimpleNamespace(
                status_code=200,
                content=payload,
                headers={"content-type": "application/json"},
            )

        monkeypatch.setattr(httpx, "post", _fake_cf_json_post)

        audit_db = tmp_path / "logs" / "audit.db"
        app = create_app(
            reports_dir=tmp_path / "reports",
            audit_db=audit_db,
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            rate_limit_enabled=False,
        )
        client = TestClient(app)

        # 1. Cloudflare JSON result.image base64 response
        res = client.post(
            "/api/chat/image",
            json={"prompt": "cinematic cyberpunk alley in Istanbul", "aspect_ratio": "16:9"},
        )
        assert res.status_code == 200
        body = res.json()
        assert body["provider"] == "cloudflare"
        assert body["model"] == "FLUX.1-schnell"
        assert body["provider_error"] is None
        assert body["image_data_url"] == f"data:image/jpeg;base64,{fake_b64}"
        assert (
            captured_post["url"]
            == "https://api.cloudflare.com/client/v4/accounts/cf_acc_1234567890abcdef/ai/run/@cf/black-forest-labs/flux-1-schnell"
        )
        assert captured_post["headers"]["Authorization"] == "Bearer cf_token_dummy_secret_98765"
        assert captured_post["json"] == {"prompt": "cinematic cyberpunk alley in Istanbul", "steps": 8}
        assert body["used_prompt"] == "cinematic cyberpunk alley in Istanbul"
        assert body["prompt_enhanced"] is False

        # 2. Cloudflare raw binary image response also supported
        fake_png = b"\x89PNG\r\n\x1a\ncloudflare_binary_png"
        monkeypatch.setattr(
            httpx,
            "post",
            lambda *_a, **_kw: SimpleNamespace(
                status_code=200,
                content=fake_png,
                headers={"content-type": "image/png"},
            ),
        )
        bin_res = client.post(
            "/api/chat/image",
            json={"prompt": "minimalist geometric emblem", "aspect_ratio": "1:1"},
        )
        assert bin_res.status_code == 200
        assert bin_res.json()["provider"] == "cloudflare"
        assert bin_res.json()["image_data_url"].startswith("data:image/png;base64,")

        # 3. Cloudflare error -> sets provider_error with real HTTP code + falls back to Pollinations
        monkeypatch.setattr(
            httpx,
            "post",
            lambda *_a, **_kw: SimpleNamespace(
                status_code=403,
                content=b'{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}',
                headers={"content-type": "application/json"},
            ),
        )
        monkeypatch.setattr(
            httpx,
            "get",
            lambda *_a, **_kw: SimpleNamespace(
                status_code=200,
                content=b"\x89PNG\r\n\x1a\npollinations_fb",
                headers={"content-type": "image/png"},
            ),
        )
        fb_res = client.post(
            "/api/chat/image",
            json={"prompt": "fallback landscape", "aspect_ratio": "1:1"},
        )
        assert fb_res.status_code == 200
        fb_body = fb_res.json()
        assert fb_body["provider"] == "pollinations"
        assert fb_body["provider_error"] == "Cloudflare HTTP 403: Authentication error"

    def test_groq_prompt_enhancement_and_graceful_fallback_to_original_prompt(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("CLOUDFLARE_ACCOUNT_ID", "cf_acc_enh_1234567890")
        monkeypatch.setenv("CLOUDFLARE_API_TOKEN", "cf_tok_enh_secret_12345")
        monkeypatch.setenv("GROQ_API_KEY", "gsk_enhancer_dummy_key")
        monkeypatch.setenv("HF_API_KEY", "")

        fake_b64 = base64.b64encode(b"\xff\xd8\xff\xe0\x00\x10JFIFcf_enhanced").decode("ascii")
        cf_received_prompts: list[dict[str, Any]] = []

        def _fake_post(url: str, **kwargs: Any) -> Any:
            if "api.groq.com" in url:
                return SimpleNamespace(
                    status_code=200,
                    json=lambda: {
                        "choices": [
                            {
                                "message": {
                                    "content": "A single sleek matte-black mechanical keyboard centered on a minimalist dark desk, soft rim lighting, crisp macro focus, no text."
                                }
                            }
                        ]
                    },
                )
            cf_received_prompts.append(kwargs.get("json", {}))
            payload = json.dumps({"result": {"image": fake_b64}, "success": True}).encode("utf-8")
            return SimpleNamespace(
                status_code=200,
                content=payload,
                headers={"content-type": "application/json"},
            )

        monkeypatch.setattr(httpx, "post", _fake_post)

        app = create_app(
            reports_dir=tmp_path / "reports",
            audit_db=tmp_path / "logs" / "audit.db",
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            rate_limit_enabled=False,
        )
        client = TestClient(app)

        # 1. enhance_prompt=True translates Turkish prompt via Groq and passes enhanced prompt with steps=8
        r1 = client.post(
            "/api/chat/image",
            json={"prompt": "karanlık masada tek mekanik klavye", "aspect_ratio": "1:1", "enhance_prompt": True},
        )
        assert r1.status_code == 200
        b1 = r1.json()
        assert b1["provider"] == "cloudflare"
        assert b1["prompt"] == "karanlık masada tek mekanik klavye"
        assert b1["prompt_enhanced"] is True
        assert "matte-black mechanical keyboard" in b1["used_prompt"]
        assert cf_received_prompts[-1] == {"prompt": b1["used_prompt"], "steps": 8}

        # 2. If Groq fails -> gracefully falls back to original prompt without breaking image generation
        def _fake_post_groq_fail(url: str, **kwargs: Any) -> Any:
            if "api.groq.com" in url:
                raise httpx.ReadTimeout("groq enhancer timeout")
            cf_received_prompts.append(kwargs.get("json", {}))
            payload = json.dumps({"result": {"image": fake_b64}, "success": True}).encode("utf-8")
            return SimpleNamespace(
                status_code=200,
                content=payload,
                headers={"content-type": "application/json"},
            )

        monkeypatch.setattr(httpx, "post", _fake_post_groq_fail)
        r2 = client.post(
            "/api/chat/image",
            json={"prompt": "gün batımında yalnız deniz feneri", "aspect_ratio": "16:9", "enhance_prompt": True},
        )
        assert r2.status_code == 200
        b2 = r2.json()
        assert b2["provider"] == "cloudflare"
        assert b2["prompt_enhanced"] is False
        assert b2["used_prompt"] == "gün batımında yalnız deniz feneri"
        assert cf_received_prompts[-1] == {"prompt": "gün batımında yalnız deniz feneri", "steps": 8}
