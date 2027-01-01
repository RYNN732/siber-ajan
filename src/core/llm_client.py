"""OpenAI-compatible client for OmniRoute/OpenRouter with tiered routing, multi-turn & fallback chain."""

from __future__ import annotations

import os
import threading
import time
from typing import Any, Callable, Literal

from dotenv import load_dotenv
import httpx
from openai import OpenAI, Timeout as OpenAITimeout

from src.core.audit import AuditLogger

ModelTier = Literal["fast", "strong"]
DEFAULT_MAX_TOKENS = 8192
DEFAULT_CONNECT_TIMEOUT_SECONDS = 10.0
DEFAULT_READ_TIMEOUT_SECONDS = 90.0
DEFAULT_TIMEOUT_SECONDS = DEFAULT_READ_TIMEOUT_SECONDS
DEFAULT_GEMINI_BASE_URL = "https://generativelanguage.googleapis.com/v1beta/openai/"
DEFAULT_GEMINI_VISION_MODEL = "gemini-2.5-flash"
DEFAULT_GEMINI_VISION_FALLBACKS: tuple[str, ...] = (
    "gemini-3.5-flash-lite",
    "gemini-flash-latest",
)
DEFAULT_OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1"
DEFAULT_OPENROUTER_MODELS_URL = "https://openrouter.ai/api/v1/models"
DEFAULT_OPENROUTER_MODEL = "cognitivecomputations/dolphin-mistral-24b-venice-edition:free"
DEFAULT_OPENROUTER_MODELS_CACHE_TTL_SECONDS = 600.0
DEFAULT_OPENROUTER_HEADERS: dict[str, str] = {
    "HTTP-Referer": "http://127.0.0.1:8000",
    "X-Title": "Siber Ajan",
}
FALLBACK_OPENROUTER_FREE_MODELS: tuple[dict[str, str], ...] = (
    {
        "id": "cognitivecomputations/dolphin-mistral-24b-venice-edition:free",
        "name": "Dolphin Mistral 24B Venice (Free)",
    },
    {
        "id": "deepseek/deepseek-chat-v3-0324:free",
        "name": "DeepSeek Chat v3 0324 (Free)",
    },
    {
        "id": "mistralai/mistral-small-3.1-24b-instruct:free",
        "name": "Mistral Small 3.1 24B Instruct (Free)",
    },
)

_OR_MODELS_CACHE_LOCK = threading.Lock()
_OR_MODELS_CACHE: dict[str, Any] = {"ts": 0.0, "models": []}

DEFAULT_GROQ_BASE_URL = "https://api.groq.com/openai/v1"
DEFAULT_GROQ_MODELS_URL = "https://api.groq.com/openai/v1/models"
DEFAULT_GROQ_MODEL = "llama-3.3-70b-versatile"
DEFAULT_GROQ_MODELS_CACHE_TTL_SECONDS = 600.0
FALLBACK_GROQ_MODELS: tuple[dict[str, str], ...] = (
    {"id": "llama-3.3-70b-versatile", "name": "Llama 3.3 70B Versatile"},
    {"id": "llama-3.1-8b-instant", "name": "Llama 3.1 8B Instant"},
    {"id": "qwen/qwen3-32b", "name": "Qwen3 32B"},
)
_GROQ_NON_CHAT_TOKENS: tuple[str, ...] = (
    "whisper",
    "tts",
    "playai",
    "orpheus",
    "guard",
    "safeguard",
    "prompt-guard",
)

_GROQ_MODELS_CACHE_LOCK = threading.Lock()
_GROQ_MODELS_CACHE: dict[str, Any] = {"ts": 0.0, "models": []}


def clear_groq_models_cache() -> None:
    """Clear the 10-minute in-memory cache of Groq models."""
    with _GROQ_MODELS_CACHE_LOCK:
        _GROQ_MODELS_CACHE["ts"] = 0.0
        _GROQ_MODELS_CACHE["models"] = []


def fetch_groq_models(
    *,
    api_key: str | None = None,
    force_refresh: bool = False,
    cache_ttl_seconds: float = DEFAULT_GROQ_MODELS_CACHE_TTL_SECONDS,
    timeout_seconds: float = 10.0,
    http_get: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Fetch active chat models from Groq with 10-minute TTL cache and safe fallback."""
    now = time.monotonic()
    if not force_refresh:
        with _GROQ_MODELS_CACHE_LOCK:
            cached_models = _GROQ_MODELS_CACHE.get("models") or []
            cached_ts = float(_GROQ_MODELS_CACHE.get("ts") or 0.0)
            if cached_models and (now - cached_ts) < cache_ttl_seconds:
                return {
                    "source": "groq",
                    "cached": True,
                    "count": len(cached_models),
                    "models": [dict(m) for m in cached_models],
                }

    resolved_key = (
        api_key if api_key is not None else os.getenv("GROQ_API_KEY", "")
    ).strip()
    getter = http_get or httpx.get
    if resolved_key or http_get is not None:
        try:
            headers: dict[str, str] = {"Accept": "application/json"}
            if resolved_key:
                headers["Authorization"] = f"Bearer {resolved_key}"
            resp = getter(
                DEFAULT_GROQ_MODELS_URL,
                headers=headers,
                timeout=timeout_seconds,
                follow_redirects=False,
            )
            status_code = int(getattr(resp, "status_code", 0) or 0)
            if status_code < 200 or status_code >= 300:
                raise RuntimeError(f"HTTP {status_code}")
            payload = resp.json()
            rows = payload.get("data") if isinstance(payload, dict) else []
            if not isinstance(rows, list):
                rows = []

            live_models: list[dict[str, str]] = []
            seen_ids: set[str] = set()
            for item in rows:
                if not isinstance(item, dict):
                    continue
                if item.get("active") is False:
                    continue
                model_id = str(item.get("id") or "").strip()
                if not model_id or model_id in seen_ids:
                    continue
                low_id = model_id.lower()
                if any(tok in low_id for tok in _GROQ_NON_CHAT_TOKENS):
                    continue
                seen_ids.add(model_id)
                owner = str(item.get("owned_by") or "").strip()
                display = f"{model_id} ({owner})" if owner else model_id
                live_models.append({"id": model_id, "name": display})

            if live_models:
                live_models.sort(
                    key=lambda m: (0 if m["id"] == DEFAULT_GROQ_MODEL else 1, m["id"].lower())
                )
                with _GROQ_MODELS_CACHE_LOCK:
                    _GROQ_MODELS_CACHE["ts"] = time.monotonic()
                    _GROQ_MODELS_CACHE["models"] = [dict(m) for m in live_models]
                return {
                    "source": "groq",
                    "cached": False,
                    "count": len(live_models),
                    "models": live_models,
                }
        except Exception:
            pass

    fallback = [dict(m) for m in FALLBACK_GROQ_MODELS]
    return {
        "source": "fallback",
        "cached": False,
        "count": len(fallback),
        "models": fallback,
    }


def clear_openrouter_models_cache() -> None:
    """Clear the 10-minute in-memory cache of OpenRouter free models."""
    with _OR_MODELS_CACHE_LOCK:
        _OR_MODELS_CACHE["ts"] = 0.0
        _OR_MODELS_CACHE["models"] = []


def _is_zero_price(value: Any) -> bool:
    if value is None:
        return False
    raw = str(value).strip()
    if not raw:
        return False
    try:
        return float(raw) == 0.0
    except ValueError:
        return False


def fetch_openrouter_free_models(
    *,
    force_refresh: bool = False,
    cache_ttl_seconds: float = DEFAULT_OPENROUTER_MODELS_CACHE_TTL_SECONDS,
    timeout_seconds: float = 10.0,
    http_get: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Fetch active `:free` models (prompt=0 & completion=0) from OpenRouter with 10-min TTL cache."""
    now = time.monotonic()
    if not force_refresh:
        with _OR_MODELS_CACHE_LOCK:
            cached_models = _OR_MODELS_CACHE.get("models") or []
            cached_ts = float(_OR_MODELS_CACHE.get("ts") or 0.0)
            if cached_models and (now - cached_ts) < cache_ttl_seconds:
                return {
                    "source": "openrouter",
                    "cached": True,
                    "count": len(cached_models),
                    "models": [dict(m) for m in cached_models],
                }

    getter = http_get or httpx.get
    try:
        resp = getter(
            DEFAULT_OPENROUTER_MODELS_URL,
            headers=dict(DEFAULT_OPENROUTER_HEADERS),
            timeout=timeout_seconds,
            follow_redirects=False,
        )
        status_code = int(getattr(resp, "status_code", 0) or 0)
        if status_code < 200 or status_code >= 300:
            raise RuntimeError(f"HTTP {status_code}")
        payload = resp.json()
        rows = payload.get("data") if isinstance(payload, dict) else []
        if not isinstance(rows, list):
            rows = []

        live_models: list[dict[str, str]] = []
        seen_ids: set[str] = set()
        for item in rows:
            if not isinstance(item, dict):
                continue
            model_id = str(item.get("id") or "").strip()
            if not model_id or not model_id.endswith(":free"):
                continue
            if model_id.lower() == "openrouter/free":
                continue
            pricing = item.get("pricing") if isinstance(item.get("pricing"), dict) else {}
            if not (_is_zero_price(pricing.get("prompt")) and _is_zero_price(pricing.get("completion"))):
                continue
            if model_id in seen_ids:
                continue
            seen_ids.add(model_id)
            display_name = str(item.get("name") or model_id).strip() or model_id
            live_models.append({"id": model_id, "name": display_name})

        if live_models:
            with _OR_MODELS_CACHE_LOCK:
                _OR_MODELS_CACHE["ts"] = time.monotonic()
                _OR_MODELS_CACHE["models"] = [dict(m) for m in live_models]
            return {
                "source": "openrouter",
                "cached": False,
                "count": len(live_models),
                "models": live_models,
            }
    except Exception:
        pass

    fallback = [dict(m) for m in FALLBACK_OPENROUTER_FREE_MODELS]
    return {
        "source": "fallback",
        "cached": False,
        "count": len(fallback),
        "models": fallback,
    }


def is_timeout_error(exc: BaseException) -> bool:
    """Return True if *exc* represents a network/LLM connect or read timeout."""
    if isinstance(exc, (TimeoutError, httpx.TimeoutException)):
        return True
    cls_name = type(exc).__name__.lower()
    if "timeout" in cls_name:
        return True
    status_code = getattr(exc, "status_code", None)
    if status_code in {408, 504}:
        return True
    msg = str(exc).lower()
    return "timed out" in msg or "timeout" in msg


def _extract_token_usage(response: Any) -> dict[str, int]:
    """Safely extract prompt/completion/total token counts from an OpenAI response."""
    usage = getattr(response, "usage", None)
    if usage is None:
        return {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}

    def _safe_int(container: Any, key: str) -> int:
        if isinstance(container, dict):
            raw = container.get(key, 0)
        else:
            raw = getattr(container, key, 0)
        if isinstance(raw, bool) or raw is None:
            return 0
        try:
            return max(0, int(raw))
        except (TypeError, ValueError):
            return 0

    prompt_tokens = _safe_int(usage, "prompt_tokens")
    completion_tokens = _safe_int(usage, "completion_tokens")
    total_tokens = _safe_int(usage, "total_tokens")
    if total_tokens == 0 and (prompt_tokens > 0 or completion_tokens > 0):
        total_tokens = prompt_tokens + completion_tokens

    return {
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "total_tokens": total_tokens,
    }


def _parse_fallback_models(raw: str | list[str] | None) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, list):
        return [str(m).strip() for m in raw if str(m).strip()]
    return [item.strip() for item in str(raw).split(",") if item.strip()]


def _is_retryable_model_error(exc: Exception) -> bool:
    """Return True for timeouts, HTTP 429 rate limits, 5xx, or transient model failures."""
    if isinstance(exc, TimeoutError):
        return True

    status_code = getattr(exc, "status_code", None)
    if isinstance(status_code, int) and status_code in {404, 408, 429, 500, 502, 503, 504}:
        return True

    cls_name = type(exc).__name__.lower()
    if any(
        tok in cls_name
        for tok in ("timeout", "ratelimit", "connection", "internalserver", "apierror", "notfound")
    ):
        return True

    msg = str(exc).lower()
    return any(
        hint in msg
        for hint in (
            "timeout",
            "timed out",
            "rate limit",
            "rate_limit",
            "429",
            "502",
            "503",
            "504",
            "overloaded",
            "temporarily unavailable",
            "quota",
        )
    )


class OmniRouteClient:
    """Thin wrapper around the OpenAI Python SDK targeting an OmniRoute/OpenRouter endpoint.

    Supports tiered model routing (``tier="fast"`` -> ``FAST_MODEL``,
    ``tier="strong"`` -> ``STRONG_MODEL``), multi-turn ``history_messages``,
    automatic fallback model chain (``FALLBACK_MODELS``) on timeout/rate-limit,
    token usage tracking via :attr:`last_usage`, and :class:`AuditLogger` telemetry.
    """

    def __init__(
        self,
        base_url: str | None = None,
        api_key: str | None = None,
        default_model: str | None = None,
        fast_model: str | None = None,
        strong_model: str | None = None,
        fallback_models: list[str] | str | None = None,
        timeout_seconds: float | None = None,
        gemini_api_key: str | None = None,
        gemini_vision_model: str | None = None,
        gemini_base_url: str | None = None,
        openrouter_api_key: str | None = None,
        openrouter_default_model: str | None = None,
        openrouter_base_url: str | None = None,
        groq_api_key: str | None = None,
        groq_default_model: str | None = None,
        groq_base_url: str | None = None,
        audit_logger: AuditLogger | None = None,
        default_max_tokens: int = DEFAULT_MAX_TOKENS,
    ) -> None:
        load_dotenv()
        self.base_url = base_url or os.getenv("OMNIROUTE_BASE_URL", "http://localhost:20128/v1")
        self.api_key = api_key or os.getenv("OMNIROUTE_API_KEY", "your_api_key_here")
        self.default_model = default_model or os.getenv("DEFAULT_MODEL", "auto")
        self.fast_model = fast_model or os.getenv("FAST_MODEL") or self.default_model
        self.strong_model = strong_model or os.getenv("STRONG_MODEL") or self.default_model
        self.gemini_api_key = (
            gemini_api_key
            if gemini_api_key is not None
            else os.getenv("GEMINI_API_KEY", "")
        ).strip()
        self.gemini_vision_model = (
            gemini_vision_model
            or os.getenv("GEMINI_VISION_MODEL", DEFAULT_GEMINI_VISION_MODEL)
        ).strip() or DEFAULT_GEMINI_VISION_MODEL
        self.gemini_base_url = (
            gemini_base_url
            or os.getenv("GEMINI_BASE_URL", DEFAULT_GEMINI_BASE_URL)
        ).strip() or DEFAULT_GEMINI_BASE_URL
        self.openrouter_api_key = (
            openrouter_api_key
            if openrouter_api_key is not None
            else os.getenv("OPENROUTER_API_KEY", "")
        ).strip()
        self.openrouter_default_model = (
            openrouter_default_model
            or os.getenv("OPENROUTER_DEFAULT_MODEL", DEFAULT_OPENROUTER_MODEL)
        ).strip() or DEFAULT_OPENROUTER_MODEL
        self.openrouter_base_url = (
            openrouter_base_url
            or os.getenv("OPENROUTER_BASE_URL", DEFAULT_OPENROUTER_BASE_URL)
        ).strip() or DEFAULT_OPENROUTER_BASE_URL
        self.groq_api_key = (
            groq_api_key
            if groq_api_key is not None
            else os.getenv("GROQ_API_KEY", "")
        ).strip()
        self.groq_default_model = (
            groq_default_model
            or os.getenv("GROQ_DEFAULT_MODEL", DEFAULT_GROQ_MODEL)
        ).strip() or DEFAULT_GROQ_MODEL
        self.groq_base_url = (
            groq_base_url
            or os.getenv("GROQ_BASE_URL", DEFAULT_GROQ_BASE_URL)
        ).strip() or DEFAULT_GROQ_BASE_URL
        self.fallback_models: list[str] = (
            _parse_fallback_models(fallback_models)
            if fallback_models is not None
            else _parse_fallback_models(os.getenv("FALLBACK_MODELS", ""))
        )

        raw_timeout = os.getenv("LLM_TIMEOUT_SECONDS", "").strip()
        if timeout_seconds is not None:
            self.timeout_seconds = max(1.0, float(timeout_seconds))
        elif raw_timeout:
            try:
                self.timeout_seconds = max(1.0, float(raw_timeout))
            except ValueError:
                self.timeout_seconds = DEFAULT_TIMEOUT_SECONDS
        else:
            self.timeout_seconds = DEFAULT_TIMEOUT_SECONDS

        self.audit_logger = audit_logger
        self.default_max_tokens = default_max_tokens

        self.last_model: str = self.default_model
        self.last_fallback_used: bool = False
        self.last_attempted_models: list[str] = []
        self.last_usage: dict[str, int] = {
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "total_tokens": 0,
        }

        self.connect_timeout_seconds = min(
            DEFAULT_CONNECT_TIMEOUT_SECONDS,
            self.timeout_seconds,
        )
        self.http_timeout = OpenAITimeout(
            self.timeout_seconds,
            connect=self.connect_timeout_seconds,
            read=self.timeout_seconds,
            write=min(30.0, self.timeout_seconds),
            pool=10.0,
        )

        self.client = OpenAI(
            base_url=self.base_url,
            api_key=self.api_key,
            timeout=self.http_timeout,
            max_retries=0,
        )
        self.gemini_client: Any = (
            OpenAI(
                base_url=self.gemini_base_url,
                api_key=self.gemini_api_key,
                timeout=self.http_timeout,
                max_retries=0,
            )
            if self.gemini_api_key
            else None
        )
        self.openrouter_client: Any = (
            OpenAI(
                base_url=self.openrouter_base_url,
                api_key=self.openrouter_api_key,
                timeout=self.http_timeout,
                max_retries=0,
                default_headers=dict(DEFAULT_OPENROUTER_HEADERS),
            )
            if self.openrouter_api_key
            else None
        )
        self.groq_client: Any = (
            OpenAI(
                base_url=self.groq_base_url,
                api_key=self.groq_api_key,
                timeout=self.http_timeout,
                max_retries=0,
            )
            if self.groq_api_key
            else None
        )

    @property
    def gemini_configured(self) -> bool:
        return bool(self.gemini_api_key and self.gemini_client is not None)

    @property
    def openrouter_configured(self) -> bool:
        return bool(self.openrouter_api_key and self.openrouter_client is not None)

    @property
    def groq_configured(self) -> bool:
        return bool(self.groq_api_key and self.groq_client is not None)

    @staticmethod
    def _build_user_content(
        user_prompt: str,
        image_blocks: list[dict[str, Any]] | None = None,
    ) -> str | list[dict[str, Any]]:
        """Build plain string or OpenAI-compatible multimodal content array when images are present."""
        if not image_blocks:
            return user_prompt

        parts: list[dict[str, Any]] = [{"type": "text", "text": user_prompt}]
        for item in image_blocks:
            if not isinstance(item, dict):
                continue
            if item.get("type") == "image_url" and isinstance(item.get("image_url"), dict):
                url = str(item["image_url"].get("url") or "").strip()
            else:
                url = str(item.get("image_data_uri") or item.get("url") or "").strip()
            if url:
                parts.append({"type": "image_url", "image_url": {"url": url}})
        return parts if len(parts) > 1 else user_prompt

    def _is_gemini_model(self, model_name: str) -> bool:
        low = model_name.strip().lower()
        return (
            low.startswith("gemini-")
            or low == self.gemini_vision_model.lower()
            or low.startswith("models/gemini-")
        )

    def resolve_model(
        self,
        model: str | None = None,
        tier: ModelTier | None = None,
    ) -> str:
        """Select the primary model name using explicit override, tier mapping, or default fallback."""
        if model:
            return model
        if tier == "fast":
            return self.fast_model or self.default_model
        if tier == "strong":
            return self.strong_model or self.default_model
        return self.default_model

    def build_model_chain(
        self,
        model: str | None = None,
        tier: ModelTier | None = None,
    ) -> list[str]:
        """Return deduplicated ordered list of [primary_model, *fallback_models]."""
        primary = self.resolve_model(model=model, tier=tier)
        chain: list[str] = []
        for candidate in [primary, *self.fallback_models]:
            clean = candidate.strip()
            if clean and clean not in chain:
                chain.append(clean)
        return chain or [self.default_model]

    def chat(
        self,
        system_prompt: str,
        user_prompt: str,
        model: str | None = None,
        tier: ModelTier | None = None,
        agent_name: str = "omniroute_client",
        target: str = "llm",
        max_tokens: int | None = None,
        history_messages: list[dict[str, str]] | None = None,
        image_blocks: list[dict[str, Any]] | None = None,
        provider: str | None = None,
        **kwargs: Any,
    ) -> str:
        """Send a single- or multi-turn (optionally multimodal) chat request with fallback chain."""
        resolved_max_tokens = self.default_max_tokens if max_tokens is None else max_tokens
        messages: list[dict[str, Any]] = [{"role": "system", "content": system_prompt}]
        if history_messages:
            for item in history_messages:
                if not isinstance(item, dict):
                    continue
                role = str(item.get("role") or "").strip().lower()
                content_val = str(item.get("content") or "")
                if role in {"user", "assistant"} and content_val:
                    messages.append({"role": role, "content": content_val})
        messages.append(
            {
                "role": "user",
                "content": self._build_user_content(user_prompt, image_blocks=image_blocks),
            }
        )

        norm_provider = str(provider or "default").strip().lower()
        if norm_provider == "openrouter":
            if not self.openrouter_configured:
                raise ValueError("OPENROUTER_API_KEY .env dosyasında tanımlı değil.")
            raw_or_model = str(model or "").strip() or self.openrouter_default_model
            if raw_or_model.lower().startswith("openrouter/"):
                raw_or_model = raw_or_model[len("openrouter/") :].strip()
            target_or_model = raw_or_model or self.openrouter_default_model

            self.last_attempted_models = [target_or_model]
            self.last_fallback_used = False
            merged_headers = dict(DEFAULT_OPENROUTER_HEADERS)
            if isinstance(kwargs.get("extra_headers"), dict):
                merged_headers.update(kwargs["extra_headers"])

            # Send ONLY minimal OpenRouter-compatible fields (model, messages, optional temperature)
            # Never forward tools, tool_choice, response_format, or extra params that :free endpoints reject.
            create_payload: dict[str, Any] = {
                "model": target_or_model,
                "messages": messages,
                "extra_headers": merged_headers,
            }
            if "temperature" in kwargs and kwargs["temperature"] is not None:
                create_payload["temperature"] = kwargs["temperature"]

            response = self.openrouter_client.chat.completions.create(**create_payload)
            self.last_model = target_or_model
            self.last_usage = _extract_token_usage(response)
            if self.audit_logger is not None:
                self.audit_logger.log_event(
                    agent_name=agent_name,
                    action="llm_chat",
                    target=target,
                    status="COMPLETED",
                    details={
                        "provider": "openrouter",
                        "model": target_or_model,
                        "tier": tier or "openrouter",
                        "fallback_used": False,
                        "attempted_models": self.last_attempted_models,
                        "prompt_tokens": self.last_usage["prompt_tokens"],
                        "completion_tokens": self.last_usage["completion_tokens"],
                        "total_tokens": self.last_usage["total_tokens"],
                    },
                )
            content = response.choices[0].message.content
            return content or ""

        if norm_provider == "groq":
            if not self.groq_configured:
                raise ValueError("GROQ_API_KEY .env dosyasında tanımlı değil.")
            raw_groq_model = str(model or "").strip() or self.groq_default_model
            if raw_groq_model.lower().startswith("groq/"):
                raw_groq_model = raw_groq_model[len("groq/") :].strip()
            target_groq_model = raw_groq_model or self.groq_default_model

            self.last_attempted_models = [target_groq_model]
            self.last_fallback_used = False

            # Send ONLY minimal Groq-compatible fields (model, messages, optional temperature)
            groq_payload: dict[str, Any] = {
                "model": target_groq_model,
                "messages": messages,
            }
            if "temperature" in kwargs and kwargs["temperature"] is not None:
                groq_payload["temperature"] = kwargs["temperature"]

            response = self.groq_client.chat.completions.create(**groq_payload)
            self.last_model = target_groq_model
            self.last_usage = _extract_token_usage(response)
            if self.audit_logger is not None:
                self.audit_logger.log_event(
                    agent_name=agent_name,
                    action="llm_chat",
                    target=target,
                    status="COMPLETED",
                    details={
                        "provider": "groq",
                        "model": target_groq_model,
                        "tier": tier or "groq",
                        "fallback_used": False,
                        "attempted_models": self.last_attempted_models,
                        "prompt_tokens": self.last_usage["prompt_tokens"],
                        "completion_tokens": self.last_usage["completion_tokens"],
                        "total_tokens": self.last_usage["total_tokens"],
                    },
                )
            content = response.choices[0].message.content
            return content or ""

        model_chain = self.build_model_chain(model=model, tier=tier)
        if image_blocks and self.gemini_configured:
            gemini_candidates: list[str] = [self.gemini_vision_model]
            for fb_gem in DEFAULT_GEMINI_VISION_FALLBACKS:
                if fb_gem not in gemini_candidates:
                    gemini_candidates.append(fb_gem)
            if not model or self._is_gemini_model(model):
                reordered: list[str] = []
                for g_mod in ([model] if (model and self._is_gemini_model(model)) else []) + gemini_candidates:
                    if g_mod and g_mod not in reordered:
                        reordered.append(g_mod)
                for existing in model_chain:
                    if existing not in reordered:
                        reordered.append(existing)
                model_chain = reordered
            else:
                for g_mod in gemini_candidates:
                    if g_mod not in model_chain:
                        model_chain.append(g_mod)

        self.last_attempted_models = []
        self.last_fallback_used = False
        last_error: Exception | None = None
        response: Any = None
        selected_model = model_chain[0]

        for idx, candidate_model in enumerate(model_chain):
            self.last_attempted_models.append(candidate_model)
            use_gemini_direct = self.gemini_configured and self._is_gemini_model(candidate_model)
            active_sdk_client = self.gemini_client if use_gemini_direct else self.client
            try:
                response = active_sdk_client.chat.completions.create(
                    model=candidate_model,
                    messages=messages,
                    max_tokens=resolved_max_tokens,
                    **kwargs,
                )
                selected_model = candidate_model
                self.last_fallback_used = idx > 0
                break
            except Exception as exc:
                last_error = exc
                has_next = idx + 1 < len(model_chain)
                if has_next and _is_retryable_model_error(exc):
                    next_model = model_chain[idx + 1]
                    if self.audit_logger is not None:
                        self.audit_logger.log_event(
                            agent_name=agent_name,
                            action="llm_fallback",
                            target=target,
                            status="FALLBACK",
                            details={
                                "failed_model": candidate_model,
                                "next_model": next_model,
                                "error_type": type(exc).__name__,
                            },
                        )
                    continue
                raise

        if response is None:
            assert last_error is not None
            raise last_error

        self.last_model = selected_model
        self.last_usage = _extract_token_usage(response)

        if self.audit_logger is not None:
            self.audit_logger.log_event(
                agent_name=agent_name,
                action="llm_chat",
                target=target,
                status="COMPLETED",
                details={
                    "model": selected_model,
                    "tier": tier or "default",
                    "fallback_used": self.last_fallback_used,
                    "attempted_models": self.last_attempted_models,
                    "prompt_tokens": self.last_usage["prompt_tokens"],
                    "completion_tokens": self.last_usage["completion_tokens"],
                    "total_tokens": self.last_usage["total_tokens"],
                },
            )

        content = response.choices[0].message.content
        return content or ""
