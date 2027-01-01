"""OpenAI-compatible client for OmniRoute/OpenRouter with tiered routing, multi-turn & fallback chain."""

from __future__ import annotations

import os
from typing import Any, Literal

from dotenv import load_dotenv
from openai import OpenAI

from src.core.audit import AuditLogger

ModelTier = Literal["fast", "strong"]
DEFAULT_MAX_TOKENS = 8192
DEFAULT_TIMEOUT_SECONDS = 45.0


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
    if isinstance(status_code, int) and status_code in {408, 429, 500, 502, 503, 504}:
        return True

    cls_name = type(exc).__name__.lower()
    if any(tok in cls_name for tok in ("timeout", "ratelimit", "connection", "internalserver", "apierror")):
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
        audit_logger: AuditLogger | None = None,
        default_max_tokens: int = DEFAULT_MAX_TOKENS,
    ) -> None:
        load_dotenv()
        self.base_url = base_url or os.getenv("OMNIROUTE_BASE_URL", "http://localhost:20128/v1")
        self.api_key = api_key or os.getenv("OMNIROUTE_API_KEY", "your_api_key_here")
        self.default_model = default_model or os.getenv("DEFAULT_MODEL", "auto")
        self.fast_model = fast_model or os.getenv("FAST_MODEL") or self.default_model
        self.strong_model = strong_model or os.getenv("STRONG_MODEL") or self.default_model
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

        self.client = OpenAI(
            base_url=self.base_url,
            api_key=self.api_key,
            timeout=self.timeout_seconds,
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
        **kwargs: Any,
    ) -> str:
        """Send a single- or multi-turn chat request with automatic fallback model failover."""
        resolved_max_tokens = self.default_max_tokens if max_tokens is None else max_tokens
        messages: list[dict[str, str]] = [{"role": "system", "content": system_prompt}]
        if history_messages:
            for item in history_messages:
                if not isinstance(item, dict):
                    continue
                role = str(item.get("role") or "").strip().lower()
                content_val = str(item.get("content") or "")
                if role in {"user", "assistant"} and content_val:
                    messages.append({"role": role, "content": content_val})
        messages.append({"role": "user", "content": user_prompt})

        model_chain = self.build_model_chain(model=model, tier=tier)
        self.last_attempted_models = []
        self.last_fallback_used = False
        last_error: Exception | None = None
        response: Any = None
        selected_model = model_chain[0]

        for idx, candidate_model in enumerate(model_chain):
            self.last_attempted_models.append(candidate_model)
            try:
                response = self.client.chat.completions.create(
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
