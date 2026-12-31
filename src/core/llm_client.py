"""OpenAI-compatible client configured for OmniRoute with tiered routing and token tracking."""

from __future__ import annotations

import os
from typing import Any, Literal

from dotenv import load_dotenv
from openai import OpenAI

from src.core.audit import AuditLogger

ModelTier = Literal["fast", "strong"]
DEFAULT_MAX_TOKENS = 4096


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


class OmniRouteClient:
    """Thin wrapper around the OpenAI Python SDK targeting an OmniRoute endpoint.

    Supports tiered model routing (``tier="fast"`` -> ``FAST_MODEL``,
    ``tier="strong"`` -> ``STRONG_MODEL``, both falling back to ``DEFAULT_MODEL``),
    token usage extraction via :attr:`last_usage`, and optional :class:`AuditLogger`
    recording for every LLM call.
    """

    def __init__(
        self,
        base_url: str | None = None,
        api_key: str | None = None,
        default_model: str | None = None,
        fast_model: str | None = None,
        strong_model: str | None = None,
        audit_logger: AuditLogger | None = None,
        default_max_tokens: int = DEFAULT_MAX_TOKENS,
    ) -> None:
        load_dotenv()
        self.base_url = base_url or os.getenv("OMNIROUTE_BASE_URL", "http://localhost:20128/v1")
        self.api_key = api_key or os.getenv("OMNIROUTE_API_KEY", "your_api_key_here")
        self.default_model = default_model or os.getenv("DEFAULT_MODEL", "auto")
        self.fast_model = fast_model or os.getenv("FAST_MODEL") or self.default_model
        self.strong_model = strong_model or os.getenv("STRONG_MODEL") or self.default_model
        self.audit_logger = audit_logger
        self.default_max_tokens = default_max_tokens

        self.last_model: str = self.default_model
        self.last_usage: dict[str, int] = {
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "total_tokens": 0,
        }

        self.client = OpenAI(
            base_url=self.base_url,
            api_key=self.api_key,
        )

    def resolve_model(
        self,
        model: str | None = None,
        tier: ModelTier | None = None,
    ) -> str:
        """Select the model name using explicit override, tier mapping, or default fallback."""
        if model:
            return model
        if tier == "fast":
            return self.fast_model or self.default_model
        if tier == "strong":
            return self.strong_model or self.default_model
        return self.default_model

    def chat(
        self,
        system_prompt: str,
        user_prompt: str,
        model: str | None = None,
        tier: ModelTier | None = None,
        agent_name: str = "omniroute_client",
        target: str = "llm",
        max_tokens: int | None = None,
        **kwargs: Any,
    ) -> str:
        """Send a system + user prompt to OmniRoute, track token usage, and return text."""
        selected_model = self.resolve_model(model=model, tier=tier)
        resolved_max_tokens = self.default_max_tokens if max_tokens is None else max_tokens
        response = self.client.chat.completions.create(
            model=selected_model,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            max_tokens=resolved_max_tokens,
            **kwargs,
        )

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
                    "prompt_tokens": self.last_usage["prompt_tokens"],
                    "completion_tokens": self.last_usage["completion_tokens"],
                    "total_tokens": self.last_usage["total_tokens"],
                },
            )

        content = response.choices[0].message.content
        return content or ""
