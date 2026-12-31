"""OpenAI-compatible client configured for OmniRoute."""

from __future__ import annotations

import os
from typing import Any

from dotenv import load_dotenv
from openai import OpenAI


class OmniRouteClient:
    """Thin wrapper around the OpenAI Python SDK targeting an OmniRoute endpoint."""

    def __init__(
        self,
        base_url: str | None = None,
        api_key: str | None = None,
        default_model: str | None = None,
    ) -> None:
        load_dotenv()
        self.base_url = base_url or os.getenv("OMNIROUTE_BASE_URL", "http://localhost:20128/v1")
        self.api_key = api_key or os.getenv("OMNIROUTE_API_KEY", "your_api_key_here")
        self.default_model = default_model or os.getenv("DEFAULT_MODEL", "auto")

        self.client = OpenAI(
            base_url=self.base_url,
            api_key=self.api_key,
        )

    def chat(
        self,
        system_prompt: str,
        user_prompt: str,
        model: str | None = None,
        **kwargs: Any,
    ) -> str:
        """Send a system + user prompt to OmniRoute and return the text response."""
        selected_model = model or self.default_model
        response = self.client.chat.completions.create(
            model=selected_model,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            **kwargs,
        )
        content = response.choices[0].message.content
        return content or ""
