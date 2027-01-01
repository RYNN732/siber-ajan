"""Independent multi-turn general chat service (no RAG, no ScopeGuard, no report context).

Uses a dedicated `free_` session prefix in `ChatHistoryStore` so general conversations
remain completely isolated from the cybersecurity advisor's sessions.
"""

from __future__ import annotations

import inspect
import os
from typing import Any

from src.core.attachments import normalize_chat_attachments
from src.core.audit import AuditLogger
from src.core.chat_history import ChatHistoryStore
from src.core.llm_client import OmniRouteClient

FREE_SESSION_PREFIX = "free_"
DEFAULT_FREE_HISTORY_LIMIT = 14

DEFAULT_FREE_CHAT_SYSTEM_PROMPT = (
    "Sen yardımcı, doğrudan, net ve bilgili bir genel amaçlı yapay zeka asistanısın. "
    "Kullanıcının sorularına gereksiz dolgu ifadeler olmadan açık, düzenli ve anlaşılır "
    "biçimde (aksi istenmedikçe Türkçe) yanıt ver. Kod örneklerini uygun Markdown kod "
    "blokları içinde paylaş."
)


def resolve_free_chat_default_model(llm_client: OmniRouteClient) -> str:
    """Resolve default Free Chat model: FREE_CHAT_MODEL -> STRONG_MODEL -> DEFAULT_MODEL."""
    env_free_model = os.getenv("FREE_CHAT_MODEL", "").strip()
    if env_free_model:
        return env_free_model
    strong = str(getattr(llm_client, "strong_model", "") or "").strip()
    if strong:
        return strong
    return str(getattr(llm_client, "default_model", "") or "auto").strip() or "auto"


def normalize_free_session_id(raw_session_id: str | None) -> str:
    """Ensure every Free Chat session identifier is namespaced with `free_`."""
    clean = str(raw_session_id or "").strip()
    if not clean:
        return f"{FREE_SESSION_PREFIX}default"
    if clean.startswith(FREE_SESSION_PREFIX):
        return clean[:64]
    return f"{FREE_SESSION_PREFIX}{clean}"[:64]


def list_available_models(llm_client: OmniRouteClient) -> dict[str, Any]:
    """Fetch available models from OmniRoute `/v1/models` with Bearer auth and `.env` fallback."""
    free_model = os.getenv("FREE_CHAT_MODEL", "").strip()
    env_candidates: list[str] = []
    for candidate in (
        free_model,
        getattr(llm_client, "strong_model", None),
        getattr(llm_client, "fast_model", None),
        *(getattr(llm_client, "fallback_models", []) or []),
    ):
        name = str(candidate or "").strip()
        if name and name not in env_candidates:
            env_candidates.append(name)
    if not env_candidates:
        fallback_default = str(getattr(llm_client, "default_model", "") or "").strip()
        if fallback_default:
            env_candidates.append(fallback_default)

    default_model = resolve_free_chat_default_model(llm_client)

    remote_models: list[str] = []
    source = "env_fallback"
    try:
        sdk_client = getattr(llm_client, "client", None)
        models_api = getattr(sdk_client, "models", None)
        list_fn = getattr(models_api, "list", None)
        if models_api is not None and callable(list_fn):
            api_key = str(
                getattr(llm_client, "api_key", "") or os.getenv("OMNIROUTE_API_KEY", "")
            ).strip()
            call_kwargs: dict[str, Any] = {}
            if api_key:
                try:
                    sig = inspect.signature(list_fn)
                    if "extra_headers" in sig.parameters or any(
                        p.kind == inspect.Parameter.VAR_KEYWORD
                        for p in sig.parameters.values()
                    ):
                        call_kwargs["extra_headers"] = {
                            "Authorization": f"Bearer {api_key}"
                        }
                except (TypeError, ValueError):
                    pass
            listing = list_fn(**call_kwargs)
            items = getattr(listing, "data", None)
            if items is None and isinstance(listing, (list, tuple)):
                items = listing
            for item in items or []:
                model_id = (
                    item.get("id")
                    if isinstance(item, dict)
                    else getattr(item, "id", None)
                )
                clean_id = str(model_id or "").strip()
                if clean_id and clean_id not in remote_models:
                    remote_models.append(clean_id)
            if remote_models:
                source = "omniroute"
    except Exception:
        remote_models = []
        source = "env_fallback"

    combined: list[str] = []
    gemini_model = (
        str(getattr(llm_client, "gemini_vision_model", "") or "").strip()
        if getattr(llm_client, "gemini_configured", False)
        else ""
    )
    prioritized = [
        *( [free_model] if free_model else [] ),
        *( [gemini_model] if gemini_model else [] ),
        *remote_models,
        *env_candidates,
    ]
    for m in prioritized:
        if m and m not in combined:
            combined.append(m)

    if not combined:
        combined = [default_model]

    return {
        "source": source,
        "default_model": default_model,
        "count": len(combined),
        "models": combined,
    }


class FreeChatService:
    """Lightweight multi-turn general chat backed directly by OmniRouteClient + ChatHistoryStore."""

    def __init__(
        self,
        *,
        llm_client: OmniRouteClient,
        chat_history: ChatHistoryStore,
        audit_logger: AuditLogger | None = None,
        default_history_limit: int = DEFAULT_FREE_HISTORY_LIMIT,
    ) -> None:
        self.llm_client = llm_client
        self.chat_history = chat_history
        self.audit_logger = audit_logger
        self.default_history_limit = max(2, min(30, int(default_history_limit)))

    def send_message(
        self,
        *,
        message: str = "",
        session_id: str | None = None,
        model: str | None = None,
        provider: str = "default",
        system_prompt: str | None = None,
        history_limit: int | None = None,
        attachments: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Send a multi-turn general chat message without RAG, ScopeGuard, or report context."""
        norm_provider = str(provider or "default").strip().lower() or "default"
        if norm_provider not in {"default", "openrouter", "groq"}:
            raise ValueError("Geçersiz sağlayıcı. İzin verilen değerler: default, openrouter, groq.")

        text_docs, image_items, attachment_names = normalize_chat_attachments(attachments)
        clean_message = str(message or "").strip()
        if not clean_message and not attachment_names:
            raise ValueError("Mesaj içeriği veya en az bir dosya/görsel eki gereklidir.")
        effective_message = (
            clean_message or "Eklenen dosya ve görselleri incele ve açıkla."
        )

        norm_session = normalize_free_session_id(session_id)
        custom_prompt = str(system_prompt or "").strip()
        active_system_prompt = custom_prompt or DEFAULT_FREE_CHAT_SYSTEM_PROMPT
        explicit_model = str(model or "").strip()

        if norm_provider == "openrouter":
            if not bool(getattr(self.llm_client, "openrouter_configured", False)):
                raise ValueError("OPENROUTER_API_KEY .env dosyasında tanımlı değil.")
            primary_model = (
                explicit_model
                or str(getattr(self.llm_client, "openrouter_default_model", "") or "").strip()
                or os.getenv("OPENROUTER_DEFAULT_MODEL", "").strip()
                or "cognitivecomputations/dolphin-mistral-24b-venice-edition:free"
            )
            candidate_models: list[str] = [primary_model]
        elif norm_provider == "groq":
            if not bool(getattr(self.llm_client, "groq_configured", False)):
                raise ValueError("GROQ_API_KEY .env dosyasında tanımlı değil.")
            primary_model = (
                explicit_model
                or str(getattr(self.llm_client, "groq_default_model", "") or "").strip()
                or os.getenv("GROQ_DEFAULT_MODEL", "").strip()
                or "llama-3.3-70b-versatile"
            )
            candidate_models = [primary_model]
        else:
            env_free_model = os.getenv("FREE_CHAT_MODEL", "").strip()
            gemini_configured = bool(getattr(self.llm_client, "gemini_configured", False))
            gemini_vision = (
                str(getattr(self.llm_client, "gemini_vision_model", "") or "").strip()
                if (image_items and gemini_configured)
                else ""
            )
            # When images are attached and GEMINI_API_KEY is configured, prioritize Gemini Vision
            # unless the user explicitly specified a custom non-default model.
            primary_model = (
                explicit_model
                or gemini_vision
                or env_free_model
                or resolve_free_chat_default_model(self.llm_client)
            )

            # Build deduplicated candidate chain: primary -> (gemini vision if images) -> FALLBACK_MODELS -> STRONG/FAST
            candidate_models = []
            raw_fallbacks = list(getattr(self.llm_client, "fallback_models", []) or [])
            if not raw_fallbacks:
                env_fb = os.getenv("FALLBACK_MODELS", "").strip()
                if env_fb:
                    raw_fallbacks = [m.strip() for m in env_fb.split(",") if m.strip()]
            gemini_fallbacks = (
                ["gemini-3.5-flash-lite", "gemini-flash-latest"]
                if (image_items and gemini_configured)
                else []
            )
            for cand in (
                primary_model,
                gemini_vision,
                *gemini_fallbacks,
                env_free_model,
                *raw_fallbacks,
                str(getattr(self.llm_client, "strong_model", "") or "").strip(),
                str(getattr(self.llm_client, "fast_model", "") or "").strip(),
            ):
                if cand and cand not in candidate_models:
                    candidate_models.append(cand)

        prompt_parts = [effective_message]
        if text_docs:
            doc_chunks: list[str] = []
            for doc in text_docs:
                doc_chunks.append(
                    f"--- Eklenen Dosya: {doc['filename']} ---\n{doc['extracted_text']}"
                )
            prompt_parts.append("\n\n".join(doc_chunks))
        if image_items:
            img_names = ", ".join(item["filename"] for item in image_items)
            prompt_parts.append(f"[Eklenen Görseller: {img_names}]")
        composed_user_prompt = "\n\n".join(prompt_parts)

        limit = max(
            1,
            min(30, int(history_limit or self.default_history_limit)),
        )

        # Load recent multi-turn history strictly for this free_* session
        recent_turns = self.chat_history.get_history(session_id=norm_session, limit=limit)
        history_messages: list[dict[str, str]] = []
        for idx, msg in enumerate(recent_turns):
            if msg.role not in {"user", "assistant"} or not msg.message.strip():
                continue
            max_chars = 4500 if idx >= len(recent_turns) - 2 else 1800
            history_messages.append(
                {
                    "role": msg.role,
                    "content": msg.message[:max_chars],
                }
            )

        tried_models: set[str] = set()
        answer = ""
        selected_model = primary_model
        fallback_used = False
        last_error: Exception | None = None

        for candidate in candidate_models:
            if candidate in tried_models:
                continue
            chat_kwargs: dict[str, Any] = {
                "system_prompt": active_system_prompt,
                "user_prompt": composed_user_prompt,
                "model": candidate,
                "tier": None,
                "agent_name": "free_chat",
                "target": f"free_chat:{norm_session}",
            }
            if norm_provider in {"openrouter", "groq"}:
                chat_kwargs["provider"] = norm_provider
            if history_messages:
                chat_kwargs["history_messages"] = history_messages
            if image_items:
                chat_kwargs["image_blocks"] = image_items

            try:
                raw_reply = self.llm_client.chat(**chat_kwargs)
                for attempted in getattr(self.llm_client, "last_attempted_models", []) or [candidate]:
                    tried_models.add(str(attempted))
                tried_models.add(candidate)

                cleaned_reply = str(raw_reply or "").strip()
                if cleaned_reply:
                    answer = cleaned_reply
                    selected_model = str(
                        getattr(self.llm_client, "last_model", "") or candidate
                    )
                    fallback_used = (selected_model != primary_model) or bool(
                        getattr(self.llm_client, "last_fallback_used", False)
                    )
                    break

                last_error = RuntimeError(f"Model '{candidate}' boş yanıt döndürdü.")
            except Exception as exc:
                last_error = exc
                for attempted in getattr(self.llm_client, "last_attempted_models", []) or [candidate]:
                    tried_models.add(str(attempted))
                tried_models.add(candidate)

            remaining = [m for m in candidate_models if m not in tried_models]
            if remaining and self.audit_logger is not None:
                self.audit_logger.log_event(
                    agent_name="free_chat",
                    action="free_chat_fallback",
                    target=f"free_chat:{norm_session}",
                    status="FALLBACK",
                    details={
                        "failed_model": candidate,
                        "next_model": remaining[0],
                        "error_type": type(last_error).__name__ if last_error else "EmptyResponse",
                    },
                )

        if not answer:
            if last_error is not None:
                raise last_error
            raise RuntimeError("Hiçbir modelden geçerli yanıt alınamadı.")

        raw_usage = getattr(self.llm_client, "last_usage", None)
        token_usage = (
            {
                "prompt_tokens": int(raw_usage.get("prompt_tokens", 0)),
                "completion_tokens": int(raw_usage.get("completion_tokens", 0)),
                "total_tokens": int(raw_usage.get("total_tokens", 0)),
            }
            if isinstance(raw_usage, dict)
            else {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
        )

        stored_user_message = effective_message
        if attachment_names:
            stored_user_message = (
                f"{effective_message}\n[Ekler ({len(attachment_names)}): {', '.join(attachment_names)}]"
            )

        self.chat_history.add_message(
            session_id=norm_session,
            role="user",
            message=stored_user_message,
            model=selected_model,
            total_tokens=token_usage["prompt_tokens"],
        )
        self.chat_history.add_message(
            session_id=norm_session,
            role="assistant",
            message=answer,
            model=selected_model,
            total_tokens=token_usage["total_tokens"],
        )

        if self.audit_logger is not None:
            self.audit_logger.log_event(
                agent_name="free_chat",
                action="free_chat_turn",
                target=f"free_chat:{norm_session}",
                status="COMPLETED",
                details={
                    "session_id": norm_session,
                    "provider": norm_provider,
                    "model": selected_model,
                    "fallback_used": fallback_used,
                    "history_turns_sent": len(history_messages),
                    "custom_system_prompt_used": bool(custom_prompt),
                    "attachments_count": len(attachment_names),
                    "total_tokens": token_usage["total_tokens"],
                },
            )

        return {
            "status": "SUCCESS",
            "session_id": norm_session,
            "provider": norm_provider,
            "answer": answer,
            "model": selected_model,
            "model_fallback_used": fallback_used,
            "history_turns_sent": len(history_messages),
            "custom_system_prompt_used": bool(custom_prompt),
            "attachments_count": len(attachment_names),
            "attachment_names": attachment_names,
            "token_usage": token_usage,
        }
