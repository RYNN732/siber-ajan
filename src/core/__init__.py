"""Core modules for scope enforcement, audit logging, memory, chat history, seeder, and LLM."""

from src.core.audit import AuditEvent, AuditLogger
from src.core.auth import AuthManager, SESSION_COOKIE_NAME, hash_password, verify_password
from src.core.chat_history import ChatHistoryStore, ChatMessage
from src.core.kb_seeder import (
    METHODOLOGY_ENTRIES,
    get_all_methodology_entries,
    load_markdown_methodologies,
    seed_knowledge_base,
)
from src.core.llm_client import OmniRouteClient
from src.core.memory import KnowledgeBase, MemoryEntry
from src.core.scope import ScopeGuard, ScopeViolationError
from src.core.security_guard import (
    PROMPT_INJECTION_GUARD_RULE,
    SecurityGuard,
    SecurityGuardError,
)

__all__ = [
    "AuditEvent",
    "AuditLogger",
    "AuthManager",
    "ChatHistoryStore",
    "ChatMessage",
    "KnowledgeBase",
    "METHODOLOGY_ENTRIES",
    "MemoryEntry",
    "OmniRouteClient",
    "PROMPT_INJECTION_GUARD_RULE",
    "SESSION_COOKIE_NAME",
    "ScopeGuard",
    "ScopeViolationError",
    "SecurityGuard",
    "SecurityGuardError",
    "hash_password",
    "seed_knowledge_base",
    "verify_password",
]
