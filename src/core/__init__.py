"""Core modules for scope enforcement, audit logging, memory, chat history, and LLM communication."""

from src.core.audit import AuditEvent, AuditLogger
from src.core.chat_history import ChatHistoryStore, ChatMessage
from src.core.llm_client import OmniRouteClient
from src.core.memory import KnowledgeBase, MemoryEntry
from src.core.scope import ScopeGuard, ScopeViolationError

__all__ = [
    "AuditEvent",
    "AuditLogger",
    "ChatHistoryStore",
    "ChatMessage",
    "KnowledgeBase",
    "MemoryEntry",
    "OmniRouteClient",
    "ScopeGuard",
    "ScopeViolationError",
]
