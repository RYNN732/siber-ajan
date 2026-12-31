"""Core modules for scope enforcement, audit logging, memory, and LLM communication."""

from src.core.audit import AuditEvent, AuditLogger
from src.core.llm_client import OmniRouteClient
from src.core.memory import KnowledgeBase, MemoryEntry
from src.core.scope import ScopeGuard, ScopeViolationError

__all__ = [
    "AuditEvent",
    "AuditLogger",
    "KnowledgeBase",
    "MemoryEntry",
    "OmniRouteClient",
    "ScopeGuard",
    "ScopeViolationError",
]
