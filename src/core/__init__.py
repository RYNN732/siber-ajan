"""Core modules for scope enforcement, audit logging, memory, chat history, seeder, and LLM."""

from src.core.audit import AuditEvent, AuditLogger
from src.core.auth import (
    API_KEY_HEADER_NAME,
    AuthManager,
    SESSION_COOKIE_NAME,
    VALID_ROLES,
    hash_password,
    is_role_authorized,
    verify_password,
)
from src.core.chat_history import ChatHistoryStore, ChatMessage
from src.core.job_manager import JobManager, JobRecord
from src.core.kb_seeder import (
    METHODOLOGY_ENTRIES,
    get_all_methodology_entries,
    load_markdown_methodologies,
    seed_knowledge_base,
)
from src.core.llm_client import OmniRouteClient
from src.core.memory import KnowledgeBase, MemoryEntry
from src.core.notifier import SSRFBlockedError, WebhookNotifier
from src.core.policy import (
    PolicyGate,
    SuppressionRecord,
    SuppressionStore,
    compute_finding_fingerprint,
)
from src.core.scheduler import ScanScheduler, ScheduleRecord
from src.core.scope import ScopeGuard, ScopeViolationError
from src.core.security_guard import (
    PROMPT_INJECTION_GUARD_RULE,
    SecurityGuard,
    SecurityGuardError,
)

__all__ = [
    "API_KEY_HEADER_NAME",
    "AuditEvent",
    "AuditLogger",
    "AuthManager",
    "ChatHistoryStore",
    "ChatMessage",
    "JobManager",
    "JobRecord",
    "KnowledgeBase",
    "METHODOLOGY_ENTRIES",
    "MemoryEntry",
    "OmniRouteClient",
    "PROMPT_INJECTION_GUARD_RULE",
    "PolicyGate",
    "SESSION_COOKIE_NAME",
    "SSRFBlockedError",
    "ScanScheduler",
    "ScheduleRecord",
    "ScopeGuard",
    "ScopeViolationError",
    "SecurityGuard",
    "SecurityGuardError",
    "SuppressionRecord",
    "SuppressionStore",
    "VALID_ROLES",
    "WebhookNotifier",
    "compute_finding_fingerprint",
    "hash_password",
    "is_role_authorized",
    "seed_knowledge_base",
    "verify_password",
]
