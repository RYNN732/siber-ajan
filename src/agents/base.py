"""Base abstractions and result schema for the multi-agent architecture."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Literal

from pydantic import BaseModel, Field

from src.core.audit import AuditLogger
from src.core.llm_client import OmniRouteClient


class AgentResult(BaseModel):
    """Standardized output contract returned by every agent."""

    agent_name: str
    task: str
    status: Literal["SUCCESS", "FAILED", "SKIPPED"]
    summary: str = ""
    findings: list[dict[str, Any]] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class BaseAgent(ABC):
    """Abstract base class for all autonomous agents in the system."""

    def __init__(
        self,
        llm_client: OmniRouteClient | None = None,
        audit_logger: AuditLogger | None = None,
    ) -> None:
        self._audit_logger = audit_logger or AuditLogger()
        self._llm_client = llm_client or OmniRouteClient(audit_logger=self._audit_logger)

    def _read_last_token_usage(self) -> dict[str, int]:
        """Safely read last token usage dict from llm_client (handles mocked clients)."""
        raw = getattr(self._llm_client, "last_usage", None)
        if not isinstance(raw, dict):
            return {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
        result: dict[str, int] = {}
        for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
            val = raw.get(key, 0)
            result[key] = val if isinstance(val, int) and not isinstance(val, bool) else 0
        return result

    @property
    @abstractmethod
    def name(self) -> str:
        """Unique identifier name of the agent."""

    @property
    @abstractmethod
    def role(self) -> str:
        """Short description of the agent's specialized role."""

    @property
    def llm_client(self) -> OmniRouteClient:
        """OmniRoute LLM client assigned to this agent."""
        return self._llm_client

    @property
    def audit_logger(self) -> AuditLogger:
        """AuditLogger instance recording this agent's actions."""
        return self._audit_logger

    @abstractmethod
    def execute(self, context: dict[str, Any]) -> AgentResult:
        """Run the agent's workflow using shared ``context`` and return :class:`AgentResult`."""
