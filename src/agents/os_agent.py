"""Specialist agent for Linux & Windows OS hardening and PowerShell security auditing."""

from __future__ import annotations

from typing import Any

from src.agents.base import AgentResult, BaseAgent
from src.core.audit import AuditLogger
from src.core.llm_client import OmniRouteClient
from src.tools.base import ToolRegistry
from src.tools.os_hardening_auditor import OSSecurityAuditor


class OSSecurityAgent(BaseAgent):
    """Runs OSSecurityAuditor via ToolRegistry and returns contextual findings."""

    def __init__(
        self,
        tool_registry: ToolRegistry | None = None,
        llm_client: OmniRouteClient | None = None,
        audit_logger: AuditLogger | None = None,
    ) -> None:
        super().__init__(llm_client=llm_client, audit_logger=audit_logger)
        if tool_registry is None:
            tool_registry = ToolRegistry()
        registered = {item["name"] for item in tool_registry.list_tools()}
        if "os_security_auditor" not in registered:
            tool_registry.register(OSSecurityAuditor(audit_logger=self.audit_logger))
        self.tool_registry = tool_registry

    @property
    def name(self) -> str:
        return "os_security_agent"

    @property
    def role(self) -> str:
        return "Linux & Windows OS Hardening Analyst"

    def execute(self, context: dict[str, Any]) -> AgentResult:
        os_path = context.get("os_path")
        task = str(context.get("task") or f"OS hardening & script audit ({os_path})")

        if not os_path:
            self.audit_logger.log_event(
                agent_name=self.name,
                action="execute",
                target="none",
                status="SKIPPED",
                details={"reason": "No os_path provided in context."},
            )
            return AgentResult(
                agent_name=self.name,
                task=task,
                status="SKIPPED",
                summary="İşletim sistemi denetimi için yol verilmediği için ajan atlandı.",
                findings=[],
                metadata={"reason": "missing_os_path"},
            )

        self.audit_logger.log_event(
            agent_name=self.name,
            action="execute",
            target=str(os_path),
            status="STARTED",
            details={"task": task},
        )

        try:
            auditor = self.tool_registry.get_tool("os_security_auditor")
            tool_result = auditor.run(str(os_path))
        except Exception as exc:
            self.audit_logger.log_event(
                agent_name=self.name,
                action="execute",
                target=str(os_path),
                status="FAILED",
                details={"error": str(exc)},
            )
            return AgentResult(
                agent_name=self.name,
                task=task,
                status="FAILED",
                summary=f"İşletim sistemi denetçisi çalıştırılamadı: {exc}",
                findings=[],
                metadata={"os_path": str(os_path), "error": str(exc)},
            )

        if not tool_result.success:
            self.audit_logger.log_event(
                agent_name=self.name,
                action="execute",
                target=str(os_path),
                status="FAILED",
                details={"error": tool_result.error},
            )
            return AgentResult(
                agent_name=self.name,
                task=task,
                status="FAILED",
                summary=f"İşletim sistemi denetimi başarısız: {tool_result.error}",
                findings=[],
                metadata={
                    "os_path": str(os_path),
                    "tool_name": tool_result.tool_name,
                    "error": tool_result.error,
                },
            )

        enriched_findings = [
            {**finding, "source_agent": self.name, "source_tool": tool_result.tool_name}
            for finding in tool_result.findings
        ]

        self.audit_logger.log_event(
            agent_name=self.name,
            action="execute",
            target=str(os_path),
            status="COMPLETED",
            details={
                "findings_count": len(enriched_findings),
                "duration_ms": tool_result.duration_ms,
            },
        )

        return AgentResult(
            agent_name=self.name,
            task=task,
            status="SUCCESS",
            summary=(
                f"'{os_path}' üzerinde Linux/Windows sertleştirme denetimi tamamlandı; "
                f"{len(enriched_findings)} bulgu toplandı."
            ),
            findings=enriched_findings,
            metadata={
                "os_path": str(os_path),
                "tool_name": tool_result.tool_name,
                "duration_ms": tool_result.duration_ms,
                "findings_count": len(enriched_findings),
                "raw_output": tool_result.raw_output,
            },
        )
