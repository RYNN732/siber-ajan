"""Specialist agent for static source code security analysis."""

from __future__ import annotations

from typing import Any

from src.agents.base import AgentResult, BaseAgent
from src.core.audit import AuditLogger
from src.core.llm_client import OmniRouteClient
from src.tools.base import ToolRegistry
from src.tools.code_scanner import CodeSecurityScanner


class SourceCodeAnalysisAgent(BaseAgent):
    """Runs CodeSecurityScanner via ToolRegistry and returns contextual findings."""

    def __init__(
        self,
        tool_registry: ToolRegistry | None = None,
        llm_client: OmniRouteClient | None = None,
        audit_logger: AuditLogger | None = None,
    ) -> None:
        super().__init__(llm_client=llm_client, audit_logger=audit_logger)
        if tool_registry is None:
            tool_registry = ToolRegistry()
            tool_registry.register(CodeSecurityScanner(audit_logger=self.audit_logger))
        self.tool_registry = tool_registry

    @property
    def name(self) -> str:
        return "source_code_analysis_agent"

    @property
    def role(self) -> str:
        return "Static Source Code Security Analyst"

    def execute(self, context: dict[str, Any]) -> AgentResult:
        scan_path = context.get("scan_path")
        task = str(context.get("task") or f"Static code security scan ({scan_path})")

        if not scan_path:
            self.audit_logger.log_event(
                agent_name=self.name,
                action="execute",
                target="none",
                status="SKIPPED",
                details={"reason": "No scan_path provided in context."},
            )
            return AgentResult(
                agent_name=self.name,
                task=task,
                status="SKIPPED",
                summary="Kaynak kodu tarama yolu verilmediği için ajan atlandı.",
                findings=[],
                metadata={"reason": "missing_scan_path"},
            )

        self.audit_logger.log_event(
            agent_name=self.name,
            action="execute",
            target=str(scan_path),
            status="STARTED",
            details={"task": task},
        )

        try:
            scanner = self.tool_registry.get_tool("code_security_scanner")
            tool_result = scanner.run(str(scan_path))
        except Exception as exc:
            self.audit_logger.log_event(
                agent_name=self.name,
                action="execute",
                target=str(scan_path),
                status="FAILED",
                details={"error": str(exc)},
            )
            return AgentResult(
                agent_name=self.name,
                task=task,
                status="FAILED",
                summary=f"Kaynak kodu tarayıcı çalıştırılamadı: {exc}",
                findings=[],
                metadata={"scan_path": str(scan_path), "error": str(exc)},
            )

        if not tool_result.success:
            self.audit_logger.log_event(
                agent_name=self.name,
                action="execute",
                target=str(scan_path),
                status="FAILED",
                details={"error": tool_result.error},
            )
            return AgentResult(
                agent_name=self.name,
                task=task,
                status="FAILED",
                summary=f"Kaynak kodu taraması başarısız: {tool_result.error}",
                findings=[],
                metadata={
                    "scan_path": str(scan_path),
                    "tool_name": tool_result.tool_name,
                    "duration_ms": tool_result.duration_ms,
                    "error": tool_result.error,
                },
            )

        enriched_findings = [
            {**finding, "source_agent": self.name} for finding in tool_result.findings
        ]

        self.audit_logger.log_event(
            agent_name=self.name,
            action="execute",
            target=str(scan_path),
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
                f"'{scan_path}' dizininde statik analiz tamamlandı; "
                f"{len(enriched_findings)} ham bulgu toplandı."
            ),
            findings=enriched_findings,
            metadata={
                "scan_path": str(scan_path),
                "tool_name": tool_result.tool_name,
                "duration_ms": tool_result.duration_ms,
                "raw_output": tool_result.raw_output,
                "findings_count": len(enriched_findings),
            },
        )
