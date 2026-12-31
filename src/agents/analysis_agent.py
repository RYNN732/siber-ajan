"""Specialist agent for passive security report/log parsing and configuration hardening audits."""

from __future__ import annotations

import json
from typing import Any

from src.agents.base import AgentResult, BaseAgent
from src.core.audit import AuditLogger
from src.core.llm_client import OmniRouteClient
from src.tools.base import ToolRegistry
from src.tools.cloud_auditor import CloudContainerAuditor
from src.tools.config_auditor import ConfigHardeningAuditor
from src.tools.dependency_auditor import DependencySupplyChainAuditor
from src.tools.dependency_scanner import DependencyVulnerabilityScanner
from src.tools.report_parser import PassiveReportParser


class DefensiveAnalysisAgent(BaseAgent):
    """Runs PassiveReportParser and/or ConfigHardeningAuditor via ToolRegistry."""

    def __init__(
        self,
        tool_registry: ToolRegistry | None = None,
        llm_client: OmniRouteClient | None = None,
        audit_logger: AuditLogger | None = None,
    ) -> None:
        super().__init__(llm_client=llm_client, audit_logger=audit_logger)
        if tool_registry is None:
            tool_registry = ToolRegistry()
        self._ensure_tools_registered(tool_registry)
        self.tool_registry = tool_registry

    def _ensure_tools_registered(self, registry: ToolRegistry) -> None:
        registered_names = {item["name"] for item in registry.list_tools()}
        if "passive_report_parser" not in registered_names:
            registry.register(PassiveReportParser(audit_logger=self.audit_logger))
        if "config_hardening_auditor" not in registered_names:
            registry.register(ConfigHardeningAuditor(audit_logger=self.audit_logger))
        if "cloud_container_auditor" not in registered_names:
            registry.register(CloudContainerAuditor(audit_logger=self.audit_logger))
        if "dependency_supply_chain_auditor" not in registered_names:
            registry.register(DependencySupplyChainAuditor(audit_logger=self.audit_logger))
        if "dependency_vulnerability_scanner" not in registered_names:
            registry.register(DependencyVulnerabilityScanner(audit_logger=self.audit_logger))

    @property
    def name(self) -> str:
        return "defensive_analysis_agent"

    @property
    def role(self) -> str:
        return "Passive Security Report & Configuration Hardening Analyst"

    def execute(self, context: dict[str, Any]) -> AgentResult:
        report_path = context.get("report_path")
        config_path = context.get("config_path")
        cloud_path = context.get("cloud_path")
        deps_path = context.get("deps_path")
        sca_path = context.get("sca_path")
        task = str(
            context.get("task")
            or "Defensive passive report / configuration / cloud / dependency & SCA analysis"
        )

        if not report_path and not config_path and not cloud_path and not deps_path and not sca_path:
            self.audit_logger.log_event(
                agent_name=self.name,
                action="execute",
                target="none",
                status="SKIPPED",
                details={
                    "reason": "Neither report_path, config_path, cloud_path, deps_path, nor sca_path provided."
                },
            )
            return AgentResult(
                agent_name=self.name,
                task=task,
                status="SKIPPED",
                summary="Analiz edilecek rapor, yapılandırma, bulut veya bağımlılık yolu verilmediği için ajan atlandı.",
                findings=[],
                metadata={"reason": "missing_defensive_target_path"},
            )

        target_label = str(report_path or config_path or cloud_path or deps_path or sca_path)
        self.audit_logger.log_event(
            agent_name=self.name,
            action="execute",
            target=target_label,
            status="STARTED",
            details={
                "report_path": report_path,
                "config_path": config_path,
                "cloud_path": cloud_path,
                "deps_path": deps_path,
                "sca_path": sca_path,
                "task": task,
            },
        )

        combined_findings: list[dict[str, Any]] = []
        tools_executed: list[str] = []
        raw_outputs: list[str] = []
        sbom_summary: dict[str, Any] | None = None
        total_duration_ms = 0

        plan: list[tuple[str, str]] = []
        if report_path:
            plan.append(("passive_report_parser", str(report_path)))
        if config_path:
            plan.append(("config_hardening_auditor", str(config_path)))
        if cloud_path:
            plan.append(("cloud_container_auditor", str(cloud_path)))
        if deps_path:
            plan.append(("dependency_supply_chain_auditor", str(deps_path)))
        if sca_path:
            plan.append(("dependency_vulnerability_scanner", str(sca_path)))

        for tool_name, path_arg in plan:
            try:
                tool = self.tool_registry.get_tool(tool_name)
                tool_result = tool.run(path_arg)
            except Exception as exc:
                self.audit_logger.log_event(
                    agent_name=self.name,
                    action="execute",
                    target=path_arg,
                    status="FAILED",
                    details={"tool": tool_name, "error": str(exc)},
                )
                return AgentResult(
                    agent_name=self.name,
                    task=task,
                    status="FAILED",
                    summary=f"'{tool_name}' aracı çalıştırılamadı: {exc}",
                    findings=[],
                    metadata={"failed_tool": tool_name, "error": str(exc)},
                )

            if not tool_result.success:
                self.audit_logger.log_event(
                    agent_name=self.name,
                    action="execute",
                    target=path_arg,
                    status="FAILED",
                    details={"tool": tool_name, "error": tool_result.error},
                )
                return AgentResult(
                    agent_name=self.name,
                    task=task,
                    status="FAILED",
                    summary=f"'{tool_name}' analizi başarısız: {tool_result.error}",
                    findings=[],
                    metadata={
                        "failed_tool": tool_name,
                        "target": path_arg,
                        "error": tool_result.error,
                    },
                )

            tools_executed.append(tool_name)
            total_duration_ms += tool_result.duration_ms
            if tool_result.raw_output:
                raw_outputs.append(tool_result.raw_output)
                if tool_name == "dependency_supply_chain_auditor":
                    try:
                        parsed_sbom = json.loads(tool_result.raw_output)
                        if isinstance(parsed_sbom, dict):
                            sbom_summary = parsed_sbom
                    except json.JSONDecodeError:
                        pass
            combined_findings.extend(
                {**finding, "source_agent": self.name, "source_tool": tool_name}
                for finding in tool_result.findings
            )

        self.audit_logger.log_event(
            agent_name=self.name,
            action="execute",
            target=target_label,
            status="COMPLETED",
            details={
                "tools_executed": tools_executed,
                "findings_count": len(combined_findings),
                "duration_ms": total_duration_ms,
            },
        )

        return AgentResult(
            agent_name=self.name,
            task=task,
            status="SUCCESS",
            summary=(
                f"Savunma analizi tamamlandı ({', '.join(tools_executed)}); "
                f"{len(combined_findings)} bulgu toplandı."
            ),
            findings=combined_findings,
            metadata={
                "report_path": report_path,
                "config_path": config_path,
                "cloud_path": cloud_path,
                "deps_path": deps_path,
                "sbom": sbom_summary,
                "tools_executed": tools_executed,
                "duration_ms": total_duration_ms,
                "findings_count": len(combined_findings),
                "raw_output": "\n\n".join(raw_outputs),
            },
        )
