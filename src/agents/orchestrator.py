"""Orchestrator agent coordinating specialist, verification, and reporting agents."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from src.agents.analysis_agent import DefensiveAnalysisAgent
from src.agents.base import AgentResult, BaseAgent
from src.agents.code_agent import SourceCodeAnalysisAgent
from src.agents.forensics_agent import DigitalForensicsAgent
from src.agents.os_agent import OSSecurityAgent
from src.agents.reporting_agent import ReportingAgent
from src.agents.verification_agent import VerificationAgent
from src.core.audit import AuditLogger
from src.core.llm_client import OmniRouteClient
from src.core.memory import KnowledgeBase
from src.tools.base import ToolRegistry
from src.tools.cloud_auditor import CloudContainerAuditor
from src.tools.code_scanner import CodeSecurityScanner
from src.tools.config_auditor import ConfigHardeningAuditor
from src.tools.dependency_auditor import DependencySupplyChainAuditor
from src.tools.forensics_analyzer import ForensicsArtifactAnalyzer
from src.tools.os_hardening_auditor import OSSecurityAuditor
from src.tools.report_parser import PassiveReportParser


class OrchestratorAgent(BaseAgent):
    """Coordinates the multi-agent pipeline: Specialists -> Verification -> Reporting."""

    def __init__(
        self,
        llm_client: OmniRouteClient | None = None,
        audit_logger: AuditLogger | None = None,
        tool_registry: ToolRegistry | None = None,
        specialists: list[BaseAgent] | None = None,
        verification_agent: VerificationAgent | None = None,
        reporting_agent: ReportingAgent | None = None,
        knowledge_base: KnowledgeBase | None = None,
        *,
        use_llm: bool = True,
    ) -> None:
        super().__init__(llm_client=llm_client, audit_logger=audit_logger)

        self.knowledge_base = knowledge_base or KnowledgeBase(
            db_path=self.audit_logger.db_path.parent / "memory.db"
        )

        if tool_registry is None:
            tool_registry = ToolRegistry()
        registered = {item["name"] for item in tool_registry.list_tools()}
        if "code_security_scanner" not in registered:
            tool_registry.register(CodeSecurityScanner(audit_logger=self.audit_logger))
        if "passive_report_parser" not in registered:
            tool_registry.register(PassiveReportParser(audit_logger=self.audit_logger))
        if "config_hardening_auditor" not in registered:
            tool_registry.register(ConfigHardeningAuditor(audit_logger=self.audit_logger))
        if "cloud_container_auditor" not in registered:
            tool_registry.register(CloudContainerAuditor(audit_logger=self.audit_logger))
        if "forensics_artifact_analyzer" not in registered:
            tool_registry.register(ForensicsArtifactAnalyzer(audit_logger=self.audit_logger))
        if "os_security_auditor" not in registered:
            tool_registry.register(OSSecurityAuditor(audit_logger=self.audit_logger))
        if "dependency_supply_chain_auditor" not in registered:
            tool_registry.register(DependencySupplyChainAuditor(audit_logger=self.audit_logger))
        self.tool_registry = tool_registry

        self.specialists: list[BaseAgent] = (
            list(specialists)
            if specialists is not None
            else [
                SourceCodeAnalysisAgent(
                    tool_registry=self.tool_registry,
                    llm_client=self.llm_client,
                    audit_logger=self.audit_logger,
                ),
                DefensiveAnalysisAgent(
                    tool_registry=self.tool_registry,
                    llm_client=self.llm_client,
                    audit_logger=self.audit_logger,
                ),
                DigitalForensicsAgent(
                    tool_registry=self.tool_registry,
                    llm_client=self.llm_client,
                    audit_logger=self.audit_logger,
                ),
                OSSecurityAgent(
                    tool_registry=self.tool_registry,
                    llm_client=self.llm_client,
                    audit_logger=self.audit_logger,
                ),
            ]
        )
        self.verification_agent = verification_agent or VerificationAgent(
            llm_client=self.llm_client,
            audit_logger=self.audit_logger,
            knowledge_base=self.knowledge_base,
            use_llm=use_llm,
        )
        self.reporting_agent = reporting_agent or ReportingAgent(
            llm_client=self.llm_client,
            audit_logger=self.audit_logger,
            use_llm=use_llm,
        )

    @property
    def name(self) -> str:
        return "orchestrator_agent"

    @property
    def role(self) -> str:
        return "Multi-Agent Security Workflow Orchestrator"

    def select_specialists(self, context: dict[str, Any]) -> list[BaseAgent]:
        """Select only the specialist agents relevant to the incoming task context."""
        scan_path = context.get("scan_path")
        report_path = context.get("report_path")
        config_path = context.get("config_path")
        cloud_path = context.get("cloud_path")
        deps_path = context.get("deps_path")
        sca_path = context.get("sca_path")
        forensics_path = context.get("forensics_path")
        os_path = context.get("os_path")
        task_text = str(context.get("task") or "").lower()
        target = context.get("target")

        needs_code_scan = bool(scan_path)
        if not needs_code_scan and target:
            target_path = Path(str(target))
            if target_path.exists() and any(
                keyword in task_text for keyword in ("code", "kod", "sast", "statik")
            ):
                needs_code_scan = True

        needs_defensive_analysis = bool(
            report_path or config_path or cloud_path or deps_path or sca_path
        )
        if not needs_defensive_analysis and target:
            target_path = Path(str(target))
            if target_path.exists() and any(
                keyword in task_text
                for keyword in (
                    "sarif",
                    "log",
                    "report",
                    "rapor",
                    "config",
                    "hardening",
                    "yapılandırma",
                    "cloud",
                    "bulut",
                    "iam",
                    "compose",
                    "kubernetes",
                    "k8s",
                    "container",
                    "deps",
                    "dependency",
                    "bağımlılık",
                    "sbom",
                    "supply",
                )
            ):
                needs_defensive_analysis = True

        needs_forensics = bool(forensics_path)
        if not needs_forensics and target:
            target_path = Path(str(target))
            if target_path.is_file() and any(
                keyword in task_text
                for keyword in ("forensics", "adli", "ioc", "entropy", "entropi", "artifact")
            ):
                needs_forensics = True

        needs_os_audit = bool(os_path)
        if not needs_os_audit and target:
            target_path = Path(str(target))
            if target_path.exists() and any(
                keyword in task_text
                for keyword in (
                    "sysctl",
                    "sudoers",
                    "cron",
                    "powershell",
                    "registry",
                    "secpol",
                    "linux",
                    "windows",
                )
            ):
                needs_os_audit = True

        selected: list[BaseAgent] = []
        for agent in self.specialists:
            if isinstance(agent, SourceCodeAnalysisAgent):
                if needs_code_scan:
                    selected.append(agent)
            elif isinstance(agent, DefensiveAnalysisAgent):
                if needs_defensive_analysis:
                    selected.append(agent)
            elif isinstance(agent, DigitalForensicsAgent):
                if needs_forensics:
                    selected.append(agent)
            elif isinstance(agent, OSSecurityAgent):
                if needs_os_audit:
                    selected.append(agent)
            else:
                should_run = getattr(agent, "should_run", None)
                if callable(should_run):
                    if should_run(context):
                        selected.append(agent)
                else:
                    selected.append(agent)
        return selected

    def execute(self, context: dict[str, Any]) -> AgentResult:
        """Run the orchestrated workflow and audit every stage."""
        working_context = dict(context)
        is_full_audit = bool(working_context.get("full_audit")) or bool(
            working_context.get("full_audit_path")
        )
        if is_full_audit:
            project_path = str(
                working_context.get("full_audit_path")
                or working_context.get("scan_path")
                or working_context.get("target")
                or ""
            ).strip()
            if not project_path or not Path(project_path).exists():
                error_msg = f"Full-audit proje yolu bulunamadı: '{project_path}'"
                self.audit_logger.log_event(
                    agent_name=self.name,
                    action="orchestration",
                    target=project_path or "unknown",
                    status="FAILED",
                    details={"error": error_msg, "full_audit": True},
                )
                return AgentResult(
                    agent_name=self.name,
                    task=str(working_context.get("task") or "Full defensive security audit"),
                    status="FAILED",
                    summary=error_msg,
                    findings=[],
                    metadata={"full_audit": True, "error": error_msg},
                )
            # Wire all core defensive project domains (Kod + Config + Bulut + Bağımlılık + SCA)
            working_context["full_audit"] = True
            working_context["full_audit_path"] = project_path
            for key in ("scan_path", "config_path", "cloud_path", "deps_path", "sca_path", "target"):
                if not working_context.get(key):
                    working_context[key] = project_path

        target = str(
            working_context.get("full_audit_path")
            or working_context.get("scan_path")
            or working_context.get("report_path")
            or working_context.get("config_path")
            or working_context.get("cloud_path")
            or working_context.get("deps_path")
            or working_context.get("forensics_path")
            or working_context.get("os_path")
            or working_context.get("target")
            or "unknown"
        )
        default_task = (
            f"Comprehensive full security audit ({target})"
            if is_full_audit
            else f"Multi-agent security analysis ({target})"
        )
        task = str(working_context.get("task") or default_task)
        working_context["task"] = task

        self.audit_logger.log_event(
            agent_name=self.name,
            action="orchestration",
            target=target,
            status="STARTED",
            details={"task": task},
        )

        # Stage 0: Retrieve historical verified findings for this target from KnowledgeBase
        history_entries = self.knowledge_base.get_target_history(target)
        historical_context = [entry.model_dump() for entry in history_entries]
        working_context["historical_context"] = historical_context
        self.audit_logger.log_event(
            agent_name=self.name,
            action="memory_lookup",
            target=target,
            status="COMPLETED",
            details={"historical_entries_count": len(historical_context)},
        )

        # Stage 1: Plan & select specialist agents
        selected_specialists = self.select_specialists(working_context)
        selected_names = [agent.name for agent in selected_specialists]
        skipped_names = [
            agent.name for agent in self.specialists if agent.name not in selected_names
        ]

        self.audit_logger.log_event(
            agent_name=self.name,
            action="agent_selection",
            target=target,
            status="COMPLETED",
            details={
                "selected_specialists": selected_names,
                "skipped_specialists": skipped_names,
            },
        )

        stage_results: list[dict[str, Any]] = []
        executed_agents: list[str] = []
        collected_findings: list[dict[str, Any]] = list(working_context.get("findings", []))

        # Stage 2: Run selected specialist agents
        for specialist in selected_specialists:
            self.audit_logger.log_event(
                agent_name=self.name,
                action="specialist_stage",
                target=target,
                status="STARTED",
                details={"specialist": specialist.name},
            )
            specialist_result = specialist.execute(working_context)
            executed_agents.append(specialist.name)
            stage_results.append(specialist_result.model_dump())

            if specialist_result.status == "FAILED":
                self.audit_logger.log_event(
                    agent_name=self.name,
                    action="specialist_stage",
                    target=target,
                    status="FAILED",
                    details={
                        "specialist": specialist.name,
                        "summary": specialist_result.summary,
                    },
                )
                self.audit_logger.log_event(
                    agent_name=self.name,
                    action="orchestration",
                    target=target,
                    status="FAILED",
                    details={"failed_agent": specialist.name},
                )
                return AgentResult(
                    agent_name=self.name,
                    task=task,
                    status="FAILED",
                    summary=f"Uzman ajan '{specialist.name}' başarısız oldu: {specialist_result.summary}",
                    findings=[],
                    metadata={
                        "executed_agents": executed_agents,
                        "skipped_agents": skipped_names,
                        "stage_results": stage_results,
                    },
                )

            collected_findings.extend(specialist_result.findings)
            self.audit_logger.log_event(
                agent_name=self.name,
                action="specialist_stage",
                target=target,
                status="COMPLETED",
                details={
                    "specialist": specialist.name,
                    "findings_count": len(specialist_result.findings),
                },
            )

        # Stage 3: VerificationAgent
        verification_context = {
            **working_context,
            "findings": collected_findings,
            "executed_agents": list(executed_agents),
        }
        self.audit_logger.log_event(
            agent_name=self.name,
            action="verification_stage",
            target=target,
            status="STARTED",
            details={"input_findings": len(collected_findings)},
        )
        verification_result = self.verification_agent.execute(verification_context)
        executed_agents.append(self.verification_agent.name)
        stage_results.append(verification_result.model_dump())
        self.audit_logger.log_event(
            agent_name=self.name,
            action="verification_stage",
            target=target,
            status="COMPLETED" if verification_result.status == "SUCCESS" else "FAILED",
            details={
                "verified_count": verification_result.metadata.get("verified_count", 0),
                "false_positive_count": verification_result.metadata.get(
                    "false_positive_count", 0
                ),
            },
        )

        # Stage 4: ReportingAgent
        reporting_context = {
            **working_context,
            "findings": verification_result.findings,
            "executed_agents": list(executed_agents),
            "llm_verification_summary": verification_result.metadata.get(
                "llm_verification_summary", ""
            ),
        }
        self.audit_logger.log_event(
            agent_name=self.name,
            action="reporting_stage",
            target=target,
            status="STARTED",
            details={"triaged_findings": len(verification_result.findings)},
        )
        reporting_result = self.reporting_agent.execute(reporting_context)
        executed_agents.append(self.reporting_agent.name)
        stage_results.append(reporting_result.model_dump())

        if reporting_result.status != "SUCCESS":
            self.audit_logger.log_event(
                agent_name=self.name,
                action="reporting_stage",
                target=target,
                status="FAILED",
                details={"summary": reporting_result.summary},
            )
            self.audit_logger.log_event(
                agent_name=self.name,
                action="orchestration",
                target=target,
                status="FAILED",
                details={"failed_agent": self.reporting_agent.name},
            )
            return AgentResult(
                agent_name=self.name,
                task=task,
                status="FAILED",
                summary=f"Raporlama aşaması başarısız: {reporting_result.summary}",
                findings=verification_result.findings,
                metadata={
                    "executed_agents": executed_agents,
                    "skipped_agents": skipped_names,
                    "stage_results": stage_results,
                },
            )

        self.audit_logger.log_event(
            agent_name=self.name,
            action="reporting_stage",
            target=target,
            status="COMPLETED",
            details={"report_path": reporting_result.metadata.get("report_path")},
        )

        report_path = reporting_result.metadata.get("report_path", "")
        json_report_path = reporting_result.metadata.get("json_report_path")
        verified_count = reporting_result.metadata.get("verified_count", 0)
        false_positive_count = reporting_result.metadata.get("false_positive_count", 0)
        risk_distribution = reporting_result.metadata.get("risk_distribution", {})

        total_token_usage = {
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "total_tokens": 0,
        }
        for stage in stage_results:
            stage_meta = stage.get("metadata") if isinstance(stage, dict) else None
            stage_usage = stage_meta.get("token_usage") if isinstance(stage_meta, dict) else None
            if isinstance(stage_usage, dict):
                for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
                    val = stage_usage.get(key, 0)
                    if isinstance(val, int) and not isinstance(val, bool):
                        total_token_usage[key] += val

        self.audit_logger.log_event(
            agent_name=self.name,
            action="orchestration",
            target=target,
            status="COMPLETED",
            details={
                "full_audit": is_full_audit,
                "executed_agents": executed_agents,
                "skipped_agents": skipped_names,
                "verified_count": verified_count,
                "false_positive_count": false_positive_count,
                "total_tokens": total_token_usage["total_tokens"],
                "token_usage": total_token_usage,
                "report_path": report_path,
                "json_report_path": json_report_path,
            },
        )

        return AgentResult(
            agent_name=self.name,
            task=task,
            status="SUCCESS",
            summary=(
                f"Çoklu ajan akışı tamamlandı ({' -> '.join(executed_agents)}). "
                f"{verified_count} bulgu doğrulandı, {false_positive_count} yanlış pozitif elendi. "
                f"Rapor: {report_path}"
            ),
            findings=reporting_result.findings,
            metadata={
                "full_audit": is_full_audit,
                "executed_agents": executed_agents,
                "skipped_agents": skipped_names,
                "report_path": report_path,
                "json_report_path": json_report_path,
                "verified_count": verified_count,
                "false_positive_count": false_positive_count,
                "risk_distribution": risk_distribution,
                "total_tokens": total_token_usage["total_tokens"],
                "token_usage": total_token_usage,
                "historical_context": historical_context,
                "historical_context_count": len(historical_context),
                "triaged_findings": verification_result.findings,
                "stage_results": stage_results,
            },
        )

    def run(self, context: dict[str, Any]) -> AgentResult:
        """Convenience alias for :meth:`execute`."""
        return self.execute(context)
