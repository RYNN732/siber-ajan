"""Orchestrator agent coordinating specialist, verification, and reporting agents."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from src.agents.analysis_agent import DefensiveAnalysisAgent
from src.agents.base import AgentResult, BaseAgent
from src.agents.code_agent import SourceCodeAnalysisAgent
from src.agents.forensics_agent import DigitalForensicsAgent
from src.agents.os_agent import OSSecurityAgent
from src.agents.reporting_agent import ReportingAgent
from src.agents.specialist_agents import (
    MAX_ORCHESTRATED_SPECIALISTS,
    SpecialistAgentRegistry,
)
from src.agents.verification_agent import VerificationAgent
from src.core.attachments import normalize_chat_attachments
from src.core.audit import AuditLogger
from src.core.chat_history import ChatHistoryStore
from src.core.knowledge_manager import KnowledgeManager
from src.core.llm_client import OmniRouteClient
from src.core.memory import KnowledgeBase
from src.core.security_guard import PROMPT_INJECTION_GUARD_RULE, SecurityGuard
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
        knowledge_manager: KnowledgeManager | None = None,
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
        self.specialist_registry = SpecialistAgentRegistry()
        self.security_guard = SecurityGuard()
        self.knowledge_manager = knowledge_manager or KnowledgeManager(
            audit_logger=self.audit_logger,
            security_guard=self.security_guard,
        )
        self._use_llm = use_llm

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

    def _accumulate_usage(self, totals: dict[str, int]) -> None:
        usage = self._read_last_token_usage()
        for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
            totals[key] += int(usage.get(key, 0))

    @staticmethod
    def _build_offline_orchestration_answer(
        task: str,
        specialist_records: list[dict[str, Any]],
    ) -> str:
        lines = [
            "LLM sunucusuna şu anda erişilemediği için Ana Yönetici Ajan tarafından "
            "çevrimdışı çoklu uzman analiz özeti oluşturulmuştur:",
            "",
            f"**Görev:** {task}",
            "",
            "**Görevlendirilen Uzman Ajanlar ve Önerilen Araçlar:**",
        ]
        for idx, rec in enumerate(specialist_records, start=1):
            tools = ", ".join(rec.get("recommended_tools") or [])
            lines.append(
                f"{idx}. **{rec['name']}** (`{rec['id']}`) — {rec['domain']}  \n"
                f"   - *Seçim Nedeni:* {rec['reason']}  \n"
                f"   - *Önerilen Araçlar:* {tools}"
            )
        return "\n".join(lines)

    def orchestrate_task(
        self,
        *,
        task: str = "",
        session_id: str = "default",
        selected_agents: list[str] | None = None,
        attachments: list[dict[str, Any]] | None = None,
        report_context: dict[str, Any] | None = None,
        chat_history: ChatHistoryStore | None = None,
        model: str | None = None,
        max_agents: int = MAX_ORCHESTRATED_SPECIALISTS,
    ) -> dict[str, Any]:
        """Master Orchestrator: route task to 1–3 relevant specialists and synthesize one unified answer."""
        text_docs, image_items, attachment_names = normalize_chat_attachments(attachments)
        clean_task = str(task or "").strip()
        if not clean_task and not attachment_names:
            raise ValueError("Görev metni veya en az bir dosya/görsel eki gereklidir.")

        effective_task = (
            clean_task or "Eklenen dosya ve görselleri çoklu uzman ajan perspektifiyle analiz et."
        )
        norm_session = str(session_id or "default").strip() or "default"
        history_store = chat_history or ChatHistoryStore(
            db_path=self.audit_logger.db_path.parent / "chat_history.db"
        )

        # Gather text context from attachments + optional report for accurate specialist routing
        raw_attachment_text = "\n\n".join(
            f"=== Dosya: {doc['filename']} ===\n{doc['extracted_text']}"
            for doc in text_docs
        )
        raw_report_text = ""
        report_context_name: str | None = None
        if isinstance(report_context, dict):
            report_context_name = str(report_context.get("report_name") or "") or None
            rep_findings = report_context.get("findings") or []
            raw_report_text = json.dumps(
                {
                    "report_name": report_context_name,
                    "target": report_context.get("target"),
                    "findings": rep_findings[:25],
                },
                ensure_ascii=False,
                indent=2,
            )

        # 1. Select 1 to 3 relevant specialists (single-domain -> only 1 for token efficiency)
        selections, selection_mode = self.specialist_registry.route_specialists(
            task=effective_task,
            attachment_text=raw_attachment_text,
            report_text=raw_report_text,
            selected_agents=selected_agents,
            max_agents=max_agents,
        )

        # 2. Load recent multi-turn history for this advisor session
        recent_turns = history_store.get_history(session_id=norm_session, limit=12)
        history_messages: list[dict[str, str]] = []
        for idx, msg in enumerate(recent_turns):
            if msg.role not in {"user", "assistant"} or not msg.message.strip():
                continue
            max_chars = 3500 if idx >= len(recent_turns) - 2 else 1400
            history_messages.append(
                {
                    "role": msg.role,
                    "content": self.security_guard.redact_secrets(msg.message[:max_chars]),
                }
            )

        # 2b. Retrieve up to 3 relevant Knowledge Base cards (only injected when hits exist)
        kb_hits = self.knowledge_manager.search_knowledge(effective_task, top_k=3)

        # 3. Build isolated user context (redacting secrets & wrapping external data)
        context_sections = [
            f"### Kullanıcı Görevi\n{self.security_guard.redact_secrets(effective_task)}"
        ]
        if kb_hits:
            kb_blocks: list[str] = []
            for hit in kb_hits:
                kb_blocks.append(
                    f"[{hit['category']}] {hit['title']} (id={hit['id']}):\n"
                    f"{self.security_guard.redact_secrets(hit.get('snippet') or hit.get('content') or '')}"
                )
            kb_payload = "\n\n---\n\n".join(kb_blocks)
            context_sections.append(
                "### İlgili Bilgi Tabanı Kayıtları\n"
                f"<knowledge_base_context>\n{kb_payload}\n</knowledge_base_context>"
            )
        if raw_report_text:
            isolated_rep = self.security_guard.isolate_untrusted_data(raw_report_text)
            context_sections.append(
                f"### Ekli Güvenlik Raporu Bağlamı (İzole Veri)\n{isolated_rep}"
            )
        if raw_attachment_text:
            isolated_att = self.security_guard.isolate_untrusted_data(raw_attachment_text)
            context_sections.append(
                f"### Yüklenen Dosya ve Belgeler (İzole Veri)\n{isolated_att}"
            )
        if image_items:
            img_names = ", ".join(item["filename"] for item in image_items)
            context_sections.append(
                "### Yüklenen Ekran Görüntüleri (İzole Görsel Veri)\n"
                f"<untrusted_report_data>\nEklenen görseller: {img_names}\n</untrusted_report_data>"
            )
        shared_user_prompt = "\n\n".join(context_sections)

        total_usage = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
        llm_calls_count = 0
        used_fallback = False
        model_fallback_used = False
        selected_model = str(
            model
            or (
                getattr(self.llm_client, "gemini_vision_model", "")
                if (image_items and getattr(self.llm_client, "gemini_configured", False))
                else ""
            )
            or getattr(self.llm_client, "strong_model", "")
            or "auto"
        )

        specialist_records: list[dict[str, Any]] = []
        final_answer = ""

        # Build resilient model chain: primary -> FALLBACK_MODELS -> FREE_CHAT_MODEL -> fast -> Gemini (if key set)
        gemini_configured = bool(getattr(self.llm_client, "gemini_configured", False))
        gemini_vision_mod = (
            str(getattr(self.llm_client, "gemini_vision_model", "") or "").strip()
            if gemini_configured
            else ""
        )
        raw_fallbacks = list(getattr(self.llm_client, "fallback_models", []) or [])
        if not raw_fallbacks:
            env_fb = os.getenv("FALLBACK_MODELS", "").strip()
            if env_fb:
                raw_fallbacks = [m.strip() for m in env_fb.split(",") if m.strip()]
        env_free_mod = os.getenv("FREE_CHAT_MODEL", "").strip()

        primary_model = str(
            model
            or (gemini_vision_mod if image_items else "")
            or getattr(self.llm_client, "strong_model", "")
            or "auto"
        )
        candidate_models: list[str] = []
        gemini_chain = (
            [gemini_vision_mod, "gemini-3.5-flash-lite", "gemini-flash-latest"]
            if gemini_configured
            else []
        )
        for cand in (
            primary_model,
            *(gemini_chain if image_items else []),
            *raw_fallbacks,
            env_free_mod,
            str(getattr(self.llm_client, "fast_model", "") or "").strip(),
            *(gemini_chain if not image_items else []),
        ):
            if cand and cand not in candidate_models:
                candidate_models.append(cand)

        # 4. Execute ONE unified structured strong-tier LLM call (rate-limit safe for 1–3 specialists)
        if len(selections) == 1:
            sel = selections[0]
            profile = sel["profile"]
            unified_sys_prompt = (
                f"{profile.system_instruction}\n\n"
                f"{PROMPT_INJECTION_GUARD_RULE}\n\n"
                "Doğrudan teknik, net, çelişkisiz ve aksiyon alınabilir Türkçe yanıt ver."
            )
            unified_user_prompt = shared_user_prompt
            call_agent_label = f"specialist:{profile.id}"
        else:
            specialist_briefs: list[str] = []
            for idx, sel in enumerate(selections, start=1):
                prof = sel["profile"]
                tools_str = ", ".join(prof.recommended_tools)
                specialist_briefs.append(
                    f"### Uzman {idx}: {prof.name} (`{prof.id}` — {prof.domain})\n"
                    f"- Talimat: {prof.system_instruction}\n"
                    f"- Seçim Nedeni: {sel['reason']}\n"
                    f"- Önerilen Araçlar: {tools_str}"
                )
            unified_sys_prompt = (
                "Sen Siber Ajan Ana Yönetici Ajanısın (Master Orchestrator). "
                "Aşağıda görevlendirilen uzman alt ajanların her birinin perspektifini tek bir yapılandırılmış, "
                "çelişkilerden arındırılmış, tekrarsız ve önceliklendirilmiş Türkçe teknik yanıtta birleştir.\n\n"
                "Yanıt formatı:\n"
                "1) Her seçilen uzman için kısa ve somut bir alt başlık (doğrulama adımları, kritik kontroller, net teknik analiz).\n"
                "2) Sonunda tüm uzmanların bulgularını birleştiren **Bütünleşik Öncelikli Aksiyon Planı**.\n\n"
                + "\n\n".join(specialist_briefs)
                + f"\n\n{PROMPT_INJECTION_GUARD_RULE}"
            )
            unified_user_prompt = shared_user_prompt
            call_agent_label = self.name

        if self._use_llm:
            tried_models: set[str] = set()
            for cand in candidate_models:
                if cand in tried_models:
                    continue
                chat_kwargs: dict[str, Any] = {
                    "system_prompt": unified_sys_prompt,
                    "user_prompt": unified_user_prompt,
                    "model": cand,
                    "tier": "strong",
                    "agent_name": call_agent_label,
                    "target": f"orchestrate:{norm_session}",
                }
                if history_messages:
                    chat_kwargs["history_messages"] = history_messages
                if image_items:
                    chat_kwargs["image_blocks"] = image_items

                try:
                    raw_reply = self.llm_client.chat(**chat_kwargs)
                    llm_calls_count += 1
                    self._accumulate_usage(total_usage)
                    for attempted in getattr(self.llm_client, "last_attempted_models", []) or [cand]:
                        tried_models.add(str(attempted))
                    tried_models.add(cand)

                    cleaned_reply = str(raw_reply or "").strip()
                    if cleaned_reply:
                        final_answer = cleaned_reply
                        selected_model = str(
                            getattr(self.llm_client, "last_model", "") or cand
                        )
                        model_fallback_used = (selected_model != primary_model) or bool(
                            getattr(self.llm_client, "last_fallback_used", False)
                        )
                        break
                except Exception as exc:
                    for attempted in getattr(self.llm_client, "last_attempted_models", []) or [cand]:
                        tried_models.add(str(attempted))
                    tried_models.add(cand)
                    remaining = [m for m in candidate_models if m not in tried_models]
                    if remaining:
                        self.audit_logger.log_event(
                            agent_name=self.name,
                            action="orchestrator_fallback",
                            target=f"orchestrate:{norm_session}",
                            status="FALLBACK",
                            details={
                                "failed_model": cand,
                                "next_model": remaining[0],
                                "error_type": type(exc).__name__,
                            },
                        )

        for sel in selections:
            profile = sel["profile"]
            contrib = (
                f"{profile.domain} analizi bütünleşik yanıta dahil edildi."
                if final_answer
                else f"{profile.domain} uzman kontrol listesi ve araçları önerildi."
            )
            specialist_records.append(
                {
                    "id": profile.id,
                    "name": profile.name,
                    "domain": profile.domain,
                    "reason": sel["reason"],
                    "matched_keywords": sel["matched_keywords"],
                    "recommended_tools": list(profile.recommended_tools),
                    "contribution": contrib,
                }
            )

        if not final_answer:
            used_fallback = True
            final_answer = self._build_offline_orchestration_answer(
                self.security_guard.redact_secrets(effective_task),
                specialist_records,
            )

        # 5. Persist conversation turn cleanly (with attachment & specialist badge markers)
        stored_user_msg = self.security_guard.redact_secrets(effective_task)
        if attachment_names:
            stored_user_msg = (
                f"{stored_user_msg}\n[Ekler ({len(attachment_names)}): {', '.join(attachment_names)}]"
            )
        agent_names_label = ", ".join(r["name"] for r in specialist_records)
        stored_assistant_msg = f"{final_answer}\n[Uzmanlar: {agent_names_label}]"

        history_store.add_message(
            session_id=norm_session,
            role="user",
            message=stored_user_msg,
        )
        history_store.add_message(
            session_id=norm_session,
            role="assistant",
            message=stored_assistant_msg,
            model=selected_model,
            total_tokens=total_usage["total_tokens"],
        )

        self.audit_logger.log_event(
            agent_name=self.name,
            action="specialist_orchestration",
            target=f"orchestrate:{norm_session}",
            status="COMPLETED",
            details={
                "session_id": norm_session,
                "selection_mode": selection_mode,
                "selected_agent_ids": [r["id"] for r in specialist_records],
                "llm_calls_count": llm_calls_count,
                "model": selected_model,
                "model_fallback_used": model_fallback_used,
                "attachments_count": len(attachment_names),
                "total_tokens": total_usage["total_tokens"],
                "used_fallback": used_fallback,
            },
        )

        return {
            "status": "SUCCESS",
            "session_id": norm_session,
            "answer": final_answer,
            "selection_mode": selection_mode,
            "selected_agents": specialist_records,
            "knowledge_hits_count": len(kb_hits),
            "knowledge_hits": [
                {
                    "id": h["id"],
                    "title": h["title"],
                    "category": h["category"],
                    "score": h.get("score", 0),
                }
                for h in kb_hits
            ],
            "llm_calls_count": llm_calls_count,
            "history_turns_sent": len(history_messages),
            "report_context_name": report_context_name,
            "attachments_count": len(attachment_names),
            "attachment_names": attachment_names,
            "model": selected_model,
            "model_fallback_used": model_fallback_used,
            "token_usage": total_usage,
            "used_fallback": used_fallback,
        }
