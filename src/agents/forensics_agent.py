"""Specialist agent for read-only digital forensics and IOC extraction."""

from __future__ import annotations

import json
from typing import Any

from src.agents.base import AgentResult, BaseAgent
from src.core.audit import AuditLogger
from src.core.llm_client import OmniRouteClient
from src.tools.base import ToolRegistry
from src.tools.forensics_analyzer import ForensicsArtifactAnalyzer


class DigitalForensicsAgent(BaseAgent):
    """Runs ForensicsArtifactAnalyzer via ToolRegistry and returns findings + IOC summary."""

    def __init__(
        self,
        tool_registry: ToolRegistry | None = None,
        llm_client: OmniRouteClient | None = None,
        audit_logger: AuditLogger | None = None,
    ) -> None:
        super().__init__(llm_client=llm_client, audit_logger=audit_logger)
        if tool_registry is None:
            tool_registry = ToolRegistry()
        registered_names = {item["name"] for item in tool_registry.list_tools()}
        if "forensics_artifact_analyzer" not in registered_names:
            tool_registry.register(ForensicsArtifactAnalyzer(audit_logger=self.audit_logger))
        self.tool_registry = tool_registry

    @property
    def name(self) -> str:
        return "digital_forensics_agent"

    @property
    def role(self) -> str:
        return "Digital Forensics & Static IOC Analyst"

    def execute(self, context: dict[str, Any]) -> AgentResult:
        forensics_path = context.get("forensics_path")
        task = str(context.get("task") or f"Digital forensics inspection ({forensics_path})")

        if not forensics_path:
            self.audit_logger.log_event(
                agent_name=self.name,
                action="execute",
                target="none",
                status="SKIPPED",
                details={"reason": "No forensics_path provided in context."},
            )
            return AgentResult(
                agent_name=self.name,
                task=task,
                status="SKIPPED",
                summary="Adli analiz için dosya yolu verilmediği için ajan atlandı.",
                findings=[],
                metadata={"reason": "missing_forensics_path"},
            )

        self.audit_logger.log_event(
            agent_name=self.name,
            action="execute",
            target=str(forensics_path),
            status="STARTED",
            details={"task": task},
        )

        try:
            analyzer = self.tool_registry.get_tool("forensics_artifact_analyzer")
            tool_result = analyzer.run(str(forensics_path))
        except Exception as exc:
            self.audit_logger.log_event(
                agent_name=self.name,
                action="execute",
                target=str(forensics_path),
                status="FAILED",
                details={"error": str(exc)},
            )
            return AgentResult(
                agent_name=self.name,
                task=task,
                status="FAILED",
                summary=f"Adli analiz aracı çalıştırılamadı: {exc}",
                findings=[],
                metadata={"forensics_path": str(forensics_path), "error": str(exc)},
            )

        if not tool_result.success:
            self.audit_logger.log_event(
                agent_name=self.name,
                action="execute",
                target=str(forensics_path),
                status="FAILED",
                details={"error": tool_result.error},
            )
            return AgentResult(
                agent_name=self.name,
                task=task,
                status="FAILED",
                summary=f"Adli dosya incelemesi başarısız: {tool_result.error}",
                findings=[],
                metadata={
                    "forensics_path": str(forensics_path),
                    "tool_name": tool_result.tool_name,
                    "error": tool_result.error,
                },
            )

        analysis_summary: dict[str, Any] = {}
        if tool_result.raw_output:
            try:
                parsed = json.loads(tool_result.raw_output)
                if isinstance(parsed, dict):
                    analysis_summary = parsed
            except json.JSONDecodeError:
                analysis_summary = {}

        enriched_findings = [
            {**finding, "source_agent": self.name, "source_tool": tool_result.tool_name}
            for finding in tool_result.findings
        ]

        iocs = analysis_summary.get("iocs", {})
        hashes = analysis_summary.get("hashes", {})
        entropy = analysis_summary.get("entropy", 0.0)
        detected_type = analysis_summary.get("detected_type", "UNKNOWN")

        self.audit_logger.log_event(
            agent_name=self.name,
            action="execute",
            target=str(forensics_path),
            status="COMPLETED",
            details={
                "findings_count": len(enriched_findings),
                "detected_type": detected_type,
                "entropy": entropy,
                "sha256": hashes.get("sha256", ""),
                "duration_ms": tool_result.duration_ms,
            },
        )

        return AgentResult(
            agent_name=self.name,
            task=task,
            status="SUCCESS",
            summary=(
                f"'{forensics_path}' üzerinde salt okunur adli analiz tamamlandı "
                f"(tür={detected_type}, entropi={entropy}, {len(enriched_findings)} bulgu)."
            ),
            findings=enriched_findings,
            metadata={
                "forensics_path": str(forensics_path),
                "tool_name": tool_result.tool_name,
                "duration_ms": tool_result.duration_ms,
                "hashes": hashes,
                "detected_type": detected_type,
                "entropy": entropy,
                "file_size_bytes": analysis_summary.get("file_size_bytes", 0),
                "extension_mismatch": analysis_summary.get("extension_mismatch", False),
                "iocs": iocs,
                "findings_count": len(enriched_findings),
            },
        )
