"""Modular tool architecture for the autonomous cybersecurity agent."""

from src.tools.base import BaseTool, ToolRegistry, ToolResult
from src.tools.cloud_auditor import CloudContainerAuditor
from src.tools.code_scanner import CodeSecurityScanner
from src.tools.config_auditor import ConfigHardeningAuditor
from src.tools.dependency_auditor import DependencySupplyChainAuditor
from src.tools.dependency_scanner import DependencyVulnerabilityScanner
from src.tools.forensics_analyzer import ForensicsArtifactAnalyzer
from src.tools.os_hardening_auditor import OSSecurityAuditor
from src.tools.report_importer import SecurityReportImporter
from src.tools.report_parser import PassiveReportParser

__all__ = [
    "BaseTool",
    "CloudContainerAuditor",
    "CodeSecurityScanner",
    "ConfigHardeningAuditor",
    "DependencySupplyChainAuditor",
    "DependencyVulnerabilityScanner",
    "ForensicsArtifactAnalyzer",
    "OSSecurityAuditor",
    "PassiveReportParser",
    "SecurityReportImporter",
    "ToolRegistry",
    "ToolResult",
]
