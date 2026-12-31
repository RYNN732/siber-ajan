"""CLI entry point for the modular autonomous cybersecurity agent."""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from dotenv import load_dotenv

# Ensure project root is importable when executed directly as `python src/main.py`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.agents.advisor_agent import SecurityAdvisorAgent
from src.agents.orchestrator import OrchestratorAgent
from src.core.audit import AuditLogger
from src.core.chat_history import ChatHistoryStore
from src.core.kb_seeder import seed_knowledge_base
from src.core.llm_client import OmniRouteClient
from src.core.memory import KnowledgeBase
from src.core.scope import ScopeGuard, ScopeViolationError
from src.tools.base import ToolRegistry
from src.tools.cloud_auditor import CloudContainerAuditor
from src.tools.code_scanner import CodeSecurityScanner
from src.tools.config_auditor import ConfigHardeningAuditor
from src.tools.dependency_auditor import DependencySupplyChainAuditor
from src.tools.forensics_analyzer import ForensicsArtifactAnalyzer
from src.tools.os_hardening_auditor import OSSecurityAuditor
from src.tools.report_parser import PassiveReportParser

AGENT_NAME = "siber_ajan_cli"

SYSTEM_PROMPT_MARKDOWN = (
    "You are an authorized cybersecurity assessment planning assistant working in an isolated "
    "lab environment. Produce a structured, non-destructive initial discovery and assessment "
    "plan in Markdown format. Include: 1) Scope Summary, 2) Assessment Objectives, "
    "3) High-Level Passive & Configuration Review Methodology, 4) Risk & Safety Guardrails, "
    "and 5) Expected Evidence & Reporting Artifacts. Do not generate exploit payloads or "
    "destructive actions."
)

SYSTEM_PROMPT_JSON = (
    "You are an authorized cybersecurity assessment planning assistant working in an isolated "
    "lab environment. Return ONLY valid JSON describing a structured, non-destructive initial "
    "discovery and assessment plan with keys: target, task, scope_summary, objectives, "
    "methodology_phases, safety_guardrails, and expected_artifacts. Do not include exploit "
    "payloads or destructive actions."
)

SYSTEM_PROMPT_CODE_SCAN_TR_MARKDOWN = (
    "Sen kıdemli bir uygulama güvenliği (AppSec) ve statik kod analizi uzmanısın. "
    "Verilen statik analiz bulgularını inceleyerek tamamen Türkçe, teknik ve uygulanabilir "
    "bir güvenlik raporu hazırla. Raporda şu bölümler yer alsın: "
    "1) Yönetici Özeti ve Risk Dağılımı, "
    "2) Tespit Edilen Bulguların Teknik Analizi (dosya, satır, kural, önem derecesi ve etki), "
    "3) Güvenli Kod Örnekleriyle Somut Çözüm Önerileri, "
    "4) Önceliklendirilmiş İyileştirme Planı. "
    "Hiçbir gerçek gizli anahtar değerini tekrarlama ve istismar (exploit) kodu üretme."
)

SYSTEM_PROMPT_CODE_SCAN_TR_JSON = (
    "Sen kıdemli bir uygulama güvenliği (AppSec) uzmanısın. "
    "Verilen statik analiz bulguları için SADECE geçerli JSON formatında ve Türkçe olarak "
    "şu alanları içeren teknik güvenlik raporu üret: "
    "ozet, risk_dagilimi, bulgular (dosya, satir, kural_id, onem, teknik_aciklama, cozum_onerisi), "
    "oncelikli_aksiyonlar."
)


def _sanitize_filename_part(value: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]+", "_", value).strip("_") or "target"


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Modular Autonomous Cybersecurity Agent (Phase 3-16 Full-Audit, Advisor, KB Seeder & Web)"
    )
    parser.add_argument(
        "--target",
        default=None,
        help="Authorized target IP, CIDR, or domain to evaluate.",
    )
    parser.add_argument(
        "--task",
        default=None,
        help="Assessment or initial discovery planning objective.",
    )
    parser.add_argument(
        "--scan-code",
        default=None,
        dest="scan_code",
        help="Local directory or file path to scan for static code security issues.",
    )
    parser.add_argument(
        "--analyze-report",
        default=None,
        dest="analyze_report",
        help="Local SARIF, JSON security report, or plain-text/log file for passive analysis.",
    )
    parser.add_argument(
        "--audit-config",
        default=None,
        dest="audit_config",
        help="Local configuration file or directory to audit for defensive hardening.",
    )
    parser.add_argument(
        "--audit-cloud",
        default=None,
        dest="audit_cloud",
        help="Local file or directory to audit for cloud & container security (IAM, Docker Compose, Kubernetes).",
    )
    parser.add_argument(
        "--forensics",
        default=None,
        dest="forensics",
        help="Local file path for read-only digital forensics, entropy check, and IOC extraction.",
    )
    parser.add_argument(
        "--audit-os",
        default=None,
        dest="audit_os",
        help="Local file or directory for read-only Linux/Windows OS hardening & PowerShell script audit.",
    )
    parser.add_argument(
        "--audit-deps",
        default=None,
        dest="audit_deps",
        help="Local file or directory for read-only dependency & supply-chain audit (requirements.txt, package.json, pyproject.toml) + SBOM.",
    )
    parser.add_argument(
        "--full-audit",
        default=None,
        dest="full_audit",
        help="Run a comprehensive one-click full audit (Code + Config + Cloud + Dependencies) on a project directory.",
    )
    parser.add_argument(
        "--export-json",
        action="store_true",
        dest="export_json",
        help="Also export a structured JSON report alongside the Markdown report.",
    )
    parser.add_argument(
        "--export-sarif",
        action="store_true",
        dest="export_sarif",
        help="Also export an industry-standard SARIF 2.1.0 report (.sarif) alongside the Markdown report.",
    )
    parser.add_argument(
        "--fail-on",
        choices=("HIGH", "MEDIUM", "LOW", "high", "medium", "low"),
        default=None,
        dest="fail_on",
        help="Exit with code 2 if any unsuppressed verified finding meets or exceeds this severity (CI/CD quality gate).",
    )
    parser.add_argument(
        "--suppressions-db",
        default=None,
        dest="suppressions_db",
        help="Optional SQLite suppressions database path (defaults to logs/suppressions.db).",
    )
    parser.add_argument(
        "--ask",
        default=None,
        dest="ask",
        help="Ask the RAG-enabled SecurityAdvisorAgent a cybersecurity/lab analysis question.",
    )
    parser.add_argument(
        "--session-id",
        default="cli",
        dest="session_id",
        help="Chat session identifier used with --ask (default: cli).",
    )
    parser.add_argument(
        "--seed-kb",
        action="store_true",
        dest="seed_kb",
        help="Idempotently seed high-trust cybersecurity methodologies into the local KnowledgeBase.",
    )
    parser.add_argument(
        "--multi-agent",
        action="store_true",
        dest="multi_agent",
        help="Run the full multi-agent pipeline via OrchestratorAgent.",
    )
    parser.add_argument(
        "--memory-search",
        default=None,
        dest="memory_search",
        help="Search the local security knowledge base (logs/memory.db) for past findings.",
    )
    parser.add_argument(
        "--memory-db",
        default=None,
        dest="memory_db",
        help="Optional SQLite knowledge base path (defaults to logs/memory.db).",
    )
    parser.add_argument(
        "--min-trust",
        type=float,
        default=0.5,
        dest="min_trust",
        help="Minimum trust score (0.0-1.0) for --memory-search results (default: 0.5).",
    )
    parser.add_argument(
        "--web",
        action="store_true",
        dest="web",
        help="Start the local-only (127.0.0.1) FastAPI management dashboard.",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8000,
        dest="port",
        help="Port for the local management dashboard when --web is set (default: 8000).",
    )
    parser.add_argument(
        "--model",
        default=None,
        help="Optional OmniRoute model override (defaults to DEFAULT_MODEL).",
    )
    parser.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        dest="output_format",
        help="Report output format (default: markdown).",
    )
    parser.add_argument(
        "--output-dir",
        default="reports",
        help="Directory to save generated reports (default: reports).",
    )
    parser.add_argument(
        "--audit-db",
        default="logs/audit.db",
        help="SQLite audit log database path (default: logs/audit.db).",
    )
    return parser


def save_report(
    content: str,
    target: str,
    task: str,
    output_format: str,
    output_dir: str | Path = "reports",
    *,
    prefix: str = "recon_plan",
    title: str = "Initial Discovery & Assessment Plan",
) -> Path:
    """Persist a generated report to the reports directory."""
    reports_path = Path(output_dir)
    reports_path.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    safe_target = _sanitize_filename_part(target)
    extension = "json" if output_format == "json" else "md"
    report_file = reports_path / f"{prefix}_{safe_target}_{timestamp}.{extension}"

    if output_format == "json":
        try:
            parsed = json.loads(content)
            formatted_content = json.dumps(parsed, indent=2, ensure_ascii=False)
        except json.JSONDecodeError:
            formatted_content = json.dumps(
                {
                    "generated_at_utc": datetime.now(timezone.utc).isoformat(),
                    "target": target,
                    "task": task,
                    "report_raw": content,
                },
                indent=2,
                ensure_ascii=False,
            )
    else:
        header = (
            f"# {title}\n\n"
            f"- **Generated (UTC):** {datetime.now(timezone.utc).isoformat()}\n"
            f"- **Target:** `{target}`\n"
            f"- **Task:** {task}\n\n"
            f"---\n\n"
        )
        formatted_content = header + content.strip() + "\n"

    report_file.write_text(formatted_content, encoding="utf-8")
    return report_file


def _build_tool_registry(audit_logger: AuditLogger) -> ToolRegistry:
    registry = ToolRegistry()
    registry.register(CodeSecurityScanner(audit_logger=audit_logger))
    registry.register(PassiveReportParser(audit_logger=audit_logger))
    registry.register(ConfigHardeningAuditor(audit_logger=audit_logger))
    registry.register(CloudContainerAuditor(audit_logger=audit_logger))
    registry.register(ForensicsArtifactAnalyzer(audit_logger=audit_logger))
    registry.register(OSSecurityAuditor(audit_logger=audit_logger))
    registry.register(DependencySupplyChainAuditor(audit_logger=audit_logger))
    return registry


def _run_multi_agent_mode(
    args: argparse.Namespace,
    audit_logger: AuditLogger,
    parser: argparse.ArgumentParser,
) -> int:
    has_local_input = bool(
        args.scan_code
        or args.analyze_report
        or args.audit_config
        or args.audit_cloud
        or args.forensics
        or args.audit_os
        or args.audit_deps
        or args.full_audit
    )
    if not has_local_input and not (args.target and args.task):
        parser.error(
            "With --multi-agent, provide --full-audit, --scan-code, --analyze-report, "
            "--audit-config, --audit-cloud, --forensics, --audit-os, --audit-deps, "
            "or both --target and --task."
        )

    validated_target: str | None = None
    if args.target:
        scope_guard = ScopeGuard.from_env()
        try:
            validated_target = scope_guard.validate(args.target)
        except ScopeViolationError as exc:
            audit_logger.log_event(
                agent_name=AGENT_NAME,
                action="scope_validation",
                target=args.target,
                status="BLOCKED",
                details={"reason": str(exc), "task": args.task, "mode": "multi_agent"},
            )
            print(f"[BLOCKED] {exc}", file=sys.stderr)
            return 1

    registry = _build_tool_registry(audit_logger)
    client = OmniRouteClient(audit_logger=audit_logger)
    memory_path = args.memory_db or str(audit_logger.db_path.parent / "memory.db")
    knowledge_base = KnowledgeBase(db_path=memory_path)
    orchestrator = OrchestratorAgent(
        llm_client=client,
        audit_logger=audit_logger,
        tool_registry=registry,
        knowledge_base=knowledge_base,
    )

    default_task_parts: list[str] = []
    if args.scan_code:
        default_task_parts.append(f"static code security analysis ({args.scan_code})")
    if args.analyze_report:
        default_task_parts.append(f"passive security report/log analysis ({args.analyze_report})")
    if args.audit_config:
        default_task_parts.append(f"configuration hardening audit ({args.audit_config})")
    if args.audit_cloud:
        default_task_parts.append(f"cloud & container security audit ({args.audit_cloud})")
    if args.forensics:
        default_task_parts.append(f"digital forensics & IOC inspection ({args.forensics})")
    if args.audit_os:
        default_task_parts.append(f"Linux/Windows OS hardening audit ({args.audit_os})")
    if args.audit_deps:
        default_task_parts.append(f"dependency & supply-chain audit ({args.audit_deps})")
    if args.full_audit:
        default_task_parts.append(f"comprehensive full audit ({args.full_audit})")
    default_task = (
        "Multi-agent " + " & ".join(default_task_parts)
        if default_task_parts
        else "Multi-agent security analysis"
    )

    from src.core.policy import PolicyGate, SuppressionStore

    suppressions_path = args.suppressions_db or str(
        audit_logger.db_path.parent / "suppressions.db"
    )
    suppression_store = SuppressionStore(
        db_path=suppressions_path,
        audit_logger=audit_logger,
    )

    context = {
        "full_audit": bool(args.full_audit),
        "full_audit_path": args.full_audit,
        "scan_path": args.scan_code,
        "report_path": args.analyze_report,
        "config_path": args.audit_config,
        "cloud_path": args.audit_cloud,
        "forensics_path": args.forensics,
        "os_path": args.audit_os,
        "deps_path": args.audit_deps,
        "export_json": bool(args.export_json),
        "export_sarif": bool(args.export_sarif),
        "suppression_store": suppression_store,
        "target": (
            validated_target
            or args.full_audit
            or args.scan_code
            or args.analyze_report
            or args.audit_config
            or args.audit_cloud
            or args.forensics
            or args.audit_os
            or args.audit_deps
        ),
        "task": args.task or default_task,
        "output_dir": args.output_dir,
        "model": args.model,
    }

    result = orchestrator.run(context)
    if result.status != "SUCCESS":
        print(f"[ERROR] Multi-agent workflow failed: {result.summary}", file=sys.stderr)
        return 1

    print(f"[OK] {result.summary}")
    if result.metadata.get("json_report_path"):
        print(f"[OK] JSON report exported to: {result.metadata['json_report_path']}")
    if result.metadata.get("sarif_report_path"):
        print(f"[OK] SARIF 2.1.0 report exported to: {result.metadata['sarif_report_path']}")

    if args.fail_on:
        gate = PolicyGate(load_env=True)
        if gate.should_fail_on(
            result.findings,
            args.fail_on,
            suppression_store=suppression_store,
            default_target=str(context.get("target") or ""),
        ):
            audit_logger.log_event(
                agent_name=AGENT_NAME,
                action="quality_gate",
                target=str(context.get("target") or ""),
                status="QUALITY_GATE_FAILED",
                details={"fail_on": args.fail_on.upper()},
            )
            print(
                f"[FAIL] Quality Gate triggered (--fail-on {args.fail_on.upper()}): "
                f"unsuppressed findings exceed threshold.",
                file=sys.stderr,
            )
            return 2
    return 0


def _run_tool_and_report_mode(
    args: argparse.Namespace,
    audit_logger: AuditLogger,
    *,
    tool_name: str,
    target_path: str,
    action_name: str,
    report_prefix: str,
    report_title: str,
    task_label: str,
) -> int:
    registry = _build_tool_registry(audit_logger)
    tool = registry.get_tool(tool_name)

    result = tool.run(target_path)
    if not result.success:
        print(f"[ERROR] {tool_name} failed: {result.error}", file=sys.stderr)
        return 1

    audit_logger.log_event(
        agent_name=AGENT_NAME,
        action=action_name,
        target=target_path,
        status="STARTED",
        details={"findings_count": len(result.findings), "format": args.output_format},
    )

    system_prompt = (
        SYSTEM_PROMPT_CODE_SCAN_TR_JSON
        if args.output_format == "json"
        else SYSTEM_PROMPT_CODE_SCAN_TR_MARKDOWN
    )
    findings_payload = json.dumps(
        {
            "tool": tool_name,
            "target": target_path,
            "duration_ms": result.duration_ms,
            "findings_count": len(result.findings),
            "findings": result.findings,
        },
        indent=2,
        ensure_ascii=False,
    )
    user_prompt = (
        "Aşağıdaki güvenlik analiz bulgularını değerlendirip "
        "Türkçe çözüm önerili teknik güvenlik raporu oluştur:\n\n"
        f"{findings_payload}"
    )

    try:
        client = OmniRouteClient(audit_logger=audit_logger)
        report_content = client.chat(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            model=args.model,
            tier="strong",
            agent_name=AGENT_NAME,
            target=target_path,
        )
        target_label = Path(target_path).name or target_path
        report_path = save_report(
            content=report_content,
            target=target_label,
            task=f"{task_label} ({target_path})",
            output_format=args.output_format,
            output_dir=args.output_dir,
            prefix=report_prefix,
            title=report_title,
        )
    except Exception as exc:
        audit_logger.log_event(
            agent_name=AGENT_NAME,
            action=action_name,
            target=target_path,
            status="FAILED",
            details={"error": str(exc)},
        )
        print(f"[ERROR] Failed to generate security report: {exc}", file=sys.stderr)
        return 2

    audit_logger.log_event(
        agent_name=AGENT_NAME,
        action=action_name,
        target=target_path,
        status="COMPLETED",
        details={
            "report_path": str(report_path),
            "findings_count": len(result.findings),
        },
    )
    print(
        f"[OK] {task_label} completed ({len(result.findings)} finding(s)). "
        f"Report saved to: {report_path}"
    )
    if args.export_sarif:
        from src.reporting.sarif_exporter import SarifReportExporter

        sarif_path = report_path.with_suffix(".sarif")
        sarif_bytes = SarifReportExporter().export_findings_to_sarif_bytes(
            result.findings,
            target=target_path,
        )
        sarif_path.write_bytes(sarif_bytes)
        print(f"[OK] SARIF 2.1.0 report exported to: {sarif_path}")

    if args.fail_on:
        from src.core.policy import PolicyGate, SuppressionStore

        sup_path = args.suppressions_db or str(
            audit_logger.db_path.parent / "suppressions.db"
        )
        sup_store = SuppressionStore(db_path=sup_path, audit_logger=audit_logger)
        gate = PolicyGate(load_env=True)
        if gate.should_fail_on(
            result.findings,
            args.fail_on,
            suppression_store=sup_store,
            default_target=target_path,
        ):
            audit_logger.log_event(
                agent_name=AGENT_NAME,
                action="quality_gate",
                target=target_path,
                status="QUALITY_GATE_FAILED",
                details={"fail_on": args.fail_on.upper()},
            )
            print(
                f"[FAIL] Quality Gate triggered (--fail-on {args.fail_on.upper()}).",
                file=sys.stderr,
            )
            return 2
    return 0


def _run_memory_search_mode(args: argparse.Namespace, audit_logger: AuditLogger) -> int:
    query = args.memory_search
    memory_path = args.memory_db or "logs/memory.db"
    kb = KnowledgeBase(db_path=memory_path)
    results = kb.search(query=query, limit=10, min_trust=args.min_trust)

    audit_logger.log_event(
        agent_name=AGENT_NAME,
        action="memory_search",
        target=memory_path,
        status="COMPLETED",
        details={
            "query": query,
            "min_trust": args.min_trust,
            "matches_count": len(results),
        },
    )

    if not results:
        print(
            f"[INFO] Bilgi tabanında '{query}' için eşleşen kayıt bulunamadı "
            f"(min_trust={args.min_trust:.2f})."
        )
        return 0

    print(
        f"[OK] Bilgi tabanında '{query}' için {len(results)} kayıt bulundu "
        f"(min_trust>={args.min_trust:.2f}):"
    )
    print("-" * 72)
    for idx, entry in enumerate(results, start=1):
        rule_label = entry.rule_id or "-"
        print(
            f"{idx}. [{entry.category.upper()}] kural={rule_label} | "
            f"güven={entry.trust_score:.2f} | hedef={entry.target}"
        )
        print(f"   Güncelleme (UTC): {entry.updated_at} | Kaynak: {entry.source}")
        print(f"   İçerik: {entry.content}")
    print("-" * 72)
    return 0


def _run_seed_kb_mode(args: argparse.Namespace, audit_logger: AuditLogger) -> int:
    memory_path = args.memory_db or "logs/memory.db"
    kb = KnowledgeBase(db_path=memory_path)
    summary = seed_knowledge_base(kb, audit_logger=audit_logger)
    print(
        f"[OK] Bilgi tabanı metodoloji beslemesi tamamlandı ({memory_path}): "
        f"{summary['inserted_count']} yeni eklendi, {summary['updated_count']} güncellendi "
        f"(toplam kayıt: {summary['total_kb_entries']})."
    )
    return 0


def _run_ask_mode(args: argparse.Namespace, audit_logger: AuditLogger) -> int:
    memory_path = args.memory_db or str(audit_logger.db_path.parent / "memory.db")
    chat_path = str(audit_logger.db_path.parent / "chat_history.db")
    client = OmniRouteClient(audit_logger=audit_logger)
    kb = KnowledgeBase(db_path=memory_path)
    history_store = ChatHistoryStore(db_path=chat_path)

    advisor = SecurityAdvisorAgent(
        llm_client=client,
        audit_logger=audit_logger,
        knowledge_base=kb,
        chat_history=history_store,
    )
    result = advisor.execute(
        {
            "question": args.ask,
            "session_id": args.session_id,
            "model": args.model,
        }
    )
    if result.status != "SUCCESS":
        print(f"[ERROR] Advisor failed: {result.summary}", file=sys.stderr)
        return 1

    print(result.summary)
    return 0


def _run_web_mode(args: argparse.Namespace, audit_logger: AuditLogger) -> int:
    import uvicorn

    from src.web.app import create_app

    host = "127.0.0.1"
    port = int(args.port)
    memory_path = args.memory_db or "logs/memory.db"

    audit_logger.log_event(
        agent_name=AGENT_NAME,
        action="web_dashboard",
        target=f"{host}:{port}",
        status="STARTED",
        details={"host": host, "port": port, "reports_dir": args.output_dir},
    )

    web_app = create_app(
        reports_dir=args.output_dir,
        audit_db=args.audit_db,
        memory_db=memory_path,
    )
    print(f"[OK] Siber Ajan Yerel Yönetim Paneli başlatılıyor: http://{host}:{port}")
    uvicorn.run(web_app, host=host, port=port)
    return 0


def run_cli(argv: Sequence[str] | None = None) -> int:
    """Execute the agent CLI workflow and return a process exit code."""
    load_dotenv()
    parser = build_parser()
    args = parser.parse_args(argv)

    audit_logger = AuditLogger(db_path=args.audit_db)

    if args.web:
        return _run_web_mode(args, audit_logger)

    if args.seed_kb:
        return _run_seed_kb_mode(args, audit_logger)

    if args.ask is not None:
        return _run_ask_mode(args, audit_logger)

    if args.memory_search is not None:
        return _run_memory_search_mode(args, audit_logger)

    if args.multi_agent or args.full_audit:
        return _run_multi_agent_mode(args, audit_logger, parser)

    if args.scan_code:
        return _run_tool_and_report_mode(
            args,
            audit_logger,
            tool_name="code_security_scanner",
            target_path=args.scan_code,
            action_name="code_scan_report",
            report_prefix="code_scan",
            report_title="Kaynak Kodu Güvenlik Tarama Raporu",
            task_label="Static Code Security Scan",
        )

    if args.analyze_report:
        return _run_tool_and_report_mode(
            args,
            audit_logger,
            tool_name="passive_report_parser",
            target_path=args.analyze_report,
            action_name="passive_report_analysis",
            report_prefix="report_analysis",
            report_title="Pasif Güvenlik Raporu ve Log Analiz Raporu",
            task_label="Passive Report Analysis",
        )

    if args.audit_config:
        return _run_tool_and_report_mode(
            args,
            audit_logger,
            tool_name="config_hardening_auditor",
            target_path=args.audit_config,
            action_name="config_hardening_report",
            report_prefix="config_audit",
            report_title="Yapılandırma Sertleştirme (Hardening) Raporu",
            task_label="Configuration Hardening Audit",
        )

    if args.audit_cloud:
        return _run_tool_and_report_mode(
            args,
            audit_logger,
            tool_name="cloud_container_auditor",
            target_path=args.audit_cloud,
            action_name="cloud_container_report",
            report_prefix="cloud_audit",
            report_title="Bulut ve Container Güvenliği Denetim Raporu",
            task_label="Cloud & Container Security Audit",
        )

    if args.forensics:
        return _run_tool_and_report_mode(
            args,
            audit_logger,
            tool_name="forensics_artifact_analyzer",
            target_path=args.forensics,
            action_name="forensics_report",
            report_prefix="forensics",
            report_title="Dijital Adli Analiz ve IOC Raporu",
            task_label="Digital Forensics & IOC Inspection",
        )

    if args.audit_os:
        return _run_tool_and_report_mode(
            args,
            audit_logger,
            tool_name="os_security_auditor",
            target_path=args.audit_os,
            action_name="os_hardening_report",
            report_prefix="os_audit",
            report_title="Linux & Windows İşletim Sistemi Sertleştirme Raporu",
            task_label="Linux & Windows OS Hardening Audit",
        )

    if args.audit_deps:
        return _run_tool_and_report_mode(
            args,
            audit_logger,
            tool_name="dependency_supply_chain_auditor",
            target_path=args.audit_deps,
            action_name="dependency_audit_report",
            report_prefix="deps_audit",
            report_title="Bağımlılık ve Tedarik Zinciri Güvenlik Raporu",
            task_label="Dependency & Supply-Chain Audit",
        )

    if not args.target or not args.task:
        parser.error(
            "Provide --web, --seed-kb, --ask, --full-audit, --scan-code, --analyze-report, "
            "--audit-config, --audit-cloud, --forensics, --audit-os, --audit-deps, "
            "--memory-search, or both --target and --task."
        )

    scope_guard = ScopeGuard.from_env()

    try:
        validated_target = scope_guard.validate(args.target)
    except ScopeViolationError as exc:
        audit_logger.log_event(
            agent_name=AGENT_NAME,
            action="scope_validation",
            target=args.target,
            status="BLOCKED",
            details={"reason": str(exc), "task": args.task},
        )
        print(f"[BLOCKED] {exc}", file=sys.stderr)
        return 1

    audit_logger.log_event(
        agent_name=AGENT_NAME,
        action="recon_plan",
        target=validated_target,
        status="STARTED",
        details={"task": args.task, "format": args.output_format},
    )

    system_prompt = (
        SYSTEM_PROMPT_JSON if args.output_format == "json" else SYSTEM_PROMPT_MARKDOWN
    )
    user_prompt = (
        f"Target: {validated_target}\n"
        f"Task: {args.task}\n"
        f"Generate a clear initial discovery and assessment plan strictly within this scope."
    )

    try:
        client = OmniRouteClient(audit_logger=audit_logger)
        plan_content = client.chat(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            model=args.model,
            tier="strong",
            agent_name=AGENT_NAME,
            target=validated_target,
        )
        report_path = save_report(
            content=plan_content,
            target=validated_target,
            task=args.task,
            output_format=args.output_format,
            output_dir=args.output_dir,
        )
    except Exception as exc:
        audit_logger.log_event(
            agent_name=AGENT_NAME,
            action="recon_plan",
            target=validated_target,
            status="FAILED",
            details={"error": str(exc), "task": args.task},
        )
        print(f"[ERROR] Failed to generate assessment plan: {exc}", file=sys.stderr)
        return 2

    audit_logger.log_event(
        agent_name=AGENT_NAME,
        action="recon_plan",
        target=validated_target,
        status="COMPLETED",
        details={"report_path": str(report_path), "task": args.task},
    )
    print(f"[OK] Assessment plan saved to: {report_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(run_cli())
