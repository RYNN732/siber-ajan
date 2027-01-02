"""Local-only (127.0.0.1) FastAPI management dashboard for the cybersecurity agent."""

from __future__ import annotations

import base64
from collections import deque
from datetime import datetime, timezone
import html as html_lib
import json
import math
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import threading
import time
from typing import Any, Callable, Iterator, Literal, Optional
from urllib.parse import quote

from dotenv import load_dotenv
import httpx
from fastapi import FastAPI, File, HTTPException, Query, Request, UploadFile
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    Response,
    StreamingResponse,
)
from pydantic import BaseModel, Field, ValidationError

from src.agents.advisor_agent import SecurityAdvisorAgent
from src.agents.orchestrator import OrchestratorAgent
from src.agents.reporting_agent import ReportingAgent
from src.agents.specialist_agents import (
    MAX_ORCHESTRATED_SPECIALISTS,
    SpecialistAgentRegistry,
)
from src.agents.verification_agent import VerificationAgent
from src.core.attachments import (
    AttachmentError,
    AttachmentParser,
    DEFAULT_MAX_ATTACHMENTS,
)
from src.core.audit import AuditLogger
from src.core.auth import (
    API_KEY_HEADER_NAME,
    AuthManager,
    SESSION_COOKIE_NAME,
    is_role_authorized,
)
from src.core.chat_history import ChatHistoryStore
from src.core.cve_enricher import enrich_output_with_cves
from src.core.engagement_manager import EngagementError, EngagementManager
from src.core.free_chat import FreeChatService, list_available_models
from src.core.job_manager import JobManager
from src.core.kb_seeder import seed_knowledge_base
from src.core.knowledge_manager import (
    ALLOWED_KB_CATEGORIES,
    KnowledgeBaseError,
    KnowledgeManager,
)
from src.core.llm_client import (
    OmniRouteClient,
    fetch_groq_models,
    fetch_openrouter_free_models,
    is_timeout_error,
)
from src.core.memory import KnowledgeBase
from src.core.notifier import WebhookNotifier
from src.core.policy import PolicyGate, SuppressionStore
from src.core.progress_tracker import AnalysisProgressTracker
from src.core.scheduler import MIN_INTERVAL_MINUTES, ScanScheduler, ScheduleRecord
from src.core.security_guard import SecurityGuard, SecurityGuardError
from src.reporting.analytics import SecurityAnalytics
from src.reporting.diff_engine import ReportDiffEngine
from src.reporting.impact_remediation import ImpactRemediationEngine
from src.reporting.pdf_exporter import PdfReportExporter
from src.reporting.sarif_exporter import SarifReportExporter
from src.tools.base import ToolRegistry
from src.tools.cloud_auditor import CloudContainerAuditor
from src.tools.code_scanner import CodeSecurityScanner
from src.tools.config_auditor import ConfigHardeningAuditor
from src.tools.defense_runner import DefenseRunnerError, DefenseToolRunner
from src.tools.defense_tools import detect_installed_tools
from src.tools.dependency_auditor import DependencySupplyChainAuditor
from src.tools.forensics_analyzer import ForensicsArtifactAnalyzer
from src.tools.os_hardening_auditor import OSSecurityAuditor
from src.tools.report_importer import SecurityReportImporter
from src.tools.report_parser import PassiveReportParser
from src.web import kali_orchestrator
from kali_router import router as kali_router

STATIC_DIR = Path(__file__).resolve().parent / "static"
INDEX_HTML_PATH = STATIC_DIR / "index.html"
APP_VERSION: str = "3.5.0"

SECURITY_HEADERS: dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
}
ALLOWED_LOCAL_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "[::1]", "::1"})
MAX_REQUEST_BODY_BYTES: int = 25 * 1024 * 1024  # 25 MB (supports multipart attachments + base64 images)

POLLINATIONS_IMAGE_BASE_URL: str = "https://image.pollinations.ai/prompt"
CLOUDFLARE_AI_URL_TEMPLATE: str = (
    "https://api.cloudflare.com/client/v4/accounts/{account_id}"
    "/ai/run/@cf/black-forest-labs/flux-1-schnell"
)
CLOUDFLARE_FLUX_STEPS: int = 8
GROQ_CHAT_COMPLETIONS_URL: str = "https://api.groq.com/openai/v1/chat/completions"
GROQ_PROMPT_ENHANCER_MODEL: str = "llama-3.1-8b-instant"
HF_FLUX_IMAGE_URL: str = "https://router.huggingface.co/hf-inference/models/black-forest-labs/FLUX.1-schnell"
HF_FLUX_MODEL_NAME: str = "FLUX.1-schnell"
DEFAULT_KALI_VM_NAME: str = "kali-linux-2025.4-virtualbox-amd64"
DEFAULT_VBOXMANAGE_PATH: str = r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
DEFAULT_ZAP_HEALTH_URL: str = "http://127.0.0.1:8080/JSON/core/view/version/"
IMAGE_ASPECT_RATIO_MAP: dict[str, tuple[int, int]] = {
    "1:1": (1024, 1024),
    "16:9": (1280, 720),
    "9:16": (720, 1280),
}
MAX_GENERATED_IMAGE_BYTES: int = 15 * 1024 * 1024  # 15 MB safety ceiling

DEFAULT_RATE_LIMIT_GENERAL_PER_MIN: int = 120
DEFAULT_RATE_LIMIT_HEAVY_PER_MIN: int = 20
DEFAULT_RATE_LIMIT_WINDOW_SECONDS: int = 60

HEAVY_RATE_LIMIT_PATHS: frozenset[str] = frozenset(
    {
        "/api/analyze",
        "/api/analyze/start",
        "/api/run",
        "/api/jobs/run",
        "/api/reports/import",
        "/api/reports/import/start",
        "/api/attachments/parse",
        "/api/agents/orchestrate",
        "/api/defense-tools/run",
        "/api/auth/login",
        "/api/chat",
        "/api/chat/free",
    }
)
AUTH_PUBLIC_API_PATHS: frozenset[str] = frozenset(
    {
        "/api/health",
        "/api/auth/login",
        "/api/auth/status",
        "/api/auth/logout",
    }
)


def _parse_int_env(var_name: str, default: int, *, minimum: int = 1) -> int:
    raw = os.getenv(var_name, "").strip()
    if raw.isdigit():
        return max(minimum, int(raw))
    return default


def _parse_bool_env(var_name: str, default: bool) -> bool:
    raw = os.getenv(var_name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


class _SlidingWindowRateLimiter:
    """Thread-safe in-memory per-IP sliding window rate limiter."""

    def __init__(
        self,
        *,
        enabled: bool = True,
        general_limit: int = DEFAULT_RATE_LIMIT_GENERAL_PER_MIN,
        heavy_limit: int = DEFAULT_RATE_LIMIT_HEAVY_PER_MIN,
        window_seconds: int = DEFAULT_RATE_LIMIT_WINDOW_SECONDS,
    ) -> None:
        self.enabled = enabled
        self.general_limit = max(1, int(general_limit))
        self.heavy_limit = max(1, int(heavy_limit))
        self.window_seconds = max(1, int(window_seconds))
        self._buckets: dict[tuple[str, str], deque[float]] = {}
        self._lock = threading.Lock()

    def check(self, client_ip: str, path: str) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds)."""
        if not self.enabled:
            return True, 0

        is_heavy = path in HEAVY_RATE_LIMIT_PATHS
        bucket_name = "heavy" if is_heavy else "general"
        limit = self.heavy_limit if is_heavy else self.general_limit

        now = time.monotonic()
        cutoff = now - self.window_seconds
        key = (client_ip, bucket_name)

        with self._lock:
            entries = self._buckets.setdefault(key, deque())
            while entries and entries[0] <= cutoff:
                entries.popleft()

            if len(entries) >= limit:
                oldest = entries[0]
                retry_after = max(1, int(math.ceil(self.window_seconds - (now - oldest))))
                return False, retry_after

            entries.append(now)
            return True, 0


class LoginRequest(BaseModel):
    """Credentials payload for POST /api/auth/login."""

    username: str = Field(..., min_length=1, max_length=128)
    password: str = Field(..., min_length=1, max_length=256)


class CreateScheduleRequest(BaseModel):
    """Payload for POST /api/schedules (admin only)."""

    name: str = Field(..., min_length=1, max_length=120)
    task_type: str = Field(..., min_length=1, max_length=40)
    target_path: str = Field(..., min_length=1, max_length=500)
    interval_minutes: int = Field(default=60, ge=MIN_INTERVAL_MINUTES, le=10080)
    enabled: bool = True


class CreateSuppressionRequest(BaseModel):
    """Payload for POST /api/suppressions (admin only)."""

    fingerprint: str = Field(..., min_length=4, max_length=128)
    rule_id: str = Field(..., min_length=1, max_length=120)
    reason: str = Field(..., min_length=3, max_length=500)
    expires_days: int = Field(..., ge=1, le=365)

_LOCAL_PATH_RE = re.compile(
    r"(?:[A-Za-z]:\\[^\s\"'<>|]+|/(?:home|Users|var|etc|tmp|opt|usr|root)/[^\s\"'<>|]+)"
)
_TRACEBACK_RE = re.compile(r"Traceback \(most recent call last\):.*", re.DOTALL)


def _extract_host_without_port(raw_host: str) -> str | None:
    """Parse an HTTP Host header strictly and return normalized lowercase host without port."""
    host = raw_host.strip()
    if not host or any(ch in host for ch in (" ", "\t", "\r", "\n", ",", "/", "\\", "@")):
        return None

    # Bracketed IPv6 host, e.g. [::1] or [::1]:8000
    if host.startswith("["):
        end_idx = host.find("]")
        if end_idx == -1:
            return None
        ipv6_host = host[: end_idx + 1].lower()
        rest = host[end_idx + 1 :]
        if not rest:
            return ipv6_host
        if rest.startswith(":") and rest[1:].isdigit():
            port = int(rest[1:])
            return ipv6_host if 1 <= port <= 65535 else None
        return None

    if ":" in host:
        hostname, port_str = host.rsplit(":", 1)
        if not hostname or not port_str.isdigit():
            return None
        port = int(port_str)
        if not (1 <= port <= 65535):
            return None
        return hostname.lower()

    return host.lower()


def _sanitize_error_detail(detail: Any) -> str:
    """Strip stack traces, local filesystem paths, and secrets from HTTP error messages."""
    text = str(detail) if detail is not None else "İstek işlenirken hata oluştu."
    text = _TRACEBACK_RE.sub("", text).strip()
    text = _LOCAL_PATH_RE.sub("[redacted-path]", text)
    text = SecurityGuard(env_file=None).redact_secrets(text)
    return text or "İstek işlenirken hata oluştu."


class RunAnalysisRequest(BaseModel):
    """Request payload for triggering a local defensive analysis run."""

    mode: Literal[
        "full-audit",
        "scan-code",
        "audit-config",
        "analyze-report",
        "audit-cloud",
        "forensics",
        "audit-os",
        "audit-deps",
    ]
    path: str = Field(..., min_length=1, description="Local file or directory path to analyze.")
    multi_agent: bool = True
    export_json: bool = False
    task: Optional[str] = None
    model: Optional[str] = None


class ChatRequest(BaseModel):
    """Request payload for the multi-turn expert cybersecurity advisor chat endpoint."""

    question: str = Field(default="", description="User question or scenario.")
    tool_output: str = Field(default="", description="Optional pasted tool output, headers, or logs.")
    session_id: str = Field(default="default", min_length=1, max_length=64)
    model: Optional[str] = None
    report_name: Optional[str] = Field(
        default=None,
        description="Optional report filename inside reports/ to inject as verified findings context.",
    )
    include_latest_report: bool = Field(
        default=False,
        description="If true and report_name is omitted, automatically attach the latest .md/.json report.",
    )
    attachments: list[dict[str, Any]] = Field(
        default_factory=list,
        description="Optional parsed file/image attachments from /api/attachments/parse.",
    )


class FreeChatRequest(BaseModel):
    """Request payload for the independent multi-turn general chat endpoint."""

    message: str = Field(default="", max_length=20000, description="User chat message.")
    session_id: str = Field(default="free_default", min_length=1, max_length=64)
    provider: Literal["default", "openrouter", "groq"] = Field(
        default="default",
        description="Optional LLM provider for Free Chat (default, openrouter, or groq).",
    )
    model: Optional[str] = Field(default=None, max_length=160)
    system_prompt: Optional[str] = Field(default=None, max_length=8000)
    attachments: list[dict[str, Any]] = Field(
        default_factory=list,
        description="Optional parsed file/image attachments from /api/attachments/parse.",
    )


class FreeChatImageRequest(BaseModel):
    """Request payload for free Flux image generation in Free Chat."""

    prompt: str = Field(default="", max_length=2000, description="Image generation prompt.")
    aspect_ratio: Literal["1:1", "16:9", "9:16"] = Field(
        default="1:1",
        description="Output aspect ratio (1:1, 16:9, or 9:16).",
    )
    model: str = Field(default="flux", max_length=40, description="Fallback Pollinations model name.")
    enhance_prompt: bool = Field(
        default=True,
        description="Translate/refine prompt into a crisp single-sentence English FLUX prompt via Groq.",
    )


class KaliFullScanRequest(BaseModel):
    """Request payload for 4-layer local lab scan orchestration."""

    target: str = Field(..., min_length=1, max_length=255, description="Local/lab target URL or IP.")
    profile: Literal["fast", "deep"] = Field(
        default="fast",
        description="Scan profile: fast or deep.",
    )


class OrchestrateRequest(BaseModel):
    """Request payload for the Master Orchestrator multi-specialist endpoint."""

    task: str = Field(default="", max_length=20000, description="User security task or question.")
    session_id: str = Field(default="default", min_length=1, max_length=64)
    selected_agents: list[str] = Field(
        default_factory=list,
        description="Optional manual specialist agent IDs (up to 3). Empty => Master Orchestrator auto-selects.",
    )
    model: Optional[str] = Field(default=None, max_length=160)
    report_name: Optional[str] = Field(default=None)
    include_latest_report: bool = Field(default=False)
    attachments: list[dict[str, Any]] = Field(default_factory=list)


class DefenseToolRunRequest(BaseModel):
    """Request payload for running a passive local DevSecOps audit tool."""

    tool_id: str = Field(..., min_length=1, max_length=64)
    target_path: str = Field(default=".", min_length=1, max_length=260)


class KnowledgeItemCreateRequest(BaseModel):
    """Request payload for adding a categorized knowledge base card."""

    title: str = Field(..., min_length=1, max_length=180)
    category: str = Field(default="custom_notes", min_length=1, max_length=40)
    content: str = Field(..., min_length=1, max_length=32000)
    tags: list[str] = Field(default_factory=list)


class EngagementCreateRequest(BaseModel):
    """Request payload for creating a persistent SQLite engagement."""

    name: str = Field(..., min_length=1, max_length=160)
    target: str = Field(..., min_length=1, max_length=255)
    notes: str = Field(default="", max_length=4000)


class EngagementEvidenceCreateRequest(BaseModel):
    """Request payload for attaching a Kali Lab / tool evidence output to an engagement."""

    tool: str = Field(..., min_length=1, max_length=100)
    target: str = Field(default="", max_length=255)
    command: str = Field(default="", max_length=1000)
    output: str = Field(..., min_length=1, max_length=200000)


class CveEnrichRequest(BaseModel):
    """Request payload for passive NIST NVD 2.0 CVE & CVSS enrichment."""

    text: str = Field(..., min_length=1, max_length=200000)
    limit_per_product: int = Field(default=3, ge=1, le=10)


class KnowledgeItemUpdateRequest(BaseModel):
    """Request payload for updating an existing knowledge base card."""

    title: Optional[str] = Field(default=None, min_length=1, max_length=180)
    category: Optional[str] = Field(default=None, min_length=1, max_length=40)
    content: Optional[str] = Field(default=None, min_length=1, max_length=32000)
    tags: Optional[list[str]] = None


class ReportExportRequest(BaseModel):
    """Request payload for one-click Markdown / printable HTML Pentest Report export."""

    title: str = Field(default="Pentest Değerlendirme Raporu", min_length=1, max_length=200)
    content: str = Field(..., min_length=1, max_length=200000)
    specialists: list[str] = Field(default_factory=list)
    target: Optional[str] = Field(default=None, max_length=200)
    format: Literal["md", "html"] = Field(default="md")


class ReportImportRequest(BaseModel):
    """Request payload for passive Nmap XML or OWASP ZAP JSON upload and prioritization."""

    filename: str = Field(..., min_length=1, max_length=255)
    content: str = Field(..., min_length=1)
    target_scope: Optional[str] = None
    session_id: str = Field(default="report-import", min_length=1, max_length=64)
    save_report: bool = True


def _build_registry(audit_logger: AuditLogger) -> ToolRegistry:
    registry = ToolRegistry()
    registry.register(CodeSecurityScanner(audit_logger=audit_logger))
    registry.register(ConfigHardeningAuditor(audit_logger=audit_logger))
    registry.register(PassiveReportParser(audit_logger=audit_logger))
    registry.register(CloudContainerAuditor(audit_logger=audit_logger))
    registry.register(ForensicsArtifactAnalyzer(audit_logger=audit_logger))
    registry.register(OSSecurityAuditor(audit_logger=audit_logger))
    registry.register(DependencySupplyChainAuditor(audit_logger=audit_logger))
    return registry


def _safe_resolve_report(reports_dir: Path, filename: str) -> Path:
    """Resolve a report filename strictly inside reports_dir, blocking path traversal."""
    if (
        not filename
        or "\x00" in filename
        or "/" in filename
        or "\\" in filename
        or ".." in filename
        or Path(filename).name != filename
    ):
        raise HTTPException(status_code=400, detail="Geçersiz rapor dosya adı (path traversal engellendi).")

    base_resolved = reports_dir.resolve()
    candidate = (base_resolved / filename).resolve()
    try:
        candidate.relative_to(base_resolved)
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail="Rapor dizini dışına erişim engellendi.",
        ) from exc

    if candidate.parent != base_resolved:
        raise HTTPException(status_code=400, detail="Alt dizin erişimi desteklenmiyor.")

    if not candidate.exists() or not candidate.is_file():
        raise HTTPException(status_code=404, detail=f"Rapor bulunamadı: {filename}")

    return candidate


def _list_report_files(reports_dir: Path) -> list[dict[str, Any]]:
    if not reports_dir.exists():
        return []

    entries: list[dict[str, Any]] = []
    for path in reports_dir.iterdir():
        if not path.is_file():
            continue
        if path.suffix.lower() not in {".md", ".json", ".txt", ".sarif"}:
            continue
        stat = path.stat()
        modified_iso = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat()
        entries.append(
            {
                "filename": path.name,
                "size_bytes": stat.st_size,
                "modified_at": modified_iso,
            }
        )

    entries.sort(key=lambda item: item["modified_at"], reverse=True)
    return entries


def create_app(
    *,
    reports_dir: str | Path = "reports",
    audit_db: str | Path = "logs/audit.db",
    memory_db: str | Path = "logs/memory.db",
    chat_db: str | Path | None = None,
    jobs_db: str | Path | None = None,
    schedules_db: str | Path | None = None,
    suppressions_db: str | Path | None = None,
    engagements_db: str | Path | None = None,
    llm_client: OmniRouteClient | None = None,
    max_request_bytes: int = MAX_REQUEST_BODY_BYTES,
    auth_manager: AuthManager | None = None,
    webhook_notifier: WebhookNotifier | None = None,
    policy_gate: PolicyGate | None = None,
    scheduler_enabled: bool | None = None,
    rate_limit_enabled: bool | None = None,
    rate_limit_general: int | None = None,
    rate_limit_heavy: int | None = None,
    rate_limit_window_seconds: int | None = None,
    defense_allowed_root: str | Path | None = None,
    defense_runner: DefenseToolRunner | None = None,
    knowledge_dir: str | Path | None = None,
) -> FastAPI:
    """Create a configured FastAPI application instance."""
    load_dotenv()
    reports_path = Path(reports_dir)
    audit_path = Path(audit_db)
    memory_path = Path(memory_db)
    chat_path = Path(chat_db) if chat_db is not None else (audit_path.parent / "chat_history.db")
    jobs_path = Path(jobs_db) if jobs_db is not None else (audit_path.parent / "jobs.db")
    schedules_path = (
        Path(schedules_db) if schedules_db is not None else (audit_path.parent / "schedules.db")
    )
    suppressions_path = (
        Path(suppressions_db)
        if suppressions_db is not None
        else (audit_path.parent / "suppressions.db")
    )
    engagements_path = (
        Path(engagements_db)
        if engagements_db is not None
        else (audit_path.parent / "engagements.db")
    )

    active_auth = auth_manager if auth_manager is not None else AuthManager(load_env=True)
    active_notifier = (
        webhook_notifier
        if webhook_notifier is not None
        else WebhookNotifier(audit_db=audit_path, load_env=True)
    )
    active_policy_gate = (
        policy_gate if policy_gate is not None else PolicyGate(load_env=True)
    )
    suppression_store = SuppressionStore(
        db_path=suppressions_path,
        audit_logger=AuditLogger(db_path=audit_path),
    )
    job_manager = JobManager(
        db_path=jobs_path,
        audit_logger=AuditLogger(db_path=audit_path),
        max_workers=2,
    )
    progress_tracker = AnalysisProgressTracker(max_workers=2)
    scheduler = ScanScheduler(
        db_path=schedules_path,
        job_manager=job_manager,
        audit_logger=AuditLogger(db_path=audit_path),
        notifier=active_notifier,
        reports_dir=reports_path,
        enabled=scheduler_enabled,
        load_env=True,
    )
    rate_limiter = _SlidingWindowRateLimiter(
        enabled=(
            rate_limit_enabled
            if rate_limit_enabled is not None
            else _parse_bool_env("RATE_LIMIT_ENABLED", default=True)
        ),
        general_limit=(
            rate_limit_general
            if rate_limit_general is not None
            else _parse_int_env("RATE_LIMIT_GENERAL_PER_MIN", DEFAULT_RATE_LIMIT_GENERAL_PER_MIN)
        ),
        heavy_limit=(
            rate_limit_heavy
            if rate_limit_heavy is not None
            else _parse_int_env("RATE_LIMIT_HEAVY_PER_MIN", DEFAULT_RATE_LIMIT_HEAVY_PER_MIN)
        ),
        window_seconds=(
            rate_limit_window_seconds
            if rate_limit_window_seconds is not None
            else _parse_int_env("RATE_LIMIT_WINDOW_SECONDS", DEFAULT_RATE_LIMIT_WINDOW_SECONDS)
        ),
    )

    application = FastAPI(
        title="Siber Ajan - Yerel Yönetim Paneli",
        description="Modüler otonom savunma güvenliği ajanı için yerel (127.0.0.1) yönetim arayüzü.",
        version="3.2.0",
    )
    application.state.audit_db = audit_path
    application.include_router(kali_router)

    def _get_services() -> tuple[AuditLogger, KnowledgeBase, ToolRegistry]:
        audit_logger = AuditLogger(db_path=audit_path)
        knowledge_base = KnowledgeBase(db_path=memory_path)
        registry = _build_registry(audit_logger)
        return audit_logger, knowledge_base, registry

    @application.middleware("http")
    async def security_hardening_middleware(request: Request, call_next: Any) -> Response:
        # 1. Host Header validation (DNS Rebinding protection)
        raw_host = request.headers.get("host", "")
        parsed_host = _extract_host_without_port(raw_host)
        is_in_memory_testclient = (
            request.client is not None and request.client.host == "testclient"
        )
        host_allowed = (
            parsed_host in ALLOWED_LOCAL_HOSTS
            or (parsed_host == "testserver" and is_in_memory_testclient)
        )
        if not host_allowed:
            return JSONResponse(
                status_code=403,
                content={
                    "detail": "Geçersiz Host başlığı reddedildi (DNS Rebinding koruması)."
                },
                headers=SECURITY_HEADERS,
            )

        # 2. Request / Upload body size limit enforcement
        content_length_raw = request.headers.get("content-length")
        if content_length_raw is not None:
            if not content_length_raw.strip().isdigit():
                return JSONResponse(
                    status_code=400,
                    content={"detail": "Geçersiz Content-Length başlığı."},
                    headers=SECURITY_HEADERS,
                )
            if int(content_length_raw.strip()) > max_request_bytes:
                return JSONResponse(
                    status_code=413,
                    content={
                        "detail": (
                            f"İstek gövdesi maksimum boyut sınırını "
                            f"({max_request_bytes} bayt) aşıyor."
                        )
                    },
                    headers=SECURITY_HEADERS,
                )
        elif request.method in {"POST", "PUT", "PATCH"}:
            body = await request.body()
            if len(body) > max_request_bytes:
                return JSONResponse(
                    status_code=413,
                    content={
                        "detail": (
                            f"İstek gövdesi maksimum boyut sınırını "
                            f"({max_request_bytes} bayt) aşıyor."
                        )
                    },
                    headers=SECURITY_HEADERS,
                )

        req_path = request.url.path
        client_ip = request.client.host if request.client is not None else "unknown"

        # 3. Sliding-window per-IP Rate Limiting on API routes
        if req_path.startswith("/api/"):
            allowed, retry_after = rate_limiter.check(client_ip, req_path)
            if not allowed:
                try:
                    audit_logger, _, _ = _get_services()
                    audit_logger.log_event(
                        agent_name="web_rate_limit",
                        action="rate_limit",
                        target=req_path,
                        status="RATE_LIMITED",
                        details={"client_ip": client_ip, "retry_after": retry_after},
                    )
                except Exception:
                    pass
                return JSONResponse(
                    status_code=429,
                    content={
                        "detail": (
                            "Çok fazla istek gönderildi. Lütfen biraz bekleyip tekrar deneyin."
                        )
                    },
                    headers={**SECURITY_HEADERS, "Retry-After": str(retry_after)},
                )

        # 4. Optional Authentication (Cookie / Bearer / X-API-Key) + RBAC for /api/*
        if (
            active_auth.enabled
            and req_path.startswith("/api/")
            and req_path not in AUTH_PUBLIC_API_PATHS
        ):
            identity_user: str | None = None
            identity_role: str | None = None

            api_key_info = active_auth.verify_api_key(
                request.headers.get(API_KEY_HEADER_NAME)
            )
            if api_key_info is not None:
                identity_user = api_key_info["username"]
                identity_role = api_key_info["role"]
            else:
                token = active_auth.extract_token(
                    request.headers.get("authorization"),
                    request.cookies.get(SESSION_COOKIE_NAME),
                )
                claims = active_auth.verify_token(token) if token else None
                if claims is not None:
                    identity_user = str(claims.get("sub") or "")
                    identity_role = str(claims.get("role") or "viewer")

            if not identity_user or not identity_role:
                try:
                    audit_logger, _, _ = _get_services()
                    audit_logger.log_event(
                        agent_name="web_auth",
                        action="api_access",
                        target=req_path,
                        status="AUTH_FAILED",
                        details={"client_ip": client_ip, "method": request.method},
                    )
                except Exception:
                    pass
                return JSONResponse(
                    status_code=401,
                    content={
                        "detail": "Kimlik doğrulama gerekli veya oturum süresi dolmuş."
                    },
                    headers={**SECURITY_HEADERS, "WWW-Authenticate": "Bearer"},
                )

            if not is_role_authorized(identity_role, request.method, req_path):
                try:
                    audit_logger, _, _ = _get_services()
                    audit_logger.log_event(
                        agent_name="web_auth",
                        action="rbac_check",
                        target=req_path,
                        status="AUTH_FORBIDDEN",
                        details={
                            "username": identity_user,
                            "role": identity_role,
                            "method": request.method,
                            "client_ip": client_ip,
                        },
                    )
                except Exception:
                    pass
                return JSONResponse(
                    status_code=403,
                    content={
                        "detail": (
                            f"Bu işlem için yetkiniz bulunmuyor (rol: '{identity_role}')."
                        )
                    },
                    headers=SECURITY_HEADERS,
                )

            request.state.auth_user = identity_user
            request.state.auth_role = identity_role

        # 5. Execute downstream route with safe error boundary & mandatory security headers
        try:
            response = await call_next(request)
        except Exception as exc:
            try:
                audit_logger, _, _ = _get_services()
                audit_logger.log_event(
                    agent_name="web_dashboard",
                    action="unhandled_exception",
                    target=request.url.path,
                    status="FAILED",
                    details={"error_type": type(exc).__name__},
                )
            except Exception:
                pass
            return JSONResponse(
                status_code=500,
                content={"detail": "Sunucu tarafında beklenmeyen bir hata oluştu."},
                headers=SECURITY_HEADERS,
            )

        for header_name, header_value in SECURITY_HEADERS.items():
            response.headers[header_name] = header_value
        return response

    @application.exception_handler(HTTPException)
    async def sanitized_http_exception_handler(
        request: Request, exc: HTTPException
    ) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": _sanitize_error_detail(exc.detail)},
            headers=SECURITY_HEADERS,
        )

    @application.exception_handler(Exception)
    async def sanitized_unhandled_exception_handler(
        request: Request, exc: Exception
    ) -> JSONResponse:
        try:
            audit_logger, _, _ = _get_services()
            audit_logger.log_event(
                agent_name="web_dashboard",
                action="unhandled_exception",
                target=request.url.path,
                status="FAILED",
                details={"error_type": type(exc).__name__},
            )
        except Exception:
            pass
        return JSONResponse(
            status_code=500,
            content={"detail": "Sunucu tarafında beklenmeyen bir hata oluştu."},
            headers=SECURITY_HEADERS,
        )

    def _get_chat_store() -> ChatHistoryStore:
        return ChatHistoryStore(db_path=chat_path)

    @application.get("/", response_class=HTMLResponse)
    def serve_dashboard() -> HTMLResponse:
        if not INDEX_HTML_PATH.is_file():
            raise HTTPException(status_code=500, detail="Dashboard arayüz dosyası bulunamadı.")
        html = INDEX_HTML_PATH.read_text(encoding="utf-8")
        return HTMLResponse(content=html, status_code=200)

    @application.get("/api/health")
    def healthcheck() -> dict[str, str]:
        """Minimal unauthenticated healthcheck endpoint for Docker/load balancers."""
        return {"status": "ok", "version": APP_VERSION}

    @application.get("/api/auth/status")
    def get_auth_status(request: Request) -> dict[str, Any]:
        if not active_auth.enabled:
            return {
                "auth_enabled": False,
                "authenticated": True,
                "username": None,
            }

        api_key_info = active_auth.verify_api_key(
            request.headers.get(API_KEY_HEADER_NAME)
        )
        if api_key_info is not None:
            return {
                "auth_enabled": True,
                "authenticated": True,
                "username": api_key_info["username"],
            }

        token = active_auth.extract_token(
            request.headers.get("authorization"),
            request.cookies.get(SESSION_COOKIE_NAME),
        )
        claims = active_auth.verify_token(token) if token else None
        return {
            "auth_enabled": True,
            "authenticated": claims is not None,
            "username": claims.get("sub") if claims else None,
        }

    @application.post("/api/auth/login")
    def login(payload: LoginRequest, request: Request) -> JSONResponse:
        audit_logger, _, _ = _get_services()
        client_ip = request.client.host if request.client is not None else "unknown"

        if not active_auth.enabled:
            return JSONResponse(
                status_code=200,
                content={
                    "status": "SUCCESS",
                    "auth_enabled": False,
                    "authenticated": True,
                    "username": payload.username.strip(),
                    "role": "admin",
                },
            )

        user_info = active_auth.authenticate_user(payload.username, payload.password)
        if user_info is None:
            audit_logger.log_event(
                agent_name="web_auth",
                action="login",
                target=client_ip,
                status="AUTH_FAILED",
                details={"username": payload.username.strip()},
            )
            raise HTTPException(
                status_code=401,
                detail="Geçersiz kullanıcı adı veya parola.",
            )

        token = active_auth.create_token(user_info["username"], role=user_info["role"])
        audit_logger.log_event(
            agent_name="web_auth",
            action="login",
            target=client_ip,
            status="COMPLETED",
            details={"username": user_info["username"], "role": user_info["role"]},
        )
        response = JSONResponse(
            status_code=200,
            content={
                "status": "SUCCESS",
                "auth_enabled": True,
                "authenticated": True,
                "username": user_info["username"],
                "role": user_info["role"],
                "access_token": token,
                "token_type": "bearer",
                "expires_in": active_auth.token_ttl_seconds,
            },
        )
        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=token,
            max_age=active_auth.token_ttl_seconds,
            httponly=True,
            samesite="strict",
            path="/",
        )
        return response

    @application.post("/api/auth/logout")
    def logout(request: Request) -> JSONResponse:
        audit_logger, _, _ = _get_services()
        client_ip = request.client.host if request.client is not None else "unknown"
        audit_logger.log_event(
            agent_name="web_auth",
            action="logout",
            target=client_ip,
            status="COMPLETED",
            details={},
        )
        response = JSONResponse(
            status_code=200,
            content={"status": "SUCCESS", "authenticated": False},
        )
        response.delete_cookie(
            key=SESSION_COOKIE_NAME,
            path="/",
            samesite="strict",
            httponly=True,
        )
        return response

    @application.get("/api/status")
    def get_status() -> dict[str, Any]:
        load_dotenv()
        audit_logger, knowledge_base, registry = _get_services()
        tools = registry.list_tools()
        reports = _list_report_files(reports_path)
        recent_events = audit_logger.get_events(limit=1)
        last_event = recent_events[0].model_dump() if recent_events else None

        default_model = os.getenv("DEFAULT_MODEL", "auto")
        fast_attr = getattr(llm_client, "fast_model", None) if llm_client is not None else None
        strong_attr = getattr(llm_client, "strong_model", None) if llm_client is not None else None
        fast_model = (
            fast_attr
            if isinstance(fast_attr, str) and fast_attr
            else (os.getenv("FAST_MODEL") or default_model)
        )
        strong_model = (
            strong_attr
            if isinstance(strong_attr, str) and strong_attr
            else (os.getenv("STRONG_MODEL") or default_model)
        )

        return {
            "status": "ok",
            "bind_host": "127.0.0.1",
            "tools_count": len(tools),
            "tools": tools,
            "reports_count": len(reports),
            "memory_count": knowledge_base.count_entries(),
            "models": {
                "fast_model": fast_model,
                "strong_model": strong_model,
            },
            "total_tokens_logged": audit_logger.get_total_tokens_logged(),
            "last_audit_event": last_event,
        }

    def _execute_analysis_request(request: RunAnalysisRequest) -> dict[str, Any]:
        audit_logger, knowledge_base, registry = _get_services()
        target_path_str = request.path.strip()
        target_path = Path(target_path_str)
        if not target_path.exists():
            audit_logger.log_event(
                agent_name="web_dashboard",
                action=f"api_run_{request.mode}",
                target=target_path_str,
                status="FAILED",
                details={"error": "Target path does not exist"},
            )
            raise HTTPException(
                status_code=400,
                detail="Belirtilen yerel yol bulunamadı.",
            )

        client = llm_client or OmniRouteClient(audit_logger=audit_logger)

        mode_to_context_key = {
            "full-audit": "full_audit_path",
            "scan-code": "scan_path",
            "audit-config": "config_path",
            "analyze-report": "report_path",
            "audit-cloud": "cloud_path",
            "forensics": "forensics_path",
            "audit-os": "os_path",
            "audit-deps": "deps_path",
        }
        mode_to_tool = {
            "scan-code": "code_security_scanner",
            "audit-config": "config_hardening_auditor",
            "analyze-report": "passive_report_parser",
            "audit-cloud": "cloud_container_auditor",
            "forensics": "forensics_artifact_analyzer",
            "audit-os": "os_security_auditor",
            "audit-deps": "dependency_supply_chain_auditor",
        }
        mode_labels = {
            "full-audit": "Kapsamlı Tek Tık Denetim (Full Audit)",
            "scan-code": "Kaynak Kodu Güvenlik Taraması",
            "audit-config": "Yapılandırma Sertleştirme Denetimi",
            "analyze-report": "Pasif Güvenlik Raporu / Log Analizi",
            "audit-cloud": "Bulut ve Container Güvenliği Denetimi",
            "forensics": "Dijital Adli Analiz & IOC Çıkarımı",
            "audit-os": "Linux & Windows İşletim Sistemi Sertleştirme Denetimi",
            "audit-deps": "Bağımlılık ve Tedarik Zinciri (SBOM) Denetimi",
        }

        task_text = request.task or f"{mode_labels[request.mode]} ({target_path_str})"

        if request.multi_agent or request.mode == "full-audit":
            orchestrator = OrchestratorAgent(
                llm_client=client,
                audit_logger=audit_logger,
                tool_registry=registry,
                knowledge_base=knowledge_base,
            )
            context: dict[str, Any] = {
                mode_to_context_key[request.mode]: target_path_str,
                "full_audit": request.mode == "full-audit",
                "export_json": request.export_json,
                "target": target_path_str,
                "task": task_text,
                "output_dir": str(reports_path),
                "model": request.model,
                "suppression_store": suppression_store,
                "policy_gate": active_policy_gate,
            }
            agent_result = orchestrator.run(context)
            if agent_result.status != "SUCCESS":
                raise HTTPException(status_code=500, detail=agent_result.summary)

            saved_path = Path(str(agent_result.metadata.get("report_path", "")))
            json_raw = agent_result.metadata.get("json_report_path")
            json_path = Path(str(json_raw)) if json_raw else None
            return {
                "status": "SUCCESS",
                "mode": request.mode,
                "multi_agent": True,
                "summary": agent_result.summary,
                "report_filename": saved_path.name if saved_path.name else "",
                "report_path": str(saved_path),
                "json_report_filename": json_path.name if json_path else None,
                "json_report_path": str(json_path) if json_path else None,
                "verified_count": agent_result.metadata.get("verified_count", 0),
                "false_positive_count": agent_result.metadata.get("false_positive_count", 0),
                "risk_distribution": agent_result.metadata.get("risk_distribution", {}),
                "executed_agents": agent_result.metadata.get("executed_agents", []),
            }

        # Single-tool direct run + ReportingAgent (without VerificationAgent)
        tool_name = mode_to_tool[request.mode]
        tool = registry.get_tool(tool_name)
        tool_result = tool.run(target_path_str)
        if not tool_result.success:
            raise HTTPException(
                status_code=500,
                detail=tool_result.error or f"'{tool_name}' çalıştırılırken hata oluştu.",
            )

        reporter = ReportingAgent(llm_client=client, audit_logger=audit_logger)
        report_res = reporter.execute(
            {
                mode_to_context_key[request.mode]: target_path_str,
                "export_json": request.export_json,
                "target": target_path_str,
                "task": task_text,
                "findings": [
                    {**f, "verified": True, "confidence": f.get("severity", "medium")}
                    for f in tool_result.findings
                ],
                "executed_agents": [tool_name, reporter.name],
                "output_dir": str(reports_path),
                "model": request.model,
            }
        )
        if report_res.status != "SUCCESS":
            raise HTTPException(status_code=500, detail=report_res.summary)

        saved_path = Path(str(report_res.metadata.get("report_path", "")))
        json_raw = report_res.metadata.get("json_report_path")
        json_path = Path(str(json_raw)) if json_raw else None
        return {
            "status": "SUCCESS",
            "mode": request.mode,
            "multi_agent": False,
            "summary": report_res.summary,
            "report_filename": saved_path.name if saved_path.name else "",
            "report_path": str(saved_path),
            "json_report_filename": json_path.name if json_path else None,
            "json_report_path": str(json_path) if json_path else None,
            "verified_count": len(tool_result.findings),
            "false_positive_count": 0,
            "risk_distribution": report_res.metadata.get("risk_distribution", {}),
            "executed_agents": [tool_name, reporter.name],
        }

    @application.post("/api/run")
    def run_analysis(request: RunAnalysisRequest) -> dict[str, Any]:
        return _execute_analysis_request(request)

    @application.post("/api/jobs/run", status_code=202)
    def enqueue_analysis_job(request: RunAnalysisRequest) -> dict[str, Any]:
        target_path_str = request.path.strip()
        if not Path(target_path_str).exists():
            raise HTTPException(
                status_code=400,
                detail="Belirtilen yerel yol bulunamadı.",
            )

        record = job_manager.submit_job(
            mode=request.mode,
            target=target_path_str,
            runner=lambda: _execute_analysis_request(request),
            notifier=active_notifier,
        )
        return record.model_dump()

    @application.get("/api/jobs")
    def list_jobs(limit: int = Query(default=25, ge=1, le=200)) -> dict[str, Any]:
        jobs = job_manager.list_jobs(limit=limit)
        return {
            "count": len(jobs),
            "jobs": [job.model_dump() for job in jobs],
        }

    @application.get("/api/jobs/{job_id}")
    def get_job_status(job_id: str) -> dict[str, Any]:
        record = job_manager.get_job(job_id)
        if record is None:
            raise HTTPException(status_code=404, detail="Görev bulunamadı.")
        return record.model_dump()

    def _execute_schedule_record(schedule: ScheduleRecord) -> dict[str, Any]:
        req = RunAnalysisRequest(
            mode=schedule.task_type,  # type: ignore[arg-type]
            path=schedule.target_path,
            multi_agent=True,
            export_json=False,
            task=f"Zamanlanmış Tarama: {schedule.name}",
        )
        return _execute_analysis_request(req)

    if scheduler.enabled:
        scheduler.start(_execute_schedule_record)

    @application.get("/api/schedules")
    def list_schedules(limit: int = Query(default=100, ge=1, le=500)) -> dict[str, Any]:
        items = scheduler.list_schedules(limit=limit)
        return {
            "scheduler_enabled": scheduler.enabled,
            "count": len(items),
            "schedules": [item.model_dump() for item in items],
        }

    @application.post("/api/schedules", status_code=201)
    def create_schedule(payload: CreateScheduleRequest) -> dict[str, Any]:
        try:
            record = scheduler.create_schedule(
                name=payload.name,
                task_type=payload.task_type,
                target_path=payload.target_path,
                interval_minutes=payload.interval_minutes,
                enabled=payload.enabled,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return record.model_dump()

    @application.delete("/api/schedules/{schedule_id}")
    def delete_schedule(schedule_id: str) -> dict[str, Any]:
        deleted = scheduler.delete_schedule(schedule_id)
        if not deleted:
            raise HTTPException(status_code=404, detail="Zamanlama kaydı bulunamadı.")
        return {"status": "DELETED", "schedule_id": schedule_id}

    @application.post("/api/schedules/{schedule_id}/trigger", status_code=202)
    def trigger_schedule(schedule_id: str) -> dict[str, Any]:
        try:
            updated_schedule, job = scheduler.trigger_schedule(
                schedule_id,
                execute_fn=_execute_schedule_record,
                notifier=active_notifier,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return {
            "status": "TRIGGERED",
            "schedule": updated_schedule.model_dump(),
            "job": job.model_dump(),
        }

    @application.get("/api/analytics/summary")
    def get_analytics_summary() -> dict[str, Any]:
        analytics = SecurityAnalytics(
            reports_dir=reports_path,
            security_guard=SecurityGuard(),
        )
        return analytics.get_summary()

    @application.get("/api/suppressions")
    def list_suppressions(
        include_expired: bool = Query(default=True),
        limit: int = Query(default=200, ge=1, le=500),
    ) -> dict[str, Any]:
        records = suppression_store.list_suppressions(
            include_expired=include_expired,
            limit=limit,
        )
        active_count = sum(1 for rec in records if rec.active)
        return {
            "count": len(records),
            "active_count": active_count,
            "suppressions": [rec.model_dump() for rec in records],
        }

    @application.post("/api/suppressions", status_code=201)
    def create_suppression(
        payload: CreateSuppressionRequest,
        request: Request,
    ) -> dict[str, Any]:
        approver = getattr(request.state, "auth_user", None) or "admin"
        try:
            record = suppression_store.add_suppression(
                fingerprint=payload.fingerprint,
                rule_id=payload.rule_id,
                reason=payload.reason,
                approved_by=str(approver),
                expires_days=payload.expires_days,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return record.model_dump()

    @application.delete("/api/suppressions/{suppression_id}")
    def delete_suppression(suppression_id: str) -> dict[str, Any]:
        removed = suppression_store.remove_suppression(suppression_id)
        if not removed:
            raise HTTPException(status_code=404, detail="İstisna kaydı bulunamadı.")
        return {"status": "DELETED", "suppression_id": suppression_id}

    @application.get("/api/policy/evaluate/{report_name:path}")
    def evaluate_report_policy(report_name: str) -> dict[str, Any]:
        report_file = _safe_resolve_report(reports_path, report_name)
        if report_file.suffix.lower() not in {".md", ".json"}:
            raise HTTPException(
                status_code=400,
                detail="Quality Gate değerlendirmesi yalnızca .md ve .json raporları için desteklenir.",
            )
        return active_policy_gate.evaluate_report_file(
            report_file,
            suppression_store=suppression_store,
        )

    @application.post("/api/reports/export")
    def export_pentest_report(request: ReportExportRequest) -> Response:
        """Export an expert analysis response as a sanitized Markdown (.md) or printable HTML report."""
        audit_logger, _, _ = _get_services()
        guard = SecurityGuard()

        safe_title = guard.redact_secrets(request.title.strip()) or "Pentest Değerlendirme Raporu"
        safe_content = guard.redact_secrets(request.content.strip())
        raw_target = guard.redact_secrets((request.target or "").strip())
        if (
            not raw_target
            or raw_target.lower() == "default"
            or re.fullmatch(r"chat-[a-zA-Z0-9_-]+", raw_target, flags=re.IGNORECASE)
        ):
            safe_target = "Belirtilmedi"
        else:
            safe_target = raw_target
        safe_specialists = [
            guard.redact_secrets(str(s).strip())
            for s in request.specialists
            if str(s).strip()
        ]
        now_utc = datetime.now(timezone.utc)
        timestamp_str = now_utc.strftime("%Y-%m-%d %H:%M:%S UTC")
        file_stamp = now_utc.strftime("%Y%m%d_%H%M%S")
        slug = re.sub(r"[^a-zA-Z0-9_-]+", "_", safe_title.lower()).strip("_")[:40] or "pentest_report"

        if request.format == "md":
            specialists_line = ", ".join(safe_specialists) if safe_specialists else "Siber Ajan Uzman Danışmanı"
            md_body = (
                f"# {safe_title}\n\n"
                f"- **Tarih:** {timestamp_str}\n"
                f"- **Hedef:** `{safe_target}`\n"
                f"- **Görev Alan Uzmanlar:** {specialists_line}\n"
                f"- **Üretici:** Siber Ajan v{APP_VERSION}\n\n"
                f"---\n\n"
                f"{safe_content}\n"
            )
            payload_bytes = md_body.encode("utf-8")
            filename = f"{slug}_{file_stamp}.md"
            media_type = "text/markdown; charset=utf-8"
        else:
            esc_title = html_lib.escape(safe_title, quote=True)
            esc_target = html_lib.escape(safe_target, quote=True)
            esc_time = html_lib.escape(timestamp_str, quote=True)
            spec_badges = (
                "".join(
                    f'<span class="badge">{html_lib.escape(s, quote=True)}</span>'
                    for s in safe_specialists
                )
                if safe_specialists
                else '<span class="badge">Siber Ajan Uzman Danışmanı</span>'
            )

            # Safely format fenced code blocks & prose while HTML-escaping every character
            code_blocks: list[str] = []

            def _stash_code(match: re.Match[str]) -> str:
                idx = len(code_blocks)
                code_text = html_lib.escape(match.group(1).strip("\r\n"), quote=True)
                code_blocks.append(f"<pre class=\"code\"><code>{code_text}</code></pre>")
                return f"__EXPORT_CODE_BLOCK_{idx}__"

            staged = re.sub(r"```[a-zA-Z0-9_+-]*\r?\n([\s\S]*?)```", _stash_code, safe_content)
            escaped_prose = html_lib.escape(staged, quote=True)
            escaped_prose = re.sub(r"`([^`\n]+)`", r"<code>\1</code>", escaped_prose)
            escaped_prose = re.sub(r"(?<!\*)\*\*([^*\n]+)\*\*(?!\*)", r"<strong>\1</strong>", escaped_prose)
            escaped_prose = escaped_prose.replace("\r\n", "\n").replace("\n", "<br/>\n")
            for idx, block_html in enumerate(code_blocks):
                escaped_prose = escaped_prose.replace(f"__EXPORT_CODE_BLOCK_{idx}__", block_html)

            html_doc = f"""<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="UTF-8" />
<title>{esc_title}</title>
<style>
  body {{ font-family: "Segoe UI", system-ui, -apple-system, sans-serif; color: #0f172a; background: #f8fafc; margin: 0; padding: 32px; line-height: 1.6; }}
  .sheet {{ max-width: 900px; margin: 0 auto; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 32px 36px; box-shadow: 0 4px 18px rgba(15,23,42,0.06); }}
  .header {{ border-bottom: 2px solid #0284c7; padding-bottom: 16px; margin-bottom: 22px; }}
  h1 {{ margin: 0 0 10px 0; font-size: 1.6rem; color: #0f172a; }}
  .meta {{ font-size: 0.88rem; color: #475569; display: flex; flex-wrap: wrap; gap: 16px; margin-bottom: 10px; }}
  .badges {{ display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }}
  .badge {{ display: inline-block; padding: 3px 10px; border-radius: 999px; background: #e0f2fe; color: #0369a1; font-size: 0.78rem; font-weight: 600; }}
  .content {{ font-size: 0.95rem; color: #1e293b; word-break: break-word; }}
  pre.code {{ background: #0f172a; color: #e2e8f0; padding: 12px 14px; border-radius: 8px; overflow-x: auto; font-size: 0.84rem; line-height: 1.45; white-space: pre-wrap; }}
  code {{ background: #f1f5f9; padding: 1px 5px; border-radius: 4px; font-family: Consolas, ui-monospace, monospace; font-size: 0.88em; }}
  pre.code code {{ background: transparent; padding: 0; color: inherit; }}
  .footer {{ margin-top: 28px; padding-top: 12px; border-top: 1px solid #e2e8f0; font-size: 0.78rem; color: #64748b; display: flex; justify-content: space-between; }}
  .print-btn {{ float: right; background: #0284c7; color: #fff; border: none; border-radius: 6px; padding: 7px 14px; font-size: 0.84rem; font-weight: 600; cursor: pointer; }}
  @media print {{
    body {{ background: #ffffff; padding: 0; }}
    .sheet {{ border: none; box-shadow: none; padding: 0; max-width: 100%; }}
    .print-btn {{ display: none; }}
  }}
</style>
</head>
<body>
  <div class="sheet">
    <button class="print-btn" onclick="window.print()">Yazdır / PDF Kaydet</button>
    <div class="header">
      <h1>{esc_title}</h1>
      <div class="meta">
        <span><strong>Tarih:</strong> {esc_time}</span>
        <span><strong>Hedef:</strong> <code>{esc_target}</code></span>
      </div>
      <div class="badges">{spec_badges}</div>
    </div>
    <div class="content">{escaped_prose}</div>
    <div class="footer">
      <span>Siber Ajan v{APP_VERSION} — Savunma &amp; Pentest Raporu</span>
      <span>Gizli anahtarlar otomatik maskelenmiştir</span>
    </div>
  </div>
</body>
</html>
"""
            payload_bytes = html_doc.encode("utf-8")
            filename = f"{slug}_{file_stamp}.html"
            media_type = "text/html; charset=utf-8"

        audit_logger.log_event(
            agent_name="web_dashboard",
            action="report_export",
            target=filename,
            status="COMPLETED",
            details={
                "format": request.format,
                "title": safe_title[:120],
                "target": safe_target[:120],
                "specialists_count": len(safe_specialists),
                "size_bytes": len(payload_bytes),
            },
        )

        return Response(
            content=payload_bytes,
            media_type=media_type,
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
            },
        )

    @application.get("/api/reports")
    def list_reports() -> dict[str, Any]:
        reports = _list_report_files(reports_path)
        return {"count": len(reports), "reports": reports}

    @application.get("/api/reports/diff")
    def diff_reports(
        base: str = Query(..., min_length=1, description="Önceki (baz) rapor dosya adı"),
        target: str = Query(..., min_length=1, description="Yeni (hedef) rapor dosya adı"),
    ) -> dict[str, Any]:
        base_file = _safe_resolve_report(reports_path, base)
        target_file = _safe_resolve_report(reports_path, target)
        allowed_ext = {".md", ".json"}
        if base_file.suffix.lower() not in allowed_ext or target_file.suffix.lower() not in allowed_ext:
            raise HTTPException(
                status_code=400,
                detail="Rapor karşılaştırma yalnızca .md ve .json raporları için desteklenir.",
            )

        audit_logger, _, _ = _get_services()
        engine = ReportDiffEngine(security_guard=SecurityGuard())
        diff_result = engine.compare_files(base_file, target_file)

        audit_logger.log_event(
            agent_name="web_dashboard",
            action="report_diff",
            target=f"{base_file.name} -> {target_file.name}",
            status="COMPLETED",
            details={
                "fixed_count": diff_result["summary"]["fixed_count"],
                "new_count": diff_result["summary"]["new_count"],
                "persistent_count": diff_result["summary"]["persistent_count"],
                "trend_status": diff_result["risk_delta"]["status"],
            },
        )
        return diff_result

    def _execute_report_analysis_pipeline(
        request: ReportImportRequest,
        *,
        progress_cb: Callable[[int, str, int, str], None] | None = None,
    ) -> dict[str, Any]:
        """Run the 5-stage report analysis pipeline with optional live progress callbacks."""
        audit_logger, knowledge_base, _ = _get_services()
        chat_store = _get_chat_store()
        guard = SecurityGuard()
        clean_filename = Path(request.filename).name or "uploaded_report"

        def _notify(stage_idx: int, stage_name: str, pct: int, msg: str) -> None:
            if progress_cb is not None:
                progress_cb(stage_idx, stage_name, pct, msg)

        # Stage 1: File size, ALLOWED_TARGETS scope, and XXE/security guard checks
        _notify(
            1,
            "Dosya & XXE/Güvenlik Doğrulama",
            15,
            "Dosya boyutu, kapsam (ALLOWED_TARGETS) ve XXE güvenlik kontrolleri yapılıyor...",
        )
        try:
            guard.check_size_limit(request.content, label=clean_filename)
        except SecurityGuardError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        if request.target_scope and request.target_scope.strip():
            try:
                guard.validate_target(request.target_scope.strip())
            except SecurityGuardError as exc:
                audit_logger.log_event(
                    agent_name="web_dashboard",
                    action="report_import_scope",
                    target=request.target_scope.strip(),
                    status="BLOCKED",
                    details={"error": str(exc), "filename": clean_filename},
                )
                raise HTTPException(status_code=403, detail=str(exc)) from exc

        # Stage 2: SecurityReportImporter (XXE-safe XML / JSON parse & deduplication)
        _notify(
            2,
            "Importer Ajanı",
            35,
            f"'{clean_filename}' dosyası güvenli biçimde ayrıştırılıyor ve tekilleştiriliyor...",
        )
        importer = SecurityReportImporter(audit_logger=audit_logger, security_guard=guard)
        import_result = importer.import_content(request.content, request.filename)
        if not import_result.success:
            raise HTTPException(
                status_code=400,
                detail=import_result.error or "Rapor ayrıştırılamadı.",
            )

        client = llm_client or OmniRouteClient(audit_logger=audit_logger)

        # Stage 3: VerificationAgent (fast tier + False-Positive filtering + KnowledgeBase)
        _notify(
            3,
            "Verification & False-Positive Eleme",
            55,
            f"{len(import_result.findings)} bulgu doğrulanıyor ve yanlış pozitifler eleniyor...",
        )
        verifier = VerificationAgent(
            llm_client=client,
            audit_logger=audit_logger,
            knowledge_base=knowledge_base,
        )
        ver_result = verifier.execute(
            {
                "target": request.target_scope or request.filename,
                "task": f"Imported report triage ({request.filename})",
                "findings": import_result.findings,
            }
        )
        verified_findings = [f for f in ver_result.findings if f.get("verified", True)]

        risk_distribution = {"high": 0, "medium": 0, "low": 0}
        for item in verified_findings:
            sev = str(item.get("severity", "low")).lower()
            if sev in risk_distribution:
                risk_distribution[sev] += 1
            else:
                risk_distribution["low"] += 1

        # Stage 4: Threat/Remediation & LLM Analysis (isolated <untrusted_report_data>)
        _notify(
            4,
            "Threat/Remediation & LLM Analizi",
            80,
            f"{len(verified_findings)} doğrulanmış bulgu için tehdit senaryosu, çözüm önerisi ve LLM değerlendirmesi üretiliyor...",
        )
        advisor = SecurityAdvisorAgent(
            llm_client=client,
            audit_logger=audit_logger,
            knowledge_base=knowledge_base,
            chat_history=chat_store,
            security_guard=guard,
        )
        advisor_result = advisor.execute(
            {
                "question": (
                    f"İçe aktarılan '{clean_filename}' güvenlik raporundaki "
                    f"{len(verified_findings)} bulguyu risk önceliğine göre değerlendir, "
                    f"kök nedenleri ve güvenli doğrulama/sertleştirme adımlarını özetle."
                ),
                "tool_output": import_result.raw_output,
                "session_id": request.session_id,
            }
        )

        # Stage 5: Quality Gate (PASS/FAIL) & Markdown Report Generation
        _notify(
            5,
            "Quality Gate & Rapor Oluşturma",
            95,
            "Kalite Kapısı (Quality Gate PASS/FAIL) değerlendiriliyor ve rapor kaydediliyor...",
        )
        quality_gate_result = active_policy_gate.evaluate_findings(
            verified_findings,
            suppression_store=suppression_store,
            default_target=clean_filename,
        )

        saved_report_filename: str | None = None
        if request.save_report:
            reporter = ReportingAgent(
                llm_client=client,
                audit_logger=audit_logger,
                use_llm=False,
            )
            rep_res = reporter.execute(
                {
                    "target": clean_filename,
                    "task": f"Imported Report Analysis ({clean_filename})",
                    "findings": ver_result.findings,
                    "executed_agents": [
                        importer.name,
                        verifier.name,
                        advisor.name,
                        reporter.name,
                    ],
                    "llm_verification_summary": advisor_result.summary,
                    "policy_gate": active_policy_gate,
                    "suppression_store": suppression_store,
                    "output_dir": str(reports_path),
                }
            )
            if rep_res.status == "SUCCESS" and rep_res.metadata.get("report_path"):
                saved_report_filename = Path(str(rep_res.metadata["report_path"])).name

        return {
            "status": "SUCCESS",
            "filename": clean_filename,
            "import_summary": importer.last_import_summary,
            "risk_distribution": risk_distribution,
            "verified_count": len(verified_findings),
            "findings": verified_findings,
            "assessment_report": advisor_result.summary,
            "rag_hits": advisor_result.metadata.get("rag_hits", 0),
            "report_filename": saved_report_filename,
            "quality_gate": quality_gate_result,
        }

    def _start_tracked_analysis(request: ReportImportRequest) -> dict[str, Any]:
        clean_filename = Path(request.filename).name or "uploaded_report"

        def _worker(
            _job_id: str,
            progress_cb: Callable[[int, str, int, str], None],
        ) -> dict[str, Any]:
            return _execute_report_analysis_pipeline(request, progress_cb=progress_cb)

        def _sanitize_exc(exc: Exception) -> tuple[str, int]:
            if isinstance(exc, HTTPException):
                return (_sanitize_error_detail(exc.detail), int(exc.status_code))
            if isinstance(exc, SecurityGuardError):
                return (_sanitize_error_detail(str(exc)), 400)
            return ("Rapor analizi sırasında beklenmeyen bir hata oluştu.", 500)

        snapshot = progress_tracker.submit_job(
            filename=clean_filename,
            worker_fn=_worker,
            error_sanitizer=_sanitize_exc,
        )
        job_id = snapshot["job_id"]
        return {
            **snapshot,
            "status_url": f"/api/analyze/status/{job_id}",
            "stream_url": f"/api/analyze/stream/{job_id}",
        }

    @application.post("/api/reports/import")
    def import_security_report(request: ReportImportRequest) -> dict[str, Any]:
        return _execute_report_analysis_pipeline(request)

    @application.post("/api/analyze")
    def analyze_security_report_sync(request: ReportImportRequest) -> dict[str, Any]:
        """Backward-compatible synchronous report analysis endpoint."""
        return _execute_report_analysis_pipeline(request)

    @application.post("/api/analyze/start", status_code=202)
    def start_analysis_with_progress(request: ReportImportRequest) -> dict[str, Any]:
        """Start report analysis asynchronously with 5-stage live progress tracking."""
        return _start_tracked_analysis(request)

    @application.post("/api/reports/import/start", status_code=202)
    def start_import_with_progress(request: ReportImportRequest) -> dict[str, Any]:
        """Alias for starting tracked report import analysis."""
        return _start_tracked_analysis(request)

    @application.get("/api/analyze/status/{job_id}")
    def get_analysis_progress_status(job_id: str) -> dict[str, Any]:
        """Lightweight polling endpoint returning current stage, percent, and final result."""
        snapshot = progress_tracker.get_job(job_id)
        if snapshot is None:
            raise HTTPException(status_code=404, detail="Analiz görevi bulunamadı.")
        return snapshot

    @application.get("/api/analyze/stream/{job_id}")
    def stream_analysis_progress(job_id: str) -> StreamingResponse:
        """Server-Sent Events (SSE) stream pushing real-time stage and percentage updates."""
        if progress_tracker.get_job(job_id) is None:
            raise HTTPException(status_code=404, detail="Analiz görevi bulunamadı.")

        def _event_generator() -> Iterator[str]:
            for event_type, payload in progress_tracker.iter_updates(job_id):
                if payload is None:
                    continue
                if event_type == "heartbeat":
                    hb_payload = {
                        "job_id": payload["job_id"],
                        "status": payload["status"],
                        "percent": payload["percent"],
                        "stage_index": payload["stage_index"],
                        "total_stages": payload["total_stages"],
                        "stage_name": payload["stage_name"],
                        "message": payload["message"],
                        "elapsed_seconds": payload["elapsed_seconds"],
                    }
                    yield f"event: progress\ndata: {json.dumps(hb_payload, ensure_ascii=False)}\n\n"
                else:
                    yield f"event: {event_type}\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n"

        return StreamingResponse(
            _event_generator(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    @application.get("/api/reports/{report_name:path}/pdf")
    def export_report_pdf(report_name: str) -> Response:
        report_file = _safe_resolve_report(reports_path, report_name)
        if report_file.suffix.lower() != ".md":
            raise HTTPException(
                status_code=400,
                detail="PDF dışa aktarımı yalnızca .md uzantılı raporlar için desteklenir.",
            )

        audit_logger, _, _ = _get_services()
        exporter = PdfReportExporter(security_guard=SecurityGuard())
        pdf_bytes = exporter.export_file_to_pdf_bytes(report_file)
        pdf_filename = f"{report_file.stem}.pdf"

        audit_logger.log_event(
            agent_name="web_dashboard",
            action="pdf_export",
            target=report_file.name,
            status="COMPLETED",
            details={"pdf_filename": pdf_filename, "size_bytes": len(pdf_bytes)},
        )

        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={
                "Content-Disposition": f'attachment; filename="{pdf_filename}"',
            },
        )

    @application.get("/api/reports/{report_name:path}/sarif")
    def export_report_sarif(report_name: str) -> Response:
        report_file = _safe_resolve_report(reports_path, report_name)
        if report_file.suffix.lower() not in {".md", ".json", ".sarif"}:
            raise HTTPException(
                status_code=400,
                detail="SARIF 2.1.0 dışa aktarımı yalnızca .md, .json veya .sarif raporları için desteklenir.",
            )

        audit_logger, _, _ = _get_services()
        exporter = SarifReportExporter(security_guard=SecurityGuard())
        sarif_bytes = exporter.export_file_to_sarif_bytes(report_file)
        sarif_filename = f"{report_file.stem}.sarif"

        audit_logger.log_event(
            agent_name="web_dashboard",
            action="sarif_export",
            target=report_file.name,
            status="COMPLETED",
            details={"sarif_filename": sarif_filename, "size_bytes": len(sarif_bytes)},
        )

        return Response(
            content=sarif_bytes,
            media_type="application/sarif+json",
            headers={
                "Content-Disposition": f'attachment; filename="{sarif_filename}"',
            },
        )

    @application.get("/api/reports/{report_name:path}/impact")
    def get_report_impact_remediation(report_name: str) -> dict[str, Any]:
        report_file = _safe_resolve_report(reports_path, report_name)
        if report_file.suffix.lower() not in {".md", ".json"}:
            raise HTTPException(
                status_code=400,
                detail="Etki ve düzeltme analizi yalnızca .md ve .json raporları için desteklenir.",
            )

        audit_logger, _, _ = _get_services()
        engine = ImpactRemediationEngine(security_guard=SecurityGuard())
        analysis = engine.analyze_report_file(report_file)

        audit_logger.log_event(
            agent_name="web_dashboard",
            action="impact_analysis",
            target=report_file.name,
            status="COMPLETED",
            details={
                "analyzed_count": analysis["analyzed_count"],
                "compound_risks": len(analysis["compound_risks"]),
            },
        )
        return analysis

    @application.get("/api/reports/{filename:path}/download")
    def download_report(filename: str) -> FileResponse:
        report_file = _safe_resolve_report(reports_path, filename)
        media_type = (
            "application/json"
            if report_file.suffix.lower() == ".json"
            else "text/markdown; charset=utf-8"
        )
        return FileResponse(
            path=report_file,
            filename=report_file.name,
            media_type=media_type,
        )

    @application.get("/api/reports/{filename:path}")
    def get_report(filename: str) -> dict[str, Any]:
        report_file = _safe_resolve_report(reports_path, filename)
        content = report_file.read_text(encoding="utf-8", errors="replace")
        stat = report_file.stat()
        return {
            "filename": report_file.name,
            "size_bytes": stat.st_size,
            "modified_at": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
            "content": content,
        }

    @application.get("/api/memory")
    def search_memory(
        q: str = Query(default="", description="Arama metni"),
        min_trust: float = Query(default=0.5, ge=0.0, le=1.0),
        limit: int = Query(default=20, ge=1, le=100),
    ) -> dict[str, Any]:
        _, knowledge_base, _ = _get_services()
        if q.strip():
            entries = knowledge_base.search(query=q, limit=limit, min_trust=min_trust)
        else:
            entries = knowledge_base.list_recent(limit=limit, min_trust=min_trust)
        return {
            "query": q,
            "min_trust": min_trust,
            "count": len(entries),
            "entries": [entry.model_dump() for entry in entries],
        }

    @application.post("/api/memory/seed")
    def seed_memory() -> dict[str, Any]:
        audit_logger, knowledge_base, _ = _get_services()
        summary = seed_knowledge_base(knowledge_base, audit_logger=audit_logger)
        return {"status": "SUCCESS", **summary}

    @application.get("/api/audit")
    def list_audit_events(limit: int = Query(default=50, ge=1, le=500)) -> dict[str, Any]:
        audit_logger, _, _ = _get_services()
        events = audit_logger.get_events(limit=limit)
        return {
            "count": len(events),
            "events": [event.model_dump() for event in events],
        }

    @application.get("/api/audit/verify")
    def verify_audit_chain() -> dict[str, Any]:
        audit_logger, _, _ = _get_services()
        return audit_logger.verify_chain()

    attachment_parser = AttachmentParser()

    async def _parse_uploaded_files(
        upload_items: list[Any],
        *,
        audit_logger: AuditLogger,
        source_action: str,
    ) -> list[dict[str, Any]]:
        if len(upload_items) > DEFAULT_MAX_ATTACHMENTS:
            raise HTTPException(
                status_code=400,
                detail=f"Tek seferde en fazla {DEFAULT_MAX_ATTACHMENTS} dosya yüklenebilir.",
            )
        parsed_list: list[dict[str, Any]] = []
        for item in upload_items:
            if not hasattr(item, "read") or not hasattr(item, "filename"):
                continue
            raw_filename = str(getattr(item, "filename", "") or "")
            raw_bytes = await item.read()
            try:
                parsed = attachment_parser.parse_bytes(raw_filename, raw_bytes)
                parsed_list.append(parsed.model_dump())
            except AttachmentError as exc:
                audit_logger.log_event(
                    agent_name="web_dashboard",
                    action=source_action,
                    target=raw_filename[:120] or "attachment",
                    status="BLOCKED",
                    details={"error": str(exc)},
                )
                raise HTTPException(status_code=400, detail=str(exc)) from exc
        return parsed_list

    specialist_registry = SpecialistAgentRegistry()
    resolved_defense_root = Path(defense_allowed_root or Path.cwd()).resolve()
    resolved_knowledge_dir = Path(knowledge_dir or "knowledge_base").resolve()

    def _get_knowledge_manager(audit_logger: AuditLogger) -> KnowledgeManager:
        return KnowledgeManager(
            base_dir=resolved_knowledge_dir,
            audit_logger=audit_logger,
            security_guard=SecurityGuard(),
        )

    def _get_engagement_manager(audit_logger: AuditLogger) -> EngagementManager:
        return EngagementManager(
            db_path=engagements_path,
            audit_logger=audit_logger,
            security_guard=SecurityGuard(),
        )

    @application.get("/api/engagements")
    def list_engagements() -> dict[str, Any]:
        """List all persistent SQLite engagements with their evidence counts."""
        audit_logger, _, _ = _get_services()
        em = _get_engagement_manager(audit_logger)
        items = em.list_engagements()
        return {"count": len(items), "engagements": items}

    @application.post("/api/engagements", status_code=201)
    def create_engagement(request: EngagementCreateRequest) -> dict[str, Any]:
        """Create a new persistent pentest engagement."""
        audit_logger, _, _ = _get_services()
        em = _get_engagement_manager(audit_logger)
        try:
            created = em.create_engagement(
                name=request.name,
                target=request.target,
                notes=request.notes,
            )
        except EngagementError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"status": "CREATED", "engagement": created}

    @application.get("/api/engagements/{engagement_id}")
    def get_engagement_detail(engagement_id: int) -> dict[str, Any]:
        """Return a single engagement and all of its stored evidences."""
        audit_logger, _, _ = _get_services()
        em = _get_engagement_manager(audit_logger)
        record = em.get_engagement(engagement_id)
        if record is None:
            raise HTTPException(status_code=404, detail="Vaka bulunamadı.")
        return {"engagement": record}

    @application.post("/api/engagements/{engagement_id}/evidences", status_code=201)
    def add_engagement_evidence(
        engagement_id: int,
        request: EngagementEvidenceCreateRequest,
    ) -> dict[str, Any]:
        """Attach a secret-redacted tool output as evidence to an engagement."""
        audit_logger, _, _ = _get_services()
        em = _get_engagement_manager(audit_logger)
        try:
            evidence = em.add_evidence(
                engagement_id,
                tool=request.tool,
                target=request.target,
                command=request.command,
                output=request.output,
            )
        except EngagementError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if evidence is None:
            raise HTTPException(status_code=404, detail="Vaka bulunamadı.")
        return {
            "status": "CREATED",
            "evidence": evidence,
            "evidence_count": em.count_evidences(engagement_id),
        }

    @application.delete("/api/engagements/{engagement_id}/evidences/{evidence_id}")
    def delete_engagement_evidence(
        engagement_id: int,
        evidence_id: int,
    ) -> dict[str, Any]:
        """Delete a single evidence record from an engagement."""
        audit_logger, _, _ = _get_services()
        em = _get_engagement_manager(audit_logger)
        deleted = em.delete_evidence(engagement_id, evidence_id)
        if not deleted:
            raise HTTPException(status_code=404, detail="Kanıt kaydı bulunamadı.")
        return {
            "status": "DELETED",
            "engagement_id": engagement_id,
            "evidence_id": evidence_id,
        }

    @application.delete("/api/engagements/{engagement_id}")
    def delete_engagement(engagement_id: int) -> dict[str, Any]:
        """Delete an engagement and cascade-delete all linked evidences."""
        audit_logger, _, _ = _get_services()
        em = _get_engagement_manager(audit_logger)
        deleted = em.delete_engagement(engagement_id)
        if not deleted:
            raise HTTPException(status_code=404, detail="Vaka bulunamadı.")
        return {"status": "DELETED", "engagement_id": engagement_id}

    @application.post("/api/cve/enrich")
    def enrich_cve_output(request: CveEnrichRequest) -> dict[str, Any]:
        """Passively extract software versions and enrich them via NIST NVD 2.0 API."""
        audit_logger, _, _ = _get_services()
        result = enrich_output_with_cves(
            request.text,
            limit_per_product=request.limit_per_product,
        )
        audit_logger.log_event(
            agent_name="cve_enricher",
            action="cve_enrich",
            target=f"{len(result['detected'])} software(s)",
            status="WARNING" if result["warnings"] else "COMPLETED",
            details={
                "detected_count": len(result["detected"]),
                "cve_count": len(result["cves"]),
                "cache_hits": result["cache_hits"],
                "warnings_count": len(result["warnings"]),
            },
        )
        return result

    @application.get("/api/knowledge")
    def list_or_search_knowledge(
        q: str = Query(default="", description="Anahtar kelime araması"),
        category: str = Query(default="", description="Kategori filtresi"),
        limit: int = Query(default=50, ge=1, le=200),
    ) -> dict[str, Any]:
        """List or search categorized knowledge base cards."""
        audit_logger, _, _ = _get_services()
        km = _get_knowledge_manager(audit_logger)
        try:
            items = km.list_items(
                category=category.strip() or None,
                query=q.strip() or None,
                limit=limit,
            )
        except KnowledgeBaseError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {
            "count": len(items),
            "query": q,
            "category": category or None,
            "categories": list(ALLOWED_KB_CATEGORIES),
            "items": items,
        }

    @application.post("/api/knowledge", status_code=201)
    def create_knowledge_item(request: KnowledgeItemCreateRequest) -> dict[str, Any]:
        """Create a new secret-redacted knowledge card under knowledge_base/<category>/."""
        audit_logger, _, _ = _get_services()
        km = _get_knowledge_manager(audit_logger)
        try:
            created = km.add_item(
                title=request.title,
                category=request.category,
                content=request.content,
                tags=request.tags,
            )
        except KnowledgeBaseError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"status": "CREATED", "item": created}

    @application.put("/api/knowledge/{item_id:path}")
    def update_knowledge_item(
        item_id: str,
        request: KnowledgeItemUpdateRequest,
    ) -> dict[str, Any]:
        """Update an editable user knowledge card."""
        audit_logger, _, _ = _get_services()
        km = _get_knowledge_manager(audit_logger)
        try:
            updated = km.update_item(
                item_id,
                title=request.title,
                category=request.category,
                content=request.content,
                tags=request.tags,
            )
        except KnowledgeBaseError as exc:
            msg = str(exc)
            code = 404 if "bulunamadı" in msg else 400
            raise HTTPException(status_code=code, detail=msg) from exc
        return {"status": "UPDATED", "item": updated}

    @application.delete("/api/knowledge/{item_id:path}")
    def delete_knowledge_item(item_id: str) -> dict[str, Any]:
        """Delete a user knowledge card (path traversal & built-in docs protected)."""
        audit_logger, _, _ = _get_services()
        km = _get_knowledge_manager(audit_logger)
        try:
            deleted = km.delete_item(item_id)
        except KnowledgeBaseError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not deleted:
            raise HTTPException(status_code=404, detail="Bilgi kartı bulunamadı.")
        return {"status": "DELETED", "id": item_id}

    @application.get("/api/defense-tools")
    def list_defense_tools() -> dict[str, Any]:
        """List passive local DevSecOps audit tools and their read-only installation status."""
        which_fn = (
            getattr(defense_runner, "_which", None)
            if defense_runner is not None
            else None
        )
        tools = (
            detect_installed_tools(which_fn=which_fn)
            if callable(which_fn)
            else detect_installed_tools()
        )
        installed_count = sum(1 for item in tools if item.get("installed"))
        return {
            "count": len(tools),
            "installed_count": installed_count,
            "tools": tools,
        }

    @application.post("/api/defense-tools/run")
    def run_defense_tool(request: DefenseToolRunRequest) -> dict[str, Any]:
        """Run a registered passive local DevSecOps tool read-only inside the allowed project root."""
        audit_logger, _, _ = _get_services()
        runner = (
            defense_runner
            if defense_runner is not None
            else DefenseToolRunner(
                allowed_root=resolved_defense_root,
                audit_logger=audit_logger,
                security_guard=SecurityGuard(),
            )
        )
        try:
            return runner.run_tool(
                tool_id=request.tool_id,
                target_path=request.target_path,
            )
        except DefenseRunnerError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @application.get("/api/agents")
    def list_specialist_agents() -> dict[str, Any]:
        """Return all registered specialist agent profiles."""
        profiles = specialist_registry.list_public()
        return {
            "count": len(profiles),
            "max_selectable": MAX_ORCHESTRATED_SPECIALISTS,
            "agents": profiles,
        }

    @application.post("/api/agents/orchestrate")
    async def orchestrate_specialist_agents(raw_request: Request) -> dict[str, Any]:
        """Run Master Orchestrator over 1–3 relevant specialist agents (JSON or multipart/form-data)."""
        audit_logger, knowledge_base, registry = _get_services()
        content_type = (raw_request.headers.get("content-type") or "").lower()

        if "multipart/form-data" in content_type:
            form = await raw_request.form()
            uploads = [v for k, v in form.multi_items() if k in {"files", "file"} and hasattr(v, "read")]
            parsed_attachments = await _parse_uploaded_files(
                uploads,
                audit_logger=audit_logger,
                source_action="orchestrator_attachment",
            )
            raw_selected = str(form.get("selected_agents") or "").strip()
            selected_list: list[str] = []
            if raw_selected:
                try:
                    parsed_sel = json.loads(raw_selected)
                    if isinstance(parsed_sel, list):
                        selected_list = [str(x).strip() for x in parsed_sel if str(x).strip()]
                except json.JSONDecodeError:
                    selected_list = [s.strip() for s in raw_selected.split(",") if s.strip()]
            raw_inc = str(form.get("include_latest_report") or "").strip().lower()
            try:
                request = OrchestrateRequest(
                    task=str(form.get("task") or form.get("question") or ""),
                    session_id=str(form.get("session_id") or "default").strip() or "default",
                    selected_agents=selected_list,
                    model=(str(form.get("model") or "").strip() or None),
                    report_name=(str(form.get("report_name") or "").strip() or None),
                    include_latest_report=raw_inc in {"1", "true", "yes", "on"},
                    attachments=parsed_attachments,
                )
            except ValidationError as exc:
                raise HTTPException(status_code=422, detail="Geçersiz orkestrasyon isteği.") from exc
        else:
            try:
                body_json = await raw_request.json()
                request = OrchestrateRequest(**(body_json if isinstance(body_json, dict) else {}))
            except (json.JSONDecodeError, ValidationError, TypeError) as exc:
                raise HTTPException(status_code=422, detail="Geçersiz JSON orkestrasyon isteği.") from exc

        if not request.task.strip() and not request.attachments:
            raise HTTPException(
                status_code=400,
                detail="Görev metni veya en az bir dosya/görsel eki gereklidir.",
            )

        report_context: dict[str, Any] | None = None
        selected_report_name = (request.report_name or "").strip()
        if not selected_report_name and request.include_latest_report:
            for item in _list_report_files(reports_path):
                fname = str(item.get("filename") or "")
                if fname.lower().endswith((".md", ".json")):
                    selected_report_name = fname
                    break

        if selected_report_name:
            report_file = _safe_resolve_report(reports_path, selected_report_name)
            if report_file.suffix.lower() not in {".md", ".json"}:
                raise HTTPException(
                    status_code=400,
                    detail="Orkestratör bağlamına yalnızca .md veya .json raporları eklenebilir.",
                )
            diff_engine = ReportDiffEngine(security_guard=SecurityGuard())
            rep_target, rep_findings = diff_engine.load_report_findings(report_file)
            report_context = {
                "report_name": report_file.name,
                "target": rep_target,
                "findings": rep_findings,
            }

        chat_store = _get_chat_store()
        client = llm_client or OmniRouteClient(audit_logger=audit_logger)
        orchestrator = OrchestratorAgent(
            llm_client=client,
            audit_logger=audit_logger,
            tool_registry=registry,
            knowledge_base=knowledge_base,
            knowledge_manager=_get_knowledge_manager(audit_logger),
        )
        try:
            return orchestrator.orchestrate_task(
                task=request.task,
                session_id=request.session_id,
                selected_agents=request.selected_agents or None,
                attachments=request.attachments,
                report_context=report_context,
                chat_history=chat_store,
                model=request.model,
            )
        except (ValueError, AttachmentError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            if is_timeout_error(exc):
                audit_logger.log_event(
                    agent_name="orchestrator",
                    action="orchestrate_task",
                    target=f"chat:{request.session_id}",
                    status="TIMEOUT",
                    details={"error_type": type(exc).__name__},
                )
                raise HTTPException(
                    status_code=504,
                    detail="Uzman ajan LLM yanıt süresi aşıldı (zaman aşımı). Lütfen tekrar deneyin veya daha hızlı bir model seçin.",
                ) from exc
            audit_logger.log_event(
                agent_name="orchestrator",
                action="orchestrate_task",
                target=f"chat:{request.session_id}",
                status="FAILED",
                details={"error_type": type(exc).__name__},
            )
            raise HTTPException(
                status_code=502,
                detail="Uzman ajan analizi sırasında LLM sunucusundan yanıt alınamadı.",
            ) from exc
        finally:
            orchestrator = None

    @application.post("/api/attachments/parse")
    async def parse_attachments_endpoint(
        files: list[UploadFile] = File(...),
    ) -> dict[str, Any]:
        """Parse one or more uploaded images/documents/code files safely via multipart/form-data."""
        audit_logger, _, _ = _get_services()
        if not files:
            raise HTTPException(status_code=400, detail="En az bir dosya yüklenmelidir.")
        parsed_list = await _parse_uploaded_files(
            list(files),
            audit_logger=audit_logger,
            source_action="attachment_parse",
        )
        audit_logger.log_event(
            agent_name="web_dashboard",
            action="attachment_parse",
            target=f"{len(parsed_list)} file(s)",
            status="COMPLETED",
            details={"filenames": [p["filename"] for p in parsed_list]},
        )
        return {
            "status": "SUCCESS",
            "count": len(parsed_list),
            "attachments": parsed_list,
        }

    @application.post("/api/chat")
    async def advisor_chat(raw_request: Request) -> dict[str, Any]:
        audit_logger, knowledge_base, _ = _get_services()
        content_type = (raw_request.headers.get("content-type") or "").lower()

        if "multipart/form-data" in content_type:
            form = await raw_request.form()
            uploads = [v for k, v in form.multi_items() if k in {"files", "file"} and hasattr(v, "read")]
            parsed_attachments = await _parse_uploaded_files(
                uploads,
                audit_logger=audit_logger,
                source_action="advisor_attachment",
            )
            raw_inc = str(form.get("include_latest_report") or "").strip().lower()
            try:
                request = ChatRequest(
                    question=str(form.get("question") or ""),
                    tool_output=str(form.get("tool_output") or ""),
                    session_id=str(form.get("session_id") or "default").strip() or "default",
                    model=(str(form.get("model") or "").strip() or None),
                    report_name=(str(form.get("report_name") or "").strip() or None),
                    include_latest_report=raw_inc in {"1", "true", "yes", "on"},
                    attachments=parsed_attachments,
                )
            except ValidationError as exc:
                raise HTTPException(status_code=422, detail="Geçersiz sohbet isteği.") from exc
        else:
            try:
                body_json = await raw_request.json()
                request = ChatRequest(**(body_json if isinstance(body_json, dict) else {}))
            except (json.JSONDecodeError, ValidationError, TypeError) as exc:
                raise HTTPException(status_code=422, detail="Geçersiz JSON sohbet isteği.") from exc

        if not request.question.strip() and not request.tool_output.strip() and not request.attachments:
            raise HTTPException(
                status_code=400,
                detail="Soru, araç çıktısı veya en az bir dosya/görsel ekinden biri doldurulmalıdır.",
            )

        chat_store = _get_chat_store()
        client = llm_client or OmniRouteClient(audit_logger=audit_logger)

        report_context: dict[str, Any] | None = None
        selected_report_name = (request.report_name or "").strip()
        if not selected_report_name and request.include_latest_report:
            for item in _list_report_files(reports_path):
                fname = str(item.get("filename") or "")
                if fname.lower().endswith((".md", ".json")):
                    selected_report_name = fname
                    break

        if selected_report_name:
            report_file = _safe_resolve_report(reports_path, selected_report_name)
            if report_file.suffix.lower() not in {".md", ".json"}:
                raise HTTPException(
                    status_code=400,
                    detail="Sohbet bağlamına yalnızca .md veya .json raporları eklenebilir.",
                )
            diff_engine = ReportDiffEngine(security_guard=SecurityGuard())
            rep_target, rep_findings = diff_engine.load_report_findings(report_file)
            report_context = {
                "report_name": report_file.name,
                "target": rep_target,
                "findings": rep_findings,
            }

        advisor = SecurityAdvisorAgent(
            llm_client=client,
            audit_logger=audit_logger,
            knowledge_base=knowledge_base,
            chat_history=chat_store,
        )
        try:
            result = advisor.execute(
                {
                    "question": request.question,
                    "tool_output": request.tool_output,
                    "session_id": request.session_id,
                    "model": request.model,
                    "report_context": report_context,
                    "attachments": request.attachments,
                }
            )
        except AttachmentError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            if is_timeout_error(exc):
                audit_logger.log_event(
                    agent_name="security_advisor",
                    action="advisor_chat",
                    target=f"chat:{request.session_id}",
                    status="TIMEOUT",
                    details={"error_type": type(exc).__name__},
                )
                raise HTTPException(
                    status_code=504,
                    detail="Danışman LLM yanıt süresi aşıldı (zaman aşımı). Lütfen tekrar deneyin.",
                ) from exc
            audit_logger.log_event(
                agent_name="security_advisor",
                action="advisor_chat",
                target=f"chat:{request.session_id}",
                status="FAILED",
                details={"error_type": type(exc).__name__},
            )
            raise HTTPException(
                status_code=502,
                detail="Danışman LLM sunucusundan yanıt alınamadı.",
            ) from exc
        finally:
            advisor = None

        if result.status != "SUCCESS":
            raise HTTPException(status_code=500, detail=result.summary)

        return {
            "status": "SUCCESS",
            "session_id": result.metadata.get("session_id", request.session_id),
            "answer": result.metadata.get("answer", result.summary),
            "rag_hits": result.metadata.get("rag_hits", 0),
            "rag_context": result.metadata.get("rag_context", []),
            "history_turns_sent": result.metadata.get("history_turns_sent", 0),
            "report_context_name": result.metadata.get("report_context_name"),
            "attachments_count": result.metadata.get("attachments_count", 0),
            "attachment_names": result.metadata.get("attachment_names", []),
            "model_tier": result.metadata.get("model_tier", "strong"),
            "model": result.metadata.get("model", ""),
            "model_fallback_used": result.metadata.get("model_fallback_used", False),
            "token_usage": result.metadata.get("token_usage", {}),
        }

    @application.get("/api/chat/free/models")
    def get_free_chat_models() -> dict[str, Any]:
        """List available LLM models from OmniRoute /v1/models with .env fallback."""
        audit_logger, _, _ = _get_services()
        client = llm_client or OmniRouteClient(audit_logger=audit_logger)
        return list_available_models(client)

    @application.get("/api/openrouter/free-models")
    def get_openrouter_free_models(
        refresh: bool = Query(default=False, description="Bypass 10-minute cache when true."),
    ) -> dict[str, Any]:
        """Fetch live zero-cost `:free` models from OpenRouter with 10-minute TTL cache."""
        return fetch_openrouter_free_models(force_refresh=refresh)

    @application.get("/api/groq/models")
    def get_groq_models(
        refresh: bool = Query(default=False, description="Bypass 10-minute cache when true."),
    ) -> dict[str, Any]:
        """Fetch active chat models from Groq with 10-minute TTL cache and fallback list."""
        audit_logger, _, _ = _get_services()
        client = llm_client or OmniRouteClient(audit_logger=audit_logger)
        return fetch_groq_models(
            api_key=getattr(client, "groq_api_key", None),
            force_refresh=refresh,
        )

    @application.post("/api/chat/free")
    async def free_chat_message(raw_request: Request) -> dict[str, Any]:
        """Independent multi-turn general chat supporting JSON + attachments or multipart/form-data."""
        audit_logger, _, _ = _get_services()
        content_type = (raw_request.headers.get("content-type") or "").lower()

        if "multipart/form-data" in content_type:
            form = await raw_request.form()
            uploads = [v for k, v in form.multi_items() if k in {"files", "file"} and hasattr(v, "read")]
            parsed_attachments = await _parse_uploaded_files(
                uploads,
                audit_logger=audit_logger,
                source_action="free_chat_attachment",
            )
            try:
                request = FreeChatRequest(
                    message=str(form.get("message") or ""),
                    session_id=str(form.get("session_id") or "free_default").strip() or "free_default",
                    provider=str(form.get("provider") or "default").strip().lower() or "default",
                    model=(str(form.get("model") or "").strip() or None),
                    system_prompt=(str(form.get("system_prompt") or "").strip() or None),
                    attachments=parsed_attachments,
                )
            except ValidationError as exc:
                raise HTTPException(status_code=422, detail="Geçersiz serbest sohbet isteği.") from exc
        else:
            try:
                body_json = await raw_request.json()
                request = FreeChatRequest(**(body_json if isinstance(body_json, dict) else {}))
            except (json.JSONDecodeError, ValidationError, TypeError) as exc:
                raise HTTPException(status_code=422, detail="Geçersiz JSON serbest sohbet isteği.") from exc

        if not request.message.strip() and not request.attachments:
            raise HTTPException(
                status_code=400,
                detail="Mesaj alanı veya en az bir dosya/görsel eki gereklidir.",
            )

        chat_store = _get_chat_store()
        client = llm_client or OmniRouteClient(audit_logger=audit_logger)
        service = FreeChatService(
            llm_client=client,
            chat_history=chat_store,
            audit_logger=audit_logger,
        )
        try:
            return service.send_message(
                message=request.message,
                session_id=request.session_id,
                provider=request.provider,
                model=request.model,
                system_prompt=request.system_prompt,
                attachments=request.attachments,
            )
        except (ValueError, AttachmentError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            if is_timeout_error(exc):
                audit_logger.log_event(
                    agent_name="free_chat",
                    action="free_chat_turn",
                    target=f"free_chat:{request.session_id}",
                    status="TIMEOUT",
                    details={"error_type": type(exc).__name__},
                )
                raise HTTPException(
                    status_code=504,
                    detail="LLM yanıt süresi aşıldı (zaman aşımı). Lütfen tekrar deneyin veya daha hızlı bir model seçin.",
                ) from exc
            upstream_status = getattr(exc, "status_code", None)
            audit_logger.log_event(
                agent_name="free_chat",
                action="free_chat_turn",
                target=f"free_chat:{request.session_id}",
                status="FAILED",
                details={
                    "provider": request.provider,
                    "error_type": type(exc).__name__,
                    "upstream_status": upstream_status if isinstance(upstream_status, int) else None,
                },
            )
            if request.provider in {"openrouter", "groq"}:
                provider_label = "Groq" if request.provider == "groq" else "OpenRouter"
                raw_msg = ""
                body_attr = getattr(exc, "body", None)
                if isinstance(body_attr, dict):
                    err_obj = body_attr.get("error")
                    if isinstance(err_obj, dict) and err_obj.get("message"):
                        raw_msg = str(err_obj.get("message"))
                    elif body_attr.get("message"):
                        raw_msg = str(body_attr.get("message"))
                if not raw_msg:
                    raw_msg = str(getattr(exc, "message", "") or exc or "")
                safe_msg = SecurityGuard().redact_secrets(raw_msg).strip()[:400]
                if isinstance(upstream_status, int) and 400 <= upstream_status <= 599:
                    detail_text = (
                        f"{provider_label} HTTP {upstream_status}: {safe_msg}"
                        if safe_msg
                        else f"{provider_label} HTTP {upstream_status} hatası."
                    )
                    raise HTTPException(status_code=upstream_status, detail=detail_text) from exc
                detail_text = (
                    f"{provider_label} hatası ({type(exc).__name__}): {safe_msg}"
                    if safe_msg
                    else f"{provider_label} sunucusundan yanıt alınamadı."
                )
                raise HTTPException(status_code=502, detail=detail_text) from exc
            raise HTTPException(
                status_code=502,
                detail="LLM sunucusundan yanıt alınamadı. Lütfen model veya bağlantıyı kontrol edin.",
            ) from exc
        finally:
            service = None

    @application.post("/api/chat/image")
    def generate_free_chat_image(request: FreeChatImageRequest) -> dict[str, Any]:
        """Generate an image via Hugging Face FLUX.1-schnell (primary) with Pollinations fallback."""
        audit_logger, _, _ = _get_services()
        clean_prompt = request.prompt.strip()
        if not clean_prompt:
            raise HTTPException(
                status_code=400,
                detail="Görsel üretmek için lütfen bir açıklama (prompt) girin.",
            )

        clean_model = request.model.strip() or "flux"
        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,40}", clean_model):
            clean_model = "flux"

        width, height = IMAGE_ASPECT_RATIO_MAP[request.aspect_ratio]

        # Optional Groq fast prompt enhancement (Turkish/English -> clean single-sentence English FLUX prompt)
        effective_prompt = clean_prompt
        prompt_enhanced = False
        groq_key = os.getenv("GROQ_API_KEY", "").strip()
        if request.enhance_prompt and groq_key:
            enhancer_model = (
                os.getenv("GROQ_PROMPT_ENHANCER_MODEL", GROQ_PROMPT_ENHANCER_MODEL).strip()
                or GROQ_PROMPT_ENHANCER_MODEL
            )
            try:
                enh_resp = httpx.post(
                    GROQ_CHAT_COMPLETIONS_URL,
                    headers={
                        "Authorization": f"Bearer {groq_key}",
                        "Content-Type": "application/json",
                    },
                    json={
                        "model": enhancer_model,
                        "temperature": 0.4,
                        "messages": [
                            {
                                "role": "system",
                                "content": (
                                    "You rewrite user image prompts (Turkish or English) into ONE concise, "
                                    "high-quality English FLUX image generation sentence. Ensure a single clear "
                                    "subject (no duplicated objects), clean composition, crisp lighting, sharp "
                                    "details, and avoid tiny unreadable text or watermarks. Output ONLY the final "
                                    "English prompt sentence with no quotes or preamble."
                                ),
                            },
                            {"role": "user", "content": clean_prompt},
                        ],
                    },
                    timeout=12.0,
                )
                if 200 <= int(getattr(enh_resp, "status_code", 0) or 0) < 300:
                    enh_json = enh_resp.json()
                    choices = enh_json.get("choices") if isinstance(enh_json, dict) else None
                    if isinstance(choices, list) and choices:
                        msg_obj = choices[0].get("message") if isinstance(choices[0], dict) else None
                        candidate = str((msg_obj or {}).get("content") or "").strip().strip('"\' ')
                        candidate = re.sub(r"\s+", " ", candidate)
                        if candidate:
                            effective_prompt = candidate[:600]
                            prompt_enhanced = effective_prompt != clean_prompt
            except Exception:
                # Fallback silently to the original prompt if Groq enhancement fails
                effective_prompt = clean_prompt
                prompt_enhanced = False

        def _bytes_to_data_url(raw_data: bytes, raw_ct_header: str) -> tuple[str, str]:
            mime_val = raw_ct_header.split(";")[0].strip().lower()
            if not mime_val.startswith("image/"):
                if raw_data.startswith(b"\x89PNG\r\n\x1a\n"):
                    mime_val = "image/png"
                elif raw_data.startswith(b"RIFF") and raw_data[8:12] == b"WEBP":
                    mime_val = "image/webp"
                else:
                    mime_val = "image/jpeg"
            b64_val = base64.b64encode(raw_data).decode("ascii")
            return f"data:{mime_val};base64,{b64_val}", mime_val

        # 1. Primary generator: Cloudflare Workers AI (@cf/black-forest-labs/flux-1-schnell)
        cf_account_id = os.getenv("CLOUDFLARE_ACCOUNT_ID", "").strip()
        cf_api_token = os.getenv("CLOUDFLARE_API_TOKEN", "").strip()
        provider_error: Optional[str] = None
        hf_error: Optional[str] = None

        if cf_account_id and cf_api_token:
            cf_url = CLOUDFLARE_AI_URL_TEMPLATE.format(
                account_id=quote(cf_account_id, safe="")
            )
            try:
                cf_resp = httpx.post(
                    cf_url,
                    headers={
                        "Authorization": f"Bearer {cf_api_token}",
                        "Content-Type": "application/json",
                        "User-Agent": "SiberAjan-FreeChat/3.5",
                    },
                    json={"prompt": effective_prompt, "steps": CLOUDFLARE_FLUX_STEPS},
                    timeout=60.0,
                    follow_redirects=True,
                )
                cf_status = int(getattr(cf_resp, "status_code", 0) or 0)
                cf_bytes = bytes(getattr(cf_resp, "content", b"") or b"")
                cf_ct = str((getattr(cf_resp, "headers", {}) or {}).get("content-type", "") or "")

                if 200 <= cf_status < 300 and cf_bytes:
                    # 1a. Raw binary image response
                    if cf_ct.lower().startswith("image/") and len(cf_bytes) <= MAX_GENERATED_IMAGE_BYTES:
                        data_url, mime = _bytes_to_data_url(cf_bytes, cf_ct)
                        audit_logger.log_event(
                            agent_name="free_chat_image",
                            action="image_generate",
                            target=HF_FLUX_MODEL_NAME,
                            status="COMPLETED",
                            details={
                                "provider": "cloudflare",
                                "steps": CLOUDFLARE_FLUX_STEPS,
                                "prompt_enhanced": prompt_enhanced,
                                "aspect_ratio": request.aspect_ratio,
                                "width": width,
                                "height": height,
                                "size_bytes": len(cf_bytes),
                                "mime": mime,
                            },
                        )
                        return {
                            "image_data_url": data_url,
                            "prompt": clean_prompt,
                            "used_prompt": effective_prompt,
                            "prompt_enhanced": prompt_enhanced,
                            "width": width,
                            "height": height,
                            "aspect_ratio": request.aspect_ratio,
                            "model": HF_FLUX_MODEL_NAME,
                            "provider": "cloudflare",
                            "provider_error": None,
                            "hf_error": None,
                        }

                    # 1b. Cloudflare JSON response: {"result": {"image": "<base64>"}, "success": true}
                    try:
                        cf_json = json.loads(cf_bytes.decode("utf-8", errors="replace"))
                    except Exception:
                        cf_json = None

                    if isinstance(cf_json, dict) and cf_json.get("success") is True:
                        res_obj = cf_json.get("result")
                        raw_b64 = (
                            str(res_obj.get("image") or "").strip()
                            if isinstance(res_obj, dict)
                            else ""
                        )
                        if raw_b64:
                            if raw_b64.startswith("data:image/"):
                                data_url = raw_b64
                                mime = raw_b64.split(";")[0].replace("data:", "").strip().lower()
                            else:
                                mime = "image/jpeg"
                                try:
                                    decoded_head = base64.b64decode(raw_b64[:32], validate=False)
                                    if decoded_head.startswith(b"\x89PNG\r\n\x1a\n"):
                                        mime = "image/png"
                                    elif decoded_head.startswith(b"RIFF") and decoded_head[8:12] == b"WEBP":
                                        mime = "image/webp"
                                except Exception:
                                    mime = "image/jpeg"
                                data_url = f"data:{mime};base64,{raw_b64}"
                            audit_logger.log_event(
                                agent_name="free_chat_image",
                                action="image_generate",
                                target=HF_FLUX_MODEL_NAME,
                                status="COMPLETED",
                                details={
                                    "provider": "cloudflare",
                                    "aspect_ratio": request.aspect_ratio,
                                    "width": width,
                                    "height": height,
                                    "mime": mime,
                                },
                            )
                            return {
                                "image_data_url": data_url,
                                "prompt": clean_prompt,
                                "used_prompt": effective_prompt,
                                "prompt_enhanced": prompt_enhanced,
                                "width": width,
                                "height": height,
                                "aspect_ratio": request.aspect_ratio,
                                "model": HF_FLUX_MODEL_NAME,
                                "provider": "cloudflare",
                                "provider_error": None,
                                "hf_error": None,
                            }

                raw_cf_msg = ""
                if cf_bytes:
                    try:
                        parsed_cf_err = json.loads(cf_bytes.decode("utf-8", errors="replace"))
                        if isinstance(parsed_cf_err, dict):
                            errs = parsed_cf_err.get("errors")
                            if isinstance(errs, list) and errs and isinstance(errs[0], dict):
                                raw_cf_msg = str(errs[0].get("message") or errs[0])
                            else:
                                raw_cf_msg = str(
                                    parsed_cf_err.get("error")
                                    or parsed_cf_err.get("message")
                                    or ""
                                )
                    except Exception:
                        raw_cf_msg = cf_bytes.decode("utf-8", errors="replace")
                safe_cf_msg = SecurityGuard().redact_secrets(raw_cf_msg).strip()[:300]
                provider_error = (
                    f"Cloudflare HTTP {cf_status}: {safe_cf_msg}"
                    if safe_cf_msg
                    else f"Cloudflare HTTP {cf_status} hatası."
                )
                audit_logger.log_event(
                    agent_name="free_chat_image",
                    action="image_generate_fallback",
                    target=HF_FLUX_MODEL_NAME,
                    status="FALLBACK",
                    details={
                        "from_provider": "cloudflare",
                        "to_provider": "pollinations",
                        "upstream_status": cf_status,
                        "provider_error": provider_error,
                    },
                )
            except Exception as exc:
                safe_exc = SecurityGuard().redact_secrets(str(exc)).strip()[:240]
                provider_error = (
                    f"Cloudflare hatası ({type(exc).__name__}): {safe_exc}"
                    if safe_exc
                    else f"Cloudflare hatası ({type(exc).__name__})"
                )
                audit_logger.log_event(
                    agent_name="free_chat_image",
                    action="image_generate_fallback",
                    target=HF_FLUX_MODEL_NAME,
                    status="FALLBACK",
                    details={
                        "from_provider": "cloudflare",
                        "to_provider": "pollinations",
                        "error_type": type(exc).__name__,
                        "provider_error": provider_error,
                    },
                )

        # 2. Secondary generator: Hugging Face Inference API (when Cloudflare is not configured)
        hf_api_key = os.getenv("HF_API_KEY", "").strip()
        if not (cf_account_id and cf_api_token) and hf_api_key:
            hf_target_url = os.getenv("HF_IMAGE_URL", "").strip() or HF_FLUX_IMAGE_URL
            try:
                hf_resp = httpx.post(
                    hf_target_url,
                    headers={
                        "Authorization": f"Bearer {hf_api_key}",
                        "Accept": "image/jpeg, image/png, image/*",
                        "Content-Type": "application/json",
                        "User-Agent": "SiberAjan-FreeChat/3.5",
                    },
                    json={
                        "inputs": effective_prompt,
                        "parameters": {"width": width, "height": height},
                    },
                    timeout=60.0,
                    follow_redirects=True,
                )
                hf_status = int(getattr(hf_resp, "status_code", 0) or 0)
                hf_bytes = bytes(getattr(hf_resp, "content", b"") or b"")
                hf_ct = str((getattr(hf_resp, "headers", {}) or {}).get("content-type", "") or "")
                is_json_err = "application/json" in hf_ct.lower() or "text/html" in hf_ct.lower()
                if (
                    200 <= hf_status < 300
                    and hf_bytes
                    and len(hf_bytes) <= MAX_GENERATED_IMAGE_BYTES
                    and not is_json_err
                ):
                    data_url, mime = _bytes_to_data_url(hf_bytes, hf_ct)
                    audit_logger.log_event(
                        agent_name="free_chat_image",
                        action="image_generate",
                        target=HF_FLUX_MODEL_NAME,
                        status="COMPLETED",
                        details={
                            "provider": "huggingface",
                            "aspect_ratio": request.aspect_ratio,
                            "width": width,
                            "height": height,
                            "size_bytes": len(hf_bytes),
                            "mime": mime,
                        },
                    )
                    return {
                        "image_data_url": data_url,
                        "prompt": clean_prompt,
                        "used_prompt": effective_prompt,
                        "prompt_enhanced": prompt_enhanced,
                        "width": width,
                        "height": height,
                        "aspect_ratio": request.aspect_ratio,
                        "model": HF_FLUX_MODEL_NAME,
                        "provider": "huggingface",
                        "provider_error": None,
                        "hf_error": None,
                    }

                raw_hf_msg = ""
                if hf_bytes:
                    try:
                        parsed_err = json.loads(hf_bytes.decode("utf-8", errors="replace"))
                        if isinstance(parsed_err, dict):
                            raw_hf_msg = str(
                                parsed_err.get("error")
                                or parsed_err.get("message")
                                or parsed_err.get("detail")
                                or ""
                            )
                    except Exception:
                        raw_hf_msg = hf_bytes.decode("utf-8", errors="replace")
                safe_hf_msg = SecurityGuard().redact_secrets(raw_hf_msg).strip()[:300]
                hf_error = (
                    f"Hugging Face HTTP {hf_status}: {safe_hf_msg}"
                    if safe_hf_msg
                    else f"Hugging Face HTTP {hf_status} hatası."
                )
                provider_error = hf_error
                audit_logger.log_event(
                    agent_name="free_chat_image",
                    action="image_generate_fallback",
                    target=HF_FLUX_MODEL_NAME,
                    status="FALLBACK",
                    details={
                        "from_provider": "huggingface",
                        "to_provider": "pollinations",
                        "upstream_status": hf_status,
                        "hf_error": hf_error,
                    },
                )
            except Exception as exc:
                safe_exc = SecurityGuard().redact_secrets(str(exc)).strip()[:240]
                hf_error = (
                    f"Hugging Face hatası ({type(exc).__name__}): {safe_exc}"
                    if safe_exc
                    else f"Hugging Face hatası ({type(exc).__name__})"
                )
                provider_error = hf_error
                audit_logger.log_event(
                    agent_name="free_chat_image",
                    action="image_generate_fallback",
                    target=HF_FLUX_MODEL_NAME,
                    status="FALLBACK",
                    details={
                        "from_provider": "huggingface",
                        "to_provider": "pollinations",
                        "error_type": type(exc).__name__,
                        "hf_error": hf_error,
                    },
                )

        # 3. Fallback generator: Pollinations.ai
        seed = secrets.randbelow(2_147_483_647) + 1
        encoded_prompt = quote(effective_prompt, safe="")
        image_url = (
            f"{POLLINATIONS_IMAGE_BASE_URL}/{encoded_prompt}"
            f"?width={width}&height={height}&model={quote(clean_model, safe='')}"
            f"&nologo=true&seed={seed}"
        )

        try:
            resp = httpx.get(
                image_url,
                timeout=60.0,
                follow_redirects=True,
                headers={"Accept": "image/*", "User-Agent": "SiberAjan-FreeChat/3.5"},
            )
        except (TimeoutError, httpx.TimeoutException) as exc:
            audit_logger.log_event(
                agent_name="free_chat_image",
                action="image_generate",
                target=clean_model,
                status="TIMEOUT",
                details={
                    "provider": "pollinations",
                    "aspect_ratio": request.aspect_ratio,
                    "error_type": type(exc).__name__,
                },
            )
            raise HTTPException(
                status_code=504,
                detail="Görsel üretim servisi zaman aşımına uğradı (60 sn). Lütfen tekrar deneyin.",
            ) from exc
        except Exception as exc:
            audit_logger.log_event(
                agent_name="free_chat_image",
                action="image_generate",
                target=clean_model,
                status="FAILED",
                details={
                    "provider": "pollinations",
                    "aspect_ratio": request.aspect_ratio,
                    "error_type": type(exc).__name__,
                },
            )
            raise HTTPException(
                status_code=502,
                detail="Görsel üretim servisine bağlanılamadı. Lütfen biraz sonra tekrar deneyin.",
            ) from exc

        status_code = int(getattr(resp, "status_code", 0) or 0)
        if status_code < 200 or status_code >= 300:
            audit_logger.log_event(
                agent_name="free_chat_image",
                action="image_generate",
                target=clean_model,
                status="FAILED",
                details={
                    "provider": "pollinations",
                    "aspect_ratio": request.aspect_ratio,
                    "upstream_status": status_code,
                },
            )
            raise HTTPException(
                status_code=502,
                detail=f"Görsel üretim servisi hata döndürdü (HTTP {status_code}). Lütfen biraz sonra tekrar deneyin.",
            )

        raw_bytes = bytes(getattr(resp, "content", b"") or b"")
        if not raw_bytes:
            raise HTTPException(
                status_code=502,
                detail="Görsel üretim servisi boş yanıt döndürdü.",
            )
        if len(raw_bytes) > MAX_GENERATED_IMAGE_BYTES:
            raise HTTPException(
                status_code=502,
                detail="Üretilen görsel izin verilen maksimum boyut sınırını aşıyor.",
            )

        raw_ct = str((getattr(resp, "headers", {}) or {}).get("content-type", "") or "")
        data_url, mime = _bytes_to_data_url(raw_bytes, raw_ct)

        audit_logger.log_event(
            agent_name="free_chat_image",
            action="image_generate",
            target=clean_model,
            status="COMPLETED",
            details={
                "provider": "pollinations",
                "aspect_ratio": request.aspect_ratio,
                "width": width,
                "height": height,
                "size_bytes": len(raw_bytes),
                "mime": mime,
            },
        )
        return {
            "image_data_url": data_url,
            "prompt": clean_prompt,
            "used_prompt": effective_prompt,
            "prompt_enhanced": prompt_enhanced,
            "width": width,
            "height": height,
            "aspect_ratio": request.aspect_ratio,
            "model": clean_model,
            "provider": "pollinations",
            "provider_error": provider_error,
            "hf_error": hf_error,
            "seed": seed,
        }

    def _get_kali_vm_settings() -> tuple[str, str]:
        vm_name = os.getenv("KALI_VM_NAME", DEFAULT_KALI_VM_NAME).strip() or DEFAULT_KALI_VM_NAME
        if not re.fullmatch(r"[A-Za-z0-9._\-\s]{1,128}", vm_name):
            raise HTTPException(
                status_code=400,
                detail="Geçersiz KALI_VM_NAME değeri. Yalnızca harf, rakam, boşluk ve ._- karakterleri kullanılabilir.",
            )
        vbox_path = (
            os.getenv("VBOXMANAGE_PATH", DEFAULT_VBOXMANAGE_PATH).strip()
            or DEFAULT_VBOXMANAGE_PATH
        )
        return vm_name, vbox_path

    def _vboxmanage_exists(vbox_path: str) -> bool:
        return Path(vbox_path).is_file() or shutil.which(vbox_path) is not None

    def _is_kali_vm_running(vbox_path: str, vm_name: str) -> bool:
        proc = subprocess.run(
            [vbox_path, "list", "runningvms"],
            capture_output=True,
            text=True,
            timeout=10,
            shell=False,
            check=False,
        )
        stdout_text = proc.stdout or ""
        target_quoted = f'"{vm_name}"'.lower()
        for line in stdout_text.splitlines():
            clean_line = line.strip().lower()
            if clean_line.startswith(target_quoted) or target_quoted in clean_line:
                return True
        return False

    def _is_zap_ready() -> bool:
        zap_url = (
            os.getenv("ZAP_API_URL", "").strip()
            or os.getenv("ZAP_BASE_URL", "").strip()
            or DEFAULT_ZAP_HEALTH_URL
        )
        try:
            resp = httpx.get(zap_url, timeout=2.0, follow_redirects=False)
            return 200 <= int(getattr(resp, "status_code", 0) or 0) < 400
        except Exception:
            return False

    @application.get("/api/lab/kali/status")
    def get_kali_vm_status() -> dict[str, Any]:
        """Check whether the VirtualBox Kali VM is running and whether ZAP API is reachable."""
        vm_name, vbox_path = _get_kali_vm_settings()
        vbox_available = _vboxmanage_exists(vbox_path)
        vm_running = False
        if vbox_available:
            try:
                vm_running = _is_kali_vm_running(vbox_path, vm_name)
            except Exception:
                vm_running = False
        zap_ready = _is_zap_ready()
        if zap_ready:
            status_label = "ZAP Hazır"
        elif vm_running:
            status_label = "Çalışıyor"
        else:
            status_label = "Kapalı"
        return {
            "vm_name": vm_name,
            "vboxmanage_available": vbox_available,
            "vm_running": vm_running,
            "zap_ready": zap_ready,
            "status_label": status_label,
        }

    @application.post("/api/lab/kali/start")
    def start_kali_vm() -> dict[str, Any]:
        """Start the configured VirtualBox Kali VM in headless background mode."""
        audit_logger, _, _ = _get_services()
        vm_name, vbox_path = _get_kali_vm_settings()
        if not _vboxmanage_exists(vbox_path):
            audit_logger.log_event(
                agent_name="kali_vm_control",
                action="kali_vm_start",
                target=vm_name,
                status="FAILED",
                details={"error": "vboxmanage_not_found"},
            )
            raise HTTPException(
                status_code=400,
                detail=f"VBoxManage.exe bulunamadı ({vbox_path}). Lütfen .env içindeki VBOXMANAGE_PATH yolunu doğrulayın.",
            )

        if _is_kali_vm_running(vbox_path, vm_name):
            zap_ready = _is_zap_ready()
            return {
                "status": "already_running",
                "message": "Kali zaten çalışıyor",
                "vm_name": vm_name,
                "vm_running": True,
                "zap_ready": zap_ready,
            }

        try:
            proc = subprocess.run(
                [vbox_path, "startvm", vm_name, "--type", "headless"],
                capture_output=True,
                text=True,
                timeout=30,
                shell=False,
                check=False,
            )
        except Exception as exc:
            audit_logger.log_event(
                agent_name="kali_vm_control",
                action="kali_vm_start",
                target=vm_name,
                status="FAILED",
                details={"error_type": type(exc).__name__},
            )
            raise HTTPException(
                status_code=500,
                detail="Kali VM başlatma komutu yürütülemedi.",
            ) from exc

        if proc.returncode != 0:
            err_msg = SecurityGuard().redact_secrets((proc.stderr or proc.stdout or "").strip())[:300]
            audit_logger.log_event(
                agent_name="kali_vm_control",
                action="kali_vm_start",
                target=vm_name,
                status="FAILED",
                details={"returncode": proc.returncode, "stderr": err_msg},
            )
            raise HTTPException(
                status_code=500,
                detail=f"Kali VM başlatılamadı: {err_msg or 'VBoxManage hata döndürdü.'}",
            )

        audit_logger.log_event(
            agent_name="kali_vm_control",
            action="kali_vm_start",
            target=vm_name,
            status="COMPLETED",
            details={"mode": "headless"},
        )
        return {
            "status": "started",
            "message": "Kali arka planda (headless) başlatıldı.",
            "vm_name": vm_name,
            "vm_running": True,
            "zap_ready": _is_zap_ready(),
        }

    @application.post("/api/lab/kali/stop")
    def stop_kali_vm() -> dict[str, Any]:
        """Gracefully shut down the running VirtualBox Kali VM via ACPI power button."""
        audit_logger, _, _ = _get_services()
        vm_name, vbox_path = _get_kali_vm_settings()
        if not _vboxmanage_exists(vbox_path):
            raise HTTPException(
                status_code=400,
                detail=f"VBoxManage.exe bulunamadı ({vbox_path}). Lütfen .env içindeki VBOXMANAGE_PATH yolunu doğrulayın.",
            )

        if not _is_kali_vm_running(vbox_path, vm_name):
            return {
                "status": "already_stopped",
                "message": "Kali zaten kapalı.",
                "vm_name": vm_name,
                "vm_running": False,
                "zap_ready": False,
            }

        try:
            proc = subprocess.run(
                [vbox_path, "controlvm", vm_name, "acpipowerbutton"],
                capture_output=True,
                text=True,
                timeout=15,
                shell=False,
                check=False,
            )
        except Exception as exc:
            audit_logger.log_event(
                agent_name="kali_vm_control",
                action="kali_vm_stop",
                target=vm_name,
                status="FAILED",
                details={"error_type": type(exc).__name__},
            )
            raise HTTPException(
                status_code=500,
                detail="Kali VM kapatma komutu yürütülemedi.",
            ) from exc

        if proc.returncode != 0:
            err_msg = SecurityGuard().redact_secrets((proc.stderr or proc.stdout or "").strip())[:300]
            audit_logger.log_event(
                agent_name="kali_vm_control",
                action="kali_vm_stop",
                target=vm_name,
                status="FAILED",
                details={"returncode": proc.returncode, "stderr": err_msg},
            )
            raise HTTPException(
                status_code=500,
                detail=f"Kali VM kapatma sinyali gönderilemedi: {err_msg or 'VBoxManage hata döndürdü.'}",
            )

        audit_logger.log_event(
            agent_name="kali_vm_control",
            action="kali_vm_stop",
            target=vm_name,
            status="COMPLETED",
            details={"signal": "acpipowerbutton"},
        )
        return {
            "status": "stopping",
            "message": "Kali için güvenli kapatma (ACPI) sinyali gönderildi.",
            "vm_name": vm_name,
            "vm_running": True,
            "zap_ready": False,
        }

    def _extract_findings_from_4_layer_scan(
        scan_data: dict[str, Any],
        guard: SecurityGuard,
    ) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]], str]:
        """Convert 4-layer kali_orchestrator JSON output into normalized findings + layer summaries."""
        target_label = guard.redact_secrets(str(scan_data.get("target") or scan_data.get("host") or "lab"))
        layers = scan_data.get("layers") if isinstance(scan_data.get("layers"), dict) else {}
        findings: list[dict[str, Any]] = []
        summaries: dict[str, dict[str, Any]] = {}
        raw_sections: list[str] = []

        # Layer 1: Nmap
        l1 = layers.get("layer_1_nmap") if isinstance(layers.get("layer_1_nmap"), dict) else {}
        l1_stdout = guard.redact_secrets(str(l1.get("stdout") or ""))
        l1_stderr = guard.redact_secrets(str(l1.get("stderr") or ""))
        l1_ports = 0
        sensitive_ports = {21, 22, 23, 25, 139, 445, 1433, 3306, 3389, 5432, 6379, 8080, 27017}
        for line in l1_stdout.splitlines():
            m = re.match(r"^\s*(\d+)/(tcp|udp)\s+open\s+(\S+)\s*(.*)$", line.strip())
            if not m:
                continue
            l1_ports += 1
            port_num = int(m.group(1))
            proto = m.group(2)
            service = m.group(3)
            version_info = m.group(4).strip()
            sev = "medium" if port_num in sensitive_ports else "low"
            findings.append(
                {
                    "rule_id": f"KALI-NMAP-PORT-{port_num}",
                    "severity": sev,
                    "file": f"{target_label}:{port_num}/{proto}",
                    "line": 0,
                    "message": (
                        f"Açık servis tespit edildi: {port_num}/{proto} ({service}"
                        f"{f' — {version_info}' if version_info else ''})."
                    ),
                    "recommendation": (
                        "Gereksiz portları güvenlik duvarı ile kapatın, açık servisleri güncel tutun "
                        "ve güçlü kimlik doğrulama / TLS yapılandırın."
                    ),
                    "source_layer": "layer_1_nmap",
                }
            )
        summaries["layer_1_nmap"] = {
            "label": "Katman 1: Ağ/Servis (Nmap)",
            "ok": bool(l1.get("ok")),
            "command": guard.redact_secrets(str(l1.get("command") or "")),
            "findings_count": l1_ports,
            "stdout_preview": l1_stdout[:1000],
            "error": l1_stderr[:300] if not l1.get("ok") else "",
        }
        if l1_stdout:
            raw_sections.append(f"[Katman 1 - Nmap]\n{l1_stdout[:2500]}")

        # Layer 2: WhatWeb
        l2 = layers.get("layer_2_whatweb") if isinstance(layers.get("layer_2_whatweb"), dict) else {}
        l2_stdout = guard.redact_secrets(str(l2.get("stdout") or ""))
        l2_stderr = guard.redact_secrets(str(l2.get("stderr") or ""))
        l2_lines = [ln.strip() for ln in l2_stdout.splitlines() if ln.strip()]
        if l2_lines:
            findings.append(
                {
                    "rule_id": "KALI-WHATWEB-TECH-FINGERPRINT",
                    "severity": "low",
                    "file": target_label,
                    "line": 0,
                    "message": f"Web teknoloji parmak izi tespit edildi: {l2_lines[0][:260]}",
                    "recommendation": (
                        "Server / X-Powered-By gibi sürüm ifşa eden HTTP başlıklarını kaldırın ve "
                        "tespit edilen bileşenlerin güncel yamalarını uygulayın."
                    ),
                    "source_layer": "layer_2_whatweb",
                }
            )
        summaries["layer_2_whatweb"] = {
            "label": "Katman 2: Teknoloji (WhatWeb)",
            "ok": bool(l2.get("ok")),
            "command": guard.redact_secrets(str(l2.get("command") or "")),
            "findings_count": len(l2_lines),
            "stdout_preview": l2_stdout[:1000],
            "error": l2_stderr[:300] if not l2.get("ok") else "",
        }
        if l2_stdout:
            raw_sections.append(f"[Katman 2 - WhatWeb]\n{l2_stdout[:1500]}")

        # Layer 3: Nuclei
        l3 = layers.get("layer_3_nuclei") if isinstance(layers.get("layer_3_nuclei"), dict) else {}
        l3_raw_findings = l3.get("findings") if isinstance(l3.get("findings"), list) else []
        l3_stderr = guard.redact_secrets(str(l3.get("stderr") or ""))
        l3_count = 0
        for idx, raw_line in enumerate(l3_raw_findings[:100], start=1):
            clean_line = guard.redact_secrets(str(raw_line or "").strip())
            if not clean_line:
                continue
            l3_count += 1
            low_line = clean_line.lower()
            if "[critical]" in low_line or "[high]" in low_line:
                sev = "high"
            elif "[medium]" in low_line:
                sev = "medium"
            else:
                sev = "low"
            tag_match = re.match(r"^\[([a-zA-Z0-9._-]+)\]", clean_line)
            rule_suffix = tag_match.group(1).upper()[:40] if tag_match else f"FINDING-{idx}"
            findings.append(
                {
                    "rule_id": f"KALI-NUCLEI-{rule_suffix}",
                    "severity": sev,
                    "file": target_label,
                    "line": 0,
                    "message": clean_line[:320],
                    "recommendation": (
                        "Nuclei şablon eşleşmesini manuel olarak doğrulayın, ilgili güvenlik yamasını "
                        "veya yapılandırma sertleştirmesini uygulayın."
                    ),
                    "source_layer": "layer_3_nuclei",
                }
            )
        summaries["layer_3_nuclei"] = {
            "label": "Katman 3: Şablonlar (Nuclei)",
            "ok": bool(l3.get("ok")),
            "command": guard.redact_secrets(str(l3.get("command") or "")),
            "findings_count": l3_count,
            "stdout_preview": guard.redact_secrets(str(l3.get("stdout") or ""))[:1000],
            "error": l3_stderr[:300] if not l3.get("ok") else "",
        }
        if l3_count:
            raw_sections.append(
                "[Katman 3 - Nuclei]\n"
                + "\n".join(guard.redact_secrets(str(x)) for x in l3_raw_findings[:30])
            )

        # Layer 4: OWASP ZAP (Spider + Passive Scan alerts)
        l4 = layers.get("layer_4_zap") if isinstance(layers.get("layer_4_zap"), dict) else {}
        l4_alerts = l4.get("alerts") if isinstance(l4.get("alerts"), list) else []
        l4_error = guard.redact_secrets(str(l4.get("error") or ""))
        seen_zap: set[tuple[str, str]] = set()
        zap_unique_count = 0
        for alert in l4_alerts[:200]:
            if not isinstance(alert, dict):
                continue
            plugin_id = str(alert.get("pluginId") or alert.get("pluginid") or "ALERT").strip()
            alert_name = guard.redact_secrets(str(alert.get("alert") or alert.get("name") or "ZAP Alert").strip())
            alert_url = guard.redact_secrets(str(alert.get("url") or target_label).strip())
            dedup_key = (plugin_id, alert_url)
            if dedup_key in seen_zap:
                continue
            seen_zap.add(dedup_key)
            zap_unique_count += 1

            risk_raw = str(alert.get("risk") or alert.get("riskdesc") or "").strip().lower()
            if risk_raw.startswith("high") or risk_raw.startswith("critical"):
                sev = "high"
            elif risk_raw.startswith("medium"):
                sev = "medium"
            else:
                sev = "low"

            cwe_id = str(alert.get("cweid") or "").strip()
            desc = guard.redact_secrets(str(alert.get("description") or alert.get("desc") or "").strip())
            solution = guard.redact_secrets(str(alert.get("solution") or "").strip())
            finding_item: dict[str, Any] = {
                "rule_id": f"ZAP-{plugin_id}",
                "severity": sev,
                "file": alert_url,
                "line": 0,
                "message": f"{alert_name}{f': {desc[:220]}' if desc else ''}",
                "recommendation": solution[:400]
                or "OWASP ZAP pasif uyarısına göre ilgili HTTP güvenlik başlığı/yapılandırmasını sertleştirin.",
                "source_layer": "layer_4_zap",
            }
            if cwe_id and cwe_id.isdigit() and int(cwe_id) > 0:
                finding_item["cwe_id"] = f"CWE-{cwe_id}"
            findings.append(finding_item)

        summaries["layer_4_zap"] = {
            "label": "Katman 4: OWASP ZAP",
            "ok": bool(l4.get("ok")),
            "command": "OWASP ZAP Spider + Passive Scan",
            "findings_count": zap_unique_count,
            "stdout_preview": f"{zap_unique_count} tekil ZAP uyarısı ({len(l4_alerts)} ham kayıt)"
            if l4.get("ok")
            else "",
            "error": l4_error[:300] if not l4.get("ok") else "",
        }
        if zap_unique_count:
            raw_sections.append(
                f"[Katman 4 - OWASP ZAP]\nToplam {zap_unique_count} tekil uyarı tespit edildi."
            )

        combined_raw = "\n\n".join(raw_sections)[:8000]
        return findings, summaries, combined_raw

    @application.post("/api/lab/kali/full-scan")
    def run_kali_4_layer_full_scan(request: KaliFullScanRequest) -> dict[str, Any]:
        """Run the 4-layer local lab scan and pipe findings through Verification -> Advisor -> Reporting."""
        audit_logger, knowledge_base, _ = _get_services()
        chat_store = _get_chat_store()
        guard = SecurityGuard()

        clean_target = request.target.strip()
        if not clean_target or re.search(r"[;&|`$()<>'\"\\\r\n\s]", clean_target):
            audit_logger.log_event(
                agent_name="kali_4layer_orchestrator",
                action="kali_full_scan",
                target=clean_target[:120],
                status="BLOCKED",
                details={"error": "invalid_target_characters"},
            )
            raise HTTPException(
                status_code=400,
                detail="Geçersiz hedef formatı: hedef URL/IP boşluk veya kabuk özel karakterleri içeremez.",
            )

        try:
            scan_data = kali_orchestrator.run_4_layer_scan(clean_target, request.profile)
        except ValueError as exc:
            audit_logger.log_event(
                agent_name="kali_4layer_orchestrator",
                action="kali_full_scan",
                target=clean_target[:120],
                status="BLOCKED",
                details={"error": str(exc)},
            )
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            audit_logger.log_event(
                agent_name="kali_4layer_orchestrator",
                action="kali_full_scan",
                target=clean_target[:120],
                status="FAILED",
                details={"error_type": type(exc).__name__},
            )
            raise HTTPException(
                status_code=500,
                detail="4 katmanlı yerel lab analizi yürütülürken beklenmeyen bir hata oluştu.",
            ) from exc

        extracted_findings, layers_summary, combined_raw = _extract_findings_from_4_layer_scan(
            scan_data, guard
        )
        resolved_target = guard.redact_secrets(str(scan_data.get("target") or clean_target))

        # A layer that did not run must never read as "no findings".
        coverage_gaps = [
            f"{layer['label']}: {' '.join(layer['error'].split()) or 'sonuç üretmedi'}"
            for layer in layers_summary.values()
            if not layer["ok"]
        ]
        if len(coverage_gaps) == len(layers_summary) and not extracted_findings:
            audit_logger.log_event(
                agent_name="kali_4layer_orchestrator",
                action="kali_full_scan",
                target=resolved_target,
                status="FAILED",
                details={"profile": request.profile, "coverage_gaps": coverage_gaps},
            )
            raise HTTPException(
                status_code=502,
                detail=(
                    "Tarama yapılamadı, rapor oluşturulmadı: hiçbir katman sonuç üretmedi. "
                    + " | ".join(coverage_gaps)
                ),
            )

        client = llm_client or OmniRouteClient(audit_logger=audit_logger)

        # Stage 1: VerificationAgent (false-positive filtering + KnowledgeBase persistence)
        verifier = VerificationAgent(
            llm_client=client,
            audit_logger=audit_logger,
            knowledge_base=knowledge_base,
        )
        ver_result = verifier.execute(
            {
                "target": resolved_target,
                "task": f"4 Katmanlı Yerel Lab Analizi ({resolved_target}, profil={request.profile})",
                "findings": extracted_findings,
            }
        )
        verified_findings = [f for f in ver_result.findings if f.get("verified", True)]
        filtered_fp_count = max(0, len(ver_result.findings) - len(verified_findings))

        risk_distribution = {"high": 0, "medium": 0, "low": 0}
        for item in verified_findings:
            sev = str(item.get("severity", "low")).lower()
            if sev in risk_distribution:
                risk_distribution[sev] += 1
            else:
                risk_distribution["low"] += 1

        # Stage 2: Uzman Ajan (SecurityAdvisorAgent with <untrusted_report_data> isolation)
        advisor = SecurityAdvisorAgent(
            llm_client=client,
            audit_logger=audit_logger,
            knowledge_base=knowledge_base,
            chat_history=chat_store,
            security_guard=guard,
        )
        advisor_result = advisor.execute(
            {
                "question": (
                    f"'{resolved_target}' yerel lab hedefi için 4 katmanlı analizde doğrulanan "
                    f"{len(verified_findings)} bulguyu risk önceliğine göre değerlendir ve "
                    f"somut sertleştirme/kapatma adımlarını özetle."
                    + (
                        f" {len(coverage_gaps)} katman sonuç üretmedi; kapsamın eksik olduğunu belirt "
                        "ve hedefin temiz olduğu sonucuna varma."
                        if coverage_gaps
                        else ""
                    )
                ),
                "tool_output": combined_raw or f"Hedef: {resolved_target} (Profil: {request.profile})",
                "session_id": f"kali4layer_{int(time.time())}",
            }
        )

        # Stage 3: ReportingAgent -> reports/ Markdown report + Quality Gate
        quality_gate_result = active_policy_gate.evaluate_findings(
            verified_findings,
            suppression_store=suppression_store,
            default_target=resolved_target,
            coverage_gaps=coverage_gaps,
        )
        reporter = ReportingAgent(
            llm_client=client,
            audit_logger=audit_logger,
            use_llm=False,
        )
        rep_res = reporter.execute(
            {
                "coverage_gaps": coverage_gaps,
                "target": resolved_target,
                "task": f"4 Katmanlı Yerel Lab Analizi ({request.profile}) — {resolved_target}",
                "findings": ver_result.findings,
                "executed_agents": [
                    "kali_4layer_orchestrator",
                    verifier.name,
                    advisor.name,
                    reporter.name,
                ],
                "llm_verification_summary": advisor_result.summary,
                "policy_gate": active_policy_gate,
                "suppression_store": suppression_store,
                "output_dir": str(reports_path),
            }
        )
        saved_report_filename: str | None = None
        if rep_res.status == "SUCCESS" and rep_res.metadata.get("report_path"):
            saved_report_filename = Path(str(rep_res.metadata["report_path"])).name

        audit_logger.log_event(
            agent_name="kali_4layer_orchestrator",
            action="kali_full_scan",
            target=resolved_target,
            status="PARTIAL" if coverage_gaps else "COMPLETED",
            details={
                "profile": request.profile,
                "coverage_gaps": coverage_gaps,
                "extracted_count": len(extracted_findings),
                "verified_count": len(verified_findings),
                "false_positives_filtered": filtered_fp_count,
                "report_filename": saved_report_filename,
            },
        )

        return {
            "status": "PARTIAL" if coverage_gaps else "SUCCESS",
            "coverage_gaps": coverage_gaps,
            "target": resolved_target,
            "host": guard.redact_secrets(str(scan_data.get("host") or "")),
            "profile": scan_data.get("profile", request.profile),
            "started_at": scan_data.get("started_at"),
            "finished_at": scan_data.get("finished_at"),
            "layers_summary": layers_summary,
            "findings_count": len(extracted_findings),
            "verified_count": len(verified_findings),
            "false_positives_filtered": filtered_fp_count,
            "risk_distribution": risk_distribution,
            "findings": verified_findings,
            "assessment_summary": advisor_result.summary,
            "quality_gate": quality_gate_result,
            "report_filename": saved_report_filename,
            "report_download_url": (
                f"/api/reports/{saved_report_filename}/download"
                if saved_report_filename
                else None
            ),
            "report_pdf_url": (
                f"/api/reports/{saved_report_filename}/pdf"
                if saved_report_filename
                else None
            ),
        }

    @application.get("/api/chat/history")
    def get_chat_history(
        session_id: Optional[str] = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
    ) -> dict[str, Any]:
        chat_store = _get_chat_store()
        messages = chat_store.get_history(session_id=session_id, limit=limit)
        sessions = chat_store.list_sessions(limit=20)
        return {
            "session_id": session_id,
            "count": len(messages),
            "messages": [msg.model_dump() for msg in messages],
            "sessions": sessions,
        }

    @application.delete("/api/chat/history")
    def clear_chat_history(
        session_id: str = Query(..., min_length=1, max_length=64),
    ) -> dict[str, Any]:
        audit_logger, _, _ = _get_services()
        chat_store = _get_chat_store()
        deleted = chat_store.clear_session(session_id)
        audit_logger.log_event(
            agent_name="web_dashboard",
            action="chat_session_cleared",
            target=f"chat:{session_id}",
            status="COMPLETED",
            details={"session_id": session_id, "deleted_count": deleted},
        )
        return {
            "status": "CLEARED",
            "session_id": session_id,
            "deleted_count": deleted,
        }

    return application


app = create_app()
