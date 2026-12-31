"""Read-only Digital Forensics, IOC extraction, and static file inspection tool."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import re
import time
from collections import Counter
from pathlib import Path
from typing import Any

from src.core.audit import AuditLogger
from src.tools.base import BaseTool, ToolResult

_MAX_READ_BYTES = 50 * 1024 * 1024  # 50 MB safety cap
_HIGH_ENTROPY_THRESHOLD = 7.2
_MIN_ENTROPY_SIZE_BYTES = 64

_PRINTABLE_STRINGS_RE = re.compile(rb"[\x20-\x7e]{4,}")
_URL_RE = re.compile(r"""https?://[^\s"'<>()\[\]{}]+""", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b")
_DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}\b"
)

_NON_DOMAIN_TLDS = frozenset(
    {
        "py",
        "pyc",
        "txt",
        "log",
        "md",
        "json",
        "yaml",
        "yml",
        "xml",
        "csv",
        "ini",
        "cfg",
        "conf",
        "env",
        "exe",
        "dll",
        "sys",
        "bin",
        "elf",
        "so",
        "pdf",
        "zip",
        "gz",
        "tar",
        "png",
        "jpg",
        "jpeg",
        "gif",
        "svg",
        "ico",
        "html",
        "htm",
        "css",
        "js",
        "ts",
        "sql",
        "db",
        "bak",
        "tmp",
        "sh",
        "ps1",
        "bat",
    }
)

# (signature_bytes, type_label, expected_extensions, is_executable)
_MAGIC_SIGNATURES: tuple[tuple[bytes, str, frozenset[str], bool], ...] = (
    (b"MZ", "PE", frozenset({".exe", ".dll", ".sys", ".scr", ".ocx", ".drv", ".cpl", ".efi"}), True),
    (b"\x7fELF", "ELF", frozenset({"", ".elf", ".so", ".bin", ".out", ".o"}), True),
    (b"%PDF-", "PDF", frozenset({".pdf"}), False),
    (
        b"PK\x03\x04",
        "ZIP",
        frozenset(
            {
                ".zip",
                ".jar",
                ".war",
                ".ear",
                ".apk",
                ".docx",
                ".xlsx",
                ".pptx",
                ".odt",
                ".ods",
                ".whl",
                ".epub",
            }
        ),
        False,
    ),
    (b"PK\x05\x06", "ZIP", frozenset({".zip"}), False),
    (b"\x89PNG\r\n\x1a\n", "PNG", frozenset({".png"}), False),
    (b"\xff\xd8\xff", "JPEG", frozenset({".jpg", ".jpeg", ".jfif"}), False),
    (b"\x1f\x8b", "GZIP", frozenset({".gz", ".tgz"}), False),
)


def compute_shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy of ``data`` in bits per byte (0.0 - 8.0)."""
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def detect_magic_type(data: bytes) -> tuple[str, frozenset[str], bool]:
    """Identify file type from leading magic bytes."""
    for sig, label, expected_exts, is_exec in _MAGIC_SIGNATURES:
        if data.startswith(sig):
            return label, expected_exts, is_exec
    return "UNKNOWN", frozenset(), False


def extract_iocs_from_bytes(data: bytes) -> dict[str, list[str]]:
    """Extract deduplicated IPv4s, URLs, domains, and emails from printable ASCII strings."""
    ascii_chunks = [match.group(0).decode("ascii", errors="ignore") for match in _PRINTABLE_STRINGS_RE.finditer(data)]
    joined = "\n".join(ascii_chunks)

    urls: set[str] = set()
    for raw_url in _URL_RE.findall(joined):
        cleaned = raw_url.rstrip(".,;:!?\"'")
        if cleaned:
            urls.add(cleaned)

    ipv4s: set[str] = set()
    for candidate_ip in _IPV4_RE.findall(joined):
        try:
            ip_obj = ipaddress.IPv4Address(candidate_ip)
            ipv4s.add(str(ip_obj))
        except ValueError:
            continue

    emails: set[str] = set()
    email_domains: set[str] = set()
    for raw_email in _EMAIL_RE.findall(joined):
        lowered = raw_email.lower()
        emails.add(lowered)
        if "@" in lowered:
            email_domains.add(lowered.split("@", 1)[1])

    domains: set[str] = set()
    for raw_domain in _DOMAIN_RE.findall(joined):
        lowered = raw_domain.lower().rstrip(".")
        tld = lowered.rsplit(".", 1)[-1]
        if tld in _NON_DOMAIN_TLDS:
            continue
        # Exclude pure IPv4 strings accidentally matching
        try:
            ipaddress.IPv4Address(lowered)
            continue
        except ValueError:
            pass
        if lowered in email_domains:
            continue
        domains.add(lowered)

    return {
        "ipv4": sorted(ipv4s),
        "urls": sorted(urls),
        "domains": sorted(domains),
        "emails": sorted(emails),
    }


class ForensicsArtifactAnalyzer(BaseTool):
    """Read-only static forensic artifact analyzer (hashes, magic bytes, entropy, IOCs)."""

    def __init__(
        self,
        audit_logger: AuditLogger | None = None,
        audit_db: str | Path = "logs/audit.db",
    ) -> None:
        self._audit_logger = audit_logger or AuditLogger(db_path=audit_db)
        self.last_analysis: dict[str, Any] = {}

    @property
    def name(self) -> str:
        return "forensics_artifact_analyzer"

    @property
    def description(self) -> str:
        return (
            "Performs read-only static digital forensics inspection on a file without execution: "
            "MD5/SHA-1/SHA-256 hashes, magic-byte extension mismatch check, Shannon entropy, "
            "and deduplicated IOC extraction (IPv4, URLs, domains, emails)."
        )

    def run(self, target: str, **kwargs: Any) -> ToolResult:
        """Analyze a single file in read-only mode and record telemetry via AuditLogger."""
        start_time = time.perf_counter()
        target_path = Path(target).resolve()

        self._audit_logger.log_event(
            agent_name=self.name,
            action="forensics_inspect",
            target=str(target),
            status="STARTED",
            details={"resolved_path": str(target_path)},
        )

        if not target_path.exists() or not target_path.is_file():
            duration_ms = int((time.perf_counter() - start_time) * 1000)
            error_msg = f"Forensics target does not exist or is not a file: '{target}'"
            self._audit_logger.log_event(
                agent_name=self.name,
                action="forensics_inspect",
                target=str(target),
                status="FAILED",
                details={"error": error_msg},
            )
            return ToolResult(
                tool_name=self.name,
                target=str(target),
                success=False,
                findings=[],
                raw_output="",
                error=error_msg,
                duration_ms=duration_ms,
            )

        file_size = target_path.stat().st_size
        if file_size > _MAX_READ_BYTES:
            duration_ms = int((time.perf_counter() - start_time) * 1000)
            error_msg = (
                f"File '{target}' ({file_size} bytes) exceeds maximum static inspection "
                f"limit ({_MAX_READ_BYTES} bytes)."
            )
            self._audit_logger.log_event(
                agent_name=self.name,
                action="forensics_inspect",
                target=str(target),
                status="FAILED",
                details={"error": error_msg},
            )
            return ToolResult(
                tool_name=self.name,
                target=str(target),
                success=False,
                findings=[],
                raw_output="",
                error=error_msg,
                duration_ms=duration_ms,
            )

        try:
            data = target_path.read_bytes()
        except OSError as exc:
            duration_ms = int((time.perf_counter() - start_time) * 1000)
            error_msg = f"Could not read file '{target}': {exc}"
            self._audit_logger.log_event(
                agent_name=self.name,
                action="forensics_inspect",
                target=str(target),
                status="FAILED",
                details={"error": error_msg},
            )
            return ToolResult(
                tool_name=self.name,
                target=str(target),
                success=False,
                findings=[],
                raw_output="",
                error=error_msg,
                duration_ms=duration_ms,
            )

        # 1. Cryptographic hashes (computed strictly for forensic identification)
        hashes = {
            "md5": hashlib.new("md5", data, usedforsecurity=False).hexdigest(),
            "sha1": hashlib.new("sha1", data, usedforsecurity=False).hexdigest(),
            "sha256": hashlib.sha256(data).hexdigest(),
        }

        # 2. Magic bytes & extension mismatch check
        detected_type, expected_exts, is_executable = detect_magic_type(data)
        actual_ext = target_path.suffix.lower()
        extension_mismatch = (
            detected_type != "UNKNOWN"
            and bool(actual_ext)
            and actual_ext not in expected_exts
        )

        # 3. Shannon entropy
        entropy = compute_shannon_entropy(data)

        # 4. IOC extraction
        iocs = extract_iocs_from_bytes(data)

        file_label = target_path.name
        findings: list[dict[str, Any]] = []

        if extension_mismatch:
            findings.append(
                {
                    "severity": "high" if is_executable else "medium",
                    "file": file_label,
                    "component": "magic_bytes",
                    "line": 1,
                    "rule_id": "FORENSICS-EXT-MISMATCH",
                    "message": (
                        f"Dosya uzantısı ('{actual_ext}') ile gerçek dosya başlığı "
                        f"(magic bytes: {detected_type}) uyuşmuyor."
                    ),
                    "recommendation": (
                        "Dosyayı çalıştırmayın; karantinaya alın, kaynağını doğrulayın ve "
                        "SHA-256 özetini güvenilir tehdit istihbaratı/izin listesi ile karşılaştırın."
                    ),
                }
            )

        if len(data) >= _MIN_ENTROPY_SIZE_BYTES and entropy > _HIGH_ENTROPY_THRESHOLD:
            findings.append(
                {
                    "severity": "medium",
                    "file": file_label,
                    "component": "entropy_analysis",
                    "line": 1,
                    "rule_id": "FORENSICS-HIGH-ENTROPY",
                    "message": (
                        f"Yüksek Shannon entropisi tespit edildi ({entropy:.4f} / 8.0000); "
                        f"dosya paketlenmiş (packed), sıkıştırılmış veya şifrelenmiş/gizlenmiş olabilir."
                    ),
                    "recommendation": (
                        "Dosyanın meşru bir arşiv/medya olup olmadığını doğrulayın; beklenmeyen "
                        "ikili dosyalar için izole analiz ortamında ileri inceleme yapın."
                    ),
                }
            )

        if iocs["urls"]:
            findings.append(
                {
                    "severity": "medium",
                    "file": file_label,
                    "component": "ioc_extraction",
                    "line": 1,
                    "rule_id": "FORENSICS-IOC-URLS",
                    "message": (
                        f"Dosya içinde {len(iocs['urls'])} tekil URL göstergesi (IOC) tespit edildi: "
                        f"{', '.join(iocs['urls'][:5])}"
                    ),
                    "recommendation": (
                        "Çıkarılan URL'leri proxy/DNS loglarında arayın ve kurum tehdit "
                        "istihbaratı/engelleme listeleriyle doğrulayın."
                    ),
                }
            )

        if iocs["ipv4"]:
            findings.append(
                {
                    "severity": "medium",
                    "file": file_label,
                    "component": "ioc_extraction",
                    "line": 1,
                    "rule_id": "FORENSICS-IOC-IPV4",
                    "message": (
                        f"Dosya içinde {len(iocs['ipv4'])} tekil IPv4 adresi (IOC) tespit edildi: "
                        f"{', '.join(iocs['ipv4'][:5])}"
                    ),
                    "recommendation": (
                        "Tespit edilen IP adreslerine yönelik güvenlik duvarı ve SIEM "
                        "bağlantı kayıtlarını geriye dönük inceleyin."
                    ),
                }
            )

        if iocs["domains"]:
            findings.append(
                {
                    "severity": "low",
                    "file": file_label,
                    "component": "ioc_extraction",
                    "line": 1,
                    "rule_id": "FORENSICS-IOC-DOMAINS",
                    "message": (
                        f"Dosya içinde {len(iocs['domains'])} tekil domain göstergesi (IOC) "
                        f"tespit edildi: {', '.join(iocs['domains'][:5])}"
                    ),
                    "recommendation": (
                        "Domain kayıtlarını pasif DNS ve itibar servislerinde doğrulayın."
                    ),
                }
            )

        if iocs["emails"]:
            findings.append(
                {
                    "severity": "low",
                    "file": file_label,
                    "component": "ioc_extraction",
                    "line": 1,
                    "rule_id": "FORENSICS-IOC-EMAILS",
                    "message": (
                        f"Dosya içinde {len(iocs['emails'])} tekil e-posta göstergesi "
                        f"tespit edildi: {', '.join(iocs['emails'][:5])}"
                    ),
                    "recommendation": (
                        "E-posta adreslerinin kurum içi/dışı oltalama veya olay kayıtlarıyla "
                        "ilişkisini kontrol edin."
                    ),
                }
            )

        severity_rank = {"high": 0, "medium": 1, "low": 2}
        findings.sort(
            key=lambda item: (
                severity_rank.get(item.get("severity", "low"), 3),
                str(item.get("rule_id", "")),
            )
        )

        analysis_summary = {
            "file": file_label,
            "file_size_bytes": file_size,
            "detected_type": detected_type,
            "extension": actual_ext,
            "extension_mismatch": extension_mismatch,
            "entropy": entropy,
            "hashes": hashes,
            "iocs": iocs,
        }
        self.last_analysis = analysis_summary

        duration_ms = int((time.perf_counter() - start_time) * 1000)
        raw_output = json.dumps(analysis_summary, indent=2, ensure_ascii=False)

        self._audit_logger.log_event(
            agent_name=self.name,
            action="forensics_inspect",
            target=str(target),
            status="COMPLETED",
            details={
                "sha256": hashes["sha256"],
                "detected_type": detected_type,
                "extension_mismatch": extension_mismatch,
                "entropy": entropy,
                "ioc_counts": {k: len(v) for k, v in iocs.items()},
                "findings_count": len(findings),
                "duration_ms": duration_ms,
            },
        )

        return ToolResult(
            tool_name=self.name,
            target=str(target),
            success=True,
            findings=findings,
            raw_output=raw_output,
            error=None,
            duration_ms=duration_ms,
        )
