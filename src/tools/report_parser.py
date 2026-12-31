"""Passive security report and log parser (SARIF, JSON, plain-text/log) implementing BaseTool."""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any

from src.core.audit import AuditLogger
from src.tools.base import BaseTool, ToolResult

_SARIF_LEVEL_MAP = {
    "error": "high",
    "warning": "medium",
    "note": "low",
    "none": "low",
}

_SEVERITY_NORMALIZE_MAP = {
    "critical": "high",
    "high": "high",
    "error": "high",
    "severe": "high",
    "medium": "medium",
    "moderate": "medium",
    "warning": "medium",
    "warn": "medium",
    "low": "low",
    "info": "low",
    "informational": "low",
    "note": "low",
}

_HTTP_AUTHZ_RE = re.compile(
    r"""(?:\bHTTP/\d(?:\.\d)?"?\s+(401|403)\b|\bstatus[=:\s]+(401|403)\b|"\s+(401|403)\s+\d+)""",
    re.IGNORECASE,
)
_HTTP_5XX_RE = re.compile(
    r"""(?:\bHTTP/\d(?:\.\d)?"?\s+(5\d{2})\b|\bstatus[=:\s]+(5\d{2})\b|"\s+(5\d{2})\s+\d+)""",
    re.IGNORECASE,
)
_FAILED_LOGIN_RE = re.compile(
    r"\b(?:failed password|authentication failure|invalid user|login failed|"
    r"invalid credentials|unauthorized access|auth(?:entication)? failed)\b",
    re.IGNORECASE,
)
_CRITICAL_ERROR_RE = re.compile(
    r"\b(?:CRITICAL|FATAL|PANIC|Traceback \(most recent call last\)|OutOfMemory|segfault)\b",
    re.IGNORECASE,
)


def _normalize_severity(raw: Any, default: str = "medium") -> str:
    if not raw:
        return default
    return _SEVERITY_NORMALIZE_MAP.get(str(raw).strip().lower(), default)


class PassiveReportParser(BaseTool):
    """Read-only parser for SARIF, JSON security reports, and plain-text/log files."""

    def __init__(
        self,
        audit_logger: AuditLogger | None = None,
        audit_db: str | Path = "logs/audit.db",
    ) -> None:
        self._audit_logger = audit_logger or AuditLogger(db_path=audit_db)

    @property
    def name(self) -> str:
        return "passive_report_parser"

    @property
    def description(self) -> str:
        return (
            "Reads local SARIF, JSON security reports, or plain-text/log files (read-only) "
            "and converts findings or log anomalies into standardized ToolResult records."
        )

    def _parse_sarif(self, data: dict[str, Any], source_name: str) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        runs = data.get("runs")
        if not isinstance(runs, list):
            return findings

        for run in runs:
            if not isinstance(run, dict):
                continue

            driver = run.get("tool", {}).get("driver", {}) if isinstance(run.get("tool"), dict) else {}
            tool_component = str(driver.get("name") or source_name)
            rules_index: dict[str, dict[str, Any]] = {}
            for rule in driver.get("rules", []) or []:
                if isinstance(rule, dict) and rule.get("id"):
                    rules_index[str(rule["id"])] = rule

            for result in run.get("results", []) or []:
                if not isinstance(result, dict):
                    continue

                rule_id = str(result.get("ruleId") or "SARIF-UNKNOWN")
                rule_meta = rules_index.get(rule_id, {})

                # Determine severity from result.properties.severity, result.level, or rule defaultConfiguration
                props = result.get("properties") if isinstance(result.get("properties"), dict) else {}
                default_level = (
                    rule_meta.get("defaultConfiguration", {}).get("level")
                    if isinstance(rule_meta.get("defaultConfiguration"), dict)
                    else None
                )
                raw_level = props.get("severity") or result.get("level") or default_level or "warning"
                severity = _SARIF_LEVEL_MAP.get(str(raw_level).lower(), _normalize_severity(raw_level))

                # Extract file & line from first physical location
                file_uri = source_name
                line_no = 1
                locations = result.get("locations")
                if isinstance(locations, list) and locations:
                    first_loc = locations[0] if isinstance(locations[0], dict) else {}
                    phys = first_loc.get("physicalLocation") if isinstance(first_loc.get("physicalLocation"), dict) else {}
                    artifact = phys.get("artifactLocation") if isinstance(phys.get("artifactLocation"), dict) else {}
                    if artifact.get("uri"):
                        file_uri = str(artifact["uri"])
                    region = phys.get("region") if isinstance(phys.get("region"), dict) else {}
                    if isinstance(region.get("startLine"), int) and region["startLine"] > 0:
                        line_no = region["startLine"]

                # Extract message
                msg_obj = result.get("message")
                if isinstance(msg_obj, dict):
                    message = str(msg_obj.get("text") or msg_obj.get("markdown") or rule_id)
                else:
                    message = str(msg_obj or rule_id)

                # Extract recommendation from rule metadata or properties
                help_obj = rule_meta.get("help") if isinstance(rule_meta.get("help"), dict) else {}
                recommendation = str(
                    props.get("recommendation")
                    or help_obj.get("text")
                    or (
                        rule_meta.get("fullDescription", {}).get("text")
                        if isinstance(rule_meta.get("fullDescription"), dict)
                        else ""
                    )
                    or f"'{rule_id}' kuralına göre ilgili bileşeni inceleyin ve güvenli yapılandırma/kod değişikliği uygulayın."
                )

                findings.append(
                    {
                        "severity": severity,
                        "file": file_uri,
                        "component": tool_component,
                        "line": line_no,
                        "rule_id": rule_id,
                        "message": message,
                        "recommendation": recommendation,
                    }
                )
        return findings

    def _parse_generic_json(self, data: Any, source_name: str) -> list[dict[str, Any]]:
        items: list[Any] = []
        if isinstance(data, list):
            items = data
        elif isinstance(data, dict):
            for key in ("findings", "results", "vulnerabilities", "issues", "alerts"):
                candidate = data.get(key)
                if isinstance(candidate, list):
                    items = candidate
                    break

        findings: list[dict[str, Any]] = []
        for idx, entry in enumerate(items, start=1):
            if not isinstance(entry, dict):
                continue
            severity = _normalize_severity(
                entry.get("severity") or entry.get("level") or entry.get("risk"),
                default="medium",
            )
            file_val = str(
                entry.get("file")
                or entry.get("path")
                or entry.get("component")
                or entry.get("target")
                or source_name
            )
            component_val = str(entry.get("component") or file_val)
            raw_line = entry.get("line", 1)
            line_no = int(raw_line) if isinstance(raw_line, int) and raw_line >= 0 else 1
            rule_id = str(
                entry.get("rule_id")
                or entry.get("ruleId")
                or entry.get("id")
                or entry.get("check_id")
                or f"JSON-FINDING-{idx:03d}"
            )
            message = str(
                entry.get("message")
                or entry.get("description")
                or entry.get("title")
                or "Güvenlik bulgusu tespit edildi."
            )
            recommendation = str(
                entry.get("recommendation")
                or entry.get("remediation")
                or entry.get("solution")
                or "İlgili bulguyu inceleyin ve üretici güvenlik rehberine göre düzeltin."
            )
            findings.append(
                {
                    "severity": severity,
                    "file": file_val,
                    "component": component_val,
                    "line": line_no,
                    "rule_id": rule_id,
                    "message": message,
                    "recommendation": recommendation,
                }
            )
        return findings

    def _parse_plain_log(self, content: str, source_name: str) -> list[dict[str, Any]]:
        authz_lines: list[int] = []
        server_5xx_lines: list[int] = []
        failed_login_lines: list[int] = []
        critical_lines: list[int] = []

        for line_no, line in enumerate(content.splitlines(), start=1):
            if _HTTP_AUTHZ_RE.search(line):
                authz_lines.append(line_no)
            if _HTTP_5XX_RE.search(line):
                server_5xx_lines.append(line_no)
            if _FAILED_LOGIN_RE.search(line):
                failed_login_lines.append(line_no)
            if _CRITICAL_ERROR_RE.search(line):
                critical_lines.append(line_no)

        findings: list[dict[str, Any]] = []

        if authz_lines:
            count = len(authz_lines)
            severity = "high" if count >= 5 else "medium"
            findings.append(
                {
                    "severity": severity,
                    "file": source_name,
                    "component": "web_access_log",
                    "line": authz_lines[0],
                    "rule_id": "LOG-AUTHZ-401-403",
                    "message": (
                        f"Log dosyasında {count} adet HTTP 401/403 yetkisiz erişim kaydı "
                        f"tespit edildi (ilk satır: {authz_lines[0]})."
                    ),
                    "recommendation": (
                        "Kaynak IP adreslerini ve uç noktaları inceleyin; hız sınırlama "
                        "(rate limiting) ve WAF/kimlik doğrulama politikalarını doğrulayın."
                    ),
                }
            )

        if server_5xx_lines:
            count = len(server_5xx_lines)
            severity = "high" if count >= 3 else "medium"
            findings.append(
                {
                    "severity": severity,
                    "file": source_name,
                    "component": "web_access_log",
                    "line": server_5xx_lines[0],
                    "rule_id": "LOG-SERVER-5XX",
                    "message": (
                        f"Log dosyasında {count} adet HTTP 5xx sunucu hatası tespit edildi "
                        f"(ilk satır: {server_5xx_lines[0]})."
                    ),
                    "recommendation": (
                        "Sunucu hata izlerini (stack trace) inceleyin, hatalı giriş "
                        "doğrulamalarını düzeltin ve dışarıya ayrıntılı hata mesajı sızmasını engelleyin."
                    ),
                }
            )

        if failed_login_lines:
            count = len(failed_login_lines)
            severity = "high" if count >= 3 else "medium"
            findings.append(
                {
                    "severity": severity,
                    "file": source_name,
                    "component": "auth_log",
                    "line": failed_login_lines[0],
                    "rule_id": "LOG-FAILED-LOGIN",
                    "message": (
                        f"Log dosyasında {count} adet başarısız giriş/kimlik doğrulama "
                        f"denemesi tespit edildi (ilk satır: {failed_login_lines[0]})."
                    ),
                    "recommendation": (
                        "Hesap kilitleme, çok faktörlü kimlik doğrulama (MFA) ve brute-force "
                        "koruma (ör. fail2ban / rate limit) kontrollerini etkinleştirin."
                    ),
                }
            )

        if critical_lines:
            count = len(critical_lines)
            findings.append(
                {
                    "severity": "high",
                    "file": source_name,
                    "component": "system_log",
                    "line": critical_lines[0],
                    "rule_id": "LOG-CRITICAL-ERROR",
                    "message": (
                        f"Log dosyasında {count} adet kritik sistem/uygulama hatası tespit "
                        f"edildi (ilk satır: {critical_lines[0]})."
                    ),
                    "recommendation": (
                        "Kritik hata kayıtlarının kök nedenini inceleyin; servis dayanıklılığı "
                        "ve merkezi alarm kurallarını güçlendirin."
                    ),
                }
            )

        return findings

    def run(self, target: str, **kwargs: Any) -> ToolResult:
        """Read and normalize findings from a SARIF, JSON, or plain-text/log file."""
        start_time = time.perf_counter()
        target_path = Path(target).resolve()

        self._audit_logger.log_event(
            agent_name=self.name,
            action="parse_report",
            target=str(target),
            status="STARTED",
            details={"resolved_path": str(target_path)},
        )

        if not target_path.exists() or not target_path.is_file():
            duration_ms = int((time.perf_counter() - start_time) * 1000)
            error_msg = f"Report/log file does not exist or is not a file: '{target}'"
            self._audit_logger.log_event(
                agent_name=self.name,
                action="parse_report",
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
            content = target_path.read_text(encoding="utf-8", errors="ignore")
        except OSError as exc:
            duration_ms = int((time.perf_counter() - start_time) * 1000)
            error_msg = f"Failed to read report file '{target}': {exc}"
            self._audit_logger.log_event(
                agent_name=self.name,
                action="parse_report",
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

        detected_format = "plain_log"
        findings: list[dict[str, Any]] = []
        source_name = target_path.name

        stripped = content.lstrip()
        if stripped.startswith("{") or stripped.startswith("[") or target_path.suffix.lower() in {".json", ".sarif"}:
            try:
                parsed = json.loads(content)
                if isinstance(parsed, dict) and isinstance(parsed.get("runs"), list):
                    detected_format = "sarif"
                    findings = self._parse_sarif(parsed, source_name)
                else:
                    detected_format = "json"
                    findings = self._parse_generic_json(parsed, source_name)
            except json.JSONDecodeError:
                detected_format = "plain_log"
                findings = self._parse_plain_log(content, source_name)
        else:
            findings = self._parse_plain_log(content, source_name)

        severity_rank = {"high": 0, "medium": 1, "low": 2}
        findings.sort(
            key=lambda item: (
                severity_rank.get(item.get("severity", "low"), 3),
                str(item.get("file", "")),
                int(item.get("line", 0)),
                str(item.get("rule_id", "")),
            )
        )

        duration_ms = int((time.perf_counter() - start_time) * 1000)
        summary_lines = [
            f"Parsed '{target_path}' (format={detected_format}).",
            f"Total findings: {len(findings)}",
        ]
        for finding in findings:
            summary_lines.append(
                f"[{finding['severity'].upper()}] {finding['rule_id']} "
                f"{finding['file']}:{finding['line']} - {finding['message']}"
            )
        raw_output = "\n".join(summary_lines)

        self._audit_logger.log_event(
            agent_name=self.name,
            action="parse_report",
            target=str(target),
            status="COMPLETED",
            details={
                "format": detected_format,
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
