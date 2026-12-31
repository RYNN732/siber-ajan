"""Passive Nmap XML & OWASP ZAP JSON report importer with deduplication and prioritization."""

from __future__ import annotations

import json
import re
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from src.core.audit import AuditLogger
from src.core.security_guard import SecurityGuard, SecurityGuardError
from src.tools.base import BaseTool, ToolResult

_HIGH_RISK_PORTS = frozenset({21, 23, 445, 1433, 3306, 3389, 5432, 6379, 27017})
_MEDIUM_RISK_PORTS = frozenset({22, 25, 53, 80, 110, 135, 139, 143, 161, 443, 8080, 8443})

_ZAP_RISKCODE_MAP = {
    "3": ("high", "High"),
    "2": ("medium", "Medium"),
    "1": ("low", "Low"),
    "0": ("low", "Informational"),
}

_HTML_TAG_RE = re.compile(r"<[^>]+>")


def _strip_html(text: str) -> str:
    return re.sub(r"\s+", " ", _HTML_TAG_RE.sub(" ", text or "")).strip()


def _map_zap_severity(riskcode: Any, riskdesc: Any) -> tuple[str, str]:
    code_str = str(riskcode).strip() if riskcode is not None else ""
    if code_str in _ZAP_RISKCODE_MAP:
        return _ZAP_RISKCODE_MAP[code_str]

    desc_lower = str(riskdesc or "").strip().lower()
    if desc_lower.startswith("high") or "critical" in desc_lower:
        return "high", "High"
    if desc_lower.startswith("medium"):
        return "medium", "Medium"
    if desc_lower.startswith("low"):
        return "low", "Low"
    return "low", "Informational"


class SecurityReportImporter(BaseTool):
    """Passively imports, validates (XXE-safe), deduplicates, and normalizes Nmap XML & ZAP JSON."""

    def __init__(
        self,
        audit_logger: AuditLogger | None = None,
        security_guard: SecurityGuard | None = None,
        audit_db: str | Path = "logs/audit.db",
    ) -> None:
        self._audit_logger = audit_logger or AuditLogger(db_path=audit_db)
        self.security_guard = security_guard or SecurityGuard()
        self.last_import_summary: dict[str, Any] = {}

    @property
    def name(self) -> str:
        return "security_report_importer"

    @property
    def description(self) -> str:
        return (
            "Passively parses Nmap XML (.xml) and OWASP ZAP JSON (.json) security reports with "
            "XXE protection, secret redaction, and duplicate alert deduplication."
        )

    def _parse_nmap_xml_root(self, root: ET.Element, source_name: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        if root.tag.lower() != "nmaprun":
            raise SecurityGuardError(
                f"Beklenen Nmap XML kök etiketi 'nmaprun' değil (bulunan: '{root.tag}')."
            )

        findings: list[dict[str, Any]] = []
        seen_keys: set[tuple[str, int, str, str]] = set()
        hosts_count = 0
        open_ports_count = 0

        for host_el in root.findall("host"):
            status_el = host_el.find("status")
            if status_el is not None and status_el.get("state") not in (None, "up"):
                continue

            addr_el = host_el.find("address")
            host_ip = addr_el.get("addr", "unknown") if addr_el is not None else "unknown"
            hostname_el = host_el.find("hostnames/hostname")
            hostname = hostname_el.get("name", "") if hostname_el is not None else ""
            host_label = f"{host_ip} ({hostname})" if hostname else host_ip
            hosts_count += 1

            ports_el = host_el.find("ports")
            if ports_el is None:
                continue

            for port_el in ports_el.findall("port"):
                state_el = port_el.find("state")
                if state_el is None or state_el.get("state") != "open":
                    continue

                protocol = port_el.get("protocol", "tcp").lower()
                try:
                    port_num = int(port_el.get("portid", "0"))
                except ValueError:
                    port_num = 0

                service_el = port_el.find("service")
                service_name = service_el.get("name", "unknown") if service_el is not None else "unknown"
                product = service_el.get("product", "") if service_el is not None else ""
                version = service_el.get("version", "") if service_el is not None else ""
                extrainfo = service_el.get("extrainfo", "") if service_el is not None else ""
                version_str = " ".join(p for p in (product, version, extrainfo) if p).strip()

                dedup_key = (host_ip, port_num, protocol, service_name)
                if dedup_key in seen_keys:
                    continue
                seen_keys.add(dedup_key)
                open_ports_count += 1

                # Collect NSE script outputs cleanly (redacting any secrets)
                nse_scripts: list[dict[str, str]] = []
                for script_el in port_el.findall("script"):
                    script_id = str(script_el.get("id") or "nse-script")
                    script_out = self.security_guard.redact_secrets(
                        str(script_el.get("output") or "").strip()
                    )
                    nse_scripts.append({"id": script_id, "output": script_out[:400]})

                if port_num in _HIGH_RISK_PORTS:
                    severity = "high"
                elif port_num in _MEDIUM_RISK_PORTS or nse_scripts:
                    severity = "medium"
                else:
                    severity = "low"

                script_summary = ""
                if nse_scripts:
                    script_ids = ", ".join(s["id"] for s in nse_scripts[:4])
                    script_summary = f" | NSE: {script_ids}"

                svc_detail = f"{service_name} ({version_str})" if version_str else service_name
                message = self.security_guard.redact_secrets(
                    f"Açık port tespit edildi: {host_label} — {port_num}/{protocol} [{svc_detail}]{script_summary}"
                )

                findings.append(
                    {
                        "severity": severity,
                        "file": source_name,
                        "component": f"{host_ip}:{port_num}/{protocol}",
                        "line": port_num if port_num > 0 else 1,
                        "rule_id": f"NMAP-OPEN-{protocol.upper()}-{port_num}",
                        "host": host_ip,
                        "port": port_num,
                        "protocol": protocol,
                        "service": service_name,
                        "version": version_str,
                        "nse_scripts": nse_scripts,
                        "message": message,
                        "recommendation": (
                            f"Port {port_num}/{protocol} ({service_name}) için iş gereksinimini doğrulayın; "
                            f"gereksizse güvenlik duvarından kapatın, gerekliyse sürümü güncelleyip TLS ve "
                            f"ağ segmentasyonu uygulayın."
                        ),
                    }
                )

        summary = {
            "report_type": "nmap_xml",
            "hosts_parsed": hosts_count,
            "open_ports_count": open_ports_count,
            "deduplicated_findings_count": len(findings),
        }
        return findings, summary

    def _parse_zap_json_data(self, data: Any, source_name: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        if not isinstance(data, dict):
            raise SecurityGuardError("OWASP ZAP JSON raporu bir JSON nesnesi olmalıdır.")

        raw_alerts: list[tuple[str, dict[str, Any]]] = []
        if isinstance(data.get("site"), list):
            for site in data["site"]:
                if not isinstance(site, dict):
                    continue
                site_name = str(site.get("@name") or site.get("name") or source_name)
                for alert in site.get("alerts", []) or []:
                    if isinstance(alert, dict):
                        raw_alerts.append((site_name, alert))
        elif isinstance(data.get("alerts"), list):
            for alert in data["alerts"]:
                if isinstance(alert, dict):
                    raw_alerts.append((source_name, alert))
        else:
            raise SecurityGuardError(
                "Desteklenen OWASP ZAP JSON yapısı ('site[].alerts[]' veya 'alerts[]') bulunamadı."
            )

        grouped: dict[tuple[str, str, str], dict[str, Any]] = {}
        duplicates_collapsed = 0

        for site_name, alert in raw_alerts:
            plugin_id = str(alert.get("pluginid") or alert.get("alertRef") or "UNKNOWN").strip()
            alert_name = str(alert.get("name") or alert.get("alert") or f"ZAP Alert {plugin_id}").strip()
            raw_cwe = str(alert.get("cweid") or "").strip()
            cwe_label = f"CWE-{raw_cwe}" if raw_cwe and raw_cwe.isdigit() and raw_cwe != "-1" else (raw_cwe or "N/A")
            severity, original_risk = _map_zap_severity(alert.get("riskcode"), alert.get("riskdesc"))

            # Extract affected URLs from instances[] or top-level uri/url
            urls: set[str] = set()
            instances = alert.get("instances")
            if isinstance(instances, list):
                for inst in instances:
                    if isinstance(inst, dict) and inst.get("uri"):
                        urls.add(self.security_guard.redact_secrets(str(inst["uri"]).strip()))
            for key in ("uri", "url"):
                if alert.get(key):
                    urls.add(self.security_guard.redact_secrets(str(alert[key]).strip()))
            if not urls:
                urls.add(site_name)

            desc_clean = self.security_guard.redact_secrets(_strip_html(str(alert.get("desc") or "")))
            sol_clean = self.security_guard.redact_secrets(_strip_html(str(alert.get("solution") or "")))

            dedup_key = (plugin_id, alert_name.lower(), cwe_label)
            if dedup_key in grouped:
                duplicates_collapsed += 1
                existing = grouped[dedup_key]
                existing["affected_urls"] = sorted(set(existing["affected_urls"]) | urls)
                existing["instance_count"] = len(existing["affected_urls"])
                continue

            sorted_urls = sorted(urls)
            grouped[dedup_key] = {
                "severity": severity,
                "original_risk": original_risk,
                "file": source_name,
                "component": site_name,
                "line": 1,
                "rule_id": f"ZAP-{plugin_id}",
                "cwe": cwe_label,
                "alert_name": alert_name,
                "affected_urls": sorted_urls,
                "instance_count": len(sorted_urls),
                "message": (
                    f"[{original_risk}] {alert_name} ({cwe_label}) — "
                    f"{len(sorted_urls)} etkilenen URL. {desc_clean[:260]}"
                ).strip(),
                "recommendation": sol_clean
                or f"{alert_name} ({cwe_label}) bulgusunu OWASP rehberlerine göre düzeltin.",
            }

        # Refresh message counts after deduplication merges
        findings = list(grouped.values())
        for item in findings:
            item["message"] = (
                f"[{item['original_risk']}] {item['alert_name']} ({item['cwe']}) — "
                f"{item['instance_count']} tekil URL: {', '.join(item['affected_urls'][:3])}"
            )

        summary = {
            "report_type": "owasp_zap_json",
            "raw_alerts_count": len(raw_alerts),
            "duplicates_collapsed": duplicates_collapsed,
            "deduplicated_findings_count": len(findings),
        }
        return findings, summary

    def import_content(self, content: str | bytes, filename: str) -> ToolResult:
        """Import and parse Nmap XML or OWASP ZAP JSON directly from memory content."""
        start_time = time.perf_counter()
        source_name = Path(filename).name or "uploaded_report"

        self._audit_logger.log_event(
            agent_name=self.name,
            action="import_report",
            target=source_name,
            status="STARTED",
            details={"filename": source_name},
        )

        try:
            self.security_guard.check_size_limit(content, label=source_name)
            text = (
                content.decode("utf-8", errors="replace")
                if isinstance(content, bytes)
                else str(content)
            )
            stripped = text.lstrip()
            suffix = Path(source_name).suffix.lower()

            if suffix == ".xml" or stripped.startswith("<"):
                root = self.security_guard.safe_parse_xml(text)
                findings, summary = self._parse_nmap_xml_root(root, source_name)
            elif suffix == ".json" or stripped.startswith("{") or stripped.startswith("["):
                parsed = self.security_guard.safe_parse_json(text)
                findings, summary = self._parse_zap_json_data(parsed, source_name)
            else:
                raise SecurityGuardError(
                    f"Desteklenmeyen dosya türü: '{source_name}'. Yalnızca Nmap XML (.xml) "
                    f"veya OWASP ZAP JSON (.json) desteklenir."
                )
        except SecurityGuardError as exc:
            duration_ms = int((time.perf_counter() - start_time) * 1000)
            self._audit_logger.log_event(
                agent_name=self.name,
                action="import_report",
                target=source_name,
                status="BLOCKED",
                details={"error": str(exc)},
            )
            return ToolResult(
                tool_name=self.name,
                target=source_name,
                success=False,
                findings=[],
                raw_output="",
                error=str(exc),
                duration_ms=duration_ms,
            )

        severity_rank = {"high": 0, "medium": 1, "low": 2}
        findings.sort(
            key=lambda item: (
                severity_rank.get(item.get("severity", "low"), 3),
                str(item.get("rule_id", "")),
                str(item.get("component", "")),
            )
        )

        self.last_import_summary = summary
        duration_ms = int((time.perf_counter() - start_time) * 1000)
        raw_output = json.dumps(
            {
                "summary": summary,
                "findings": findings,
            },
            indent=2,
            ensure_ascii=False,
        )

        self._audit_logger.log_event(
            agent_name=self.name,
            action="import_report",
            target=source_name,
            status="COMPLETED",
            details={
                **summary,
                "duration_ms": duration_ms,
            },
        )

        return ToolResult(
            tool_name=self.name,
            target=source_name,
            success=True,
            findings=findings,
            raw_output=raw_output,
            error=None,
            duration_ms=duration_ms,
        )

    def run(self, target: str, **kwargs: Any) -> ToolResult:
        """Read a local Nmap XML or OWASP ZAP JSON file and normalize its findings."""
        start_time = time.perf_counter()
        target_path = Path(target).resolve()

        if not target_path.exists() or not target_path.is_file():
            duration_ms = int((time.perf_counter() - start_time) * 1000)
            error_msg = f"Rapor dosyası bulunamadı: '{target}'"
            self._audit_logger.log_event(
                agent_name=self.name,
                action="import_report",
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
            raw_bytes = target_path.read_bytes()
        except OSError as exc:
            duration_ms = int((time.perf_counter() - start_time) * 1000)
            return ToolResult(
                tool_name=self.name,
                target=str(target),
                success=False,
                findings=[],
                raw_output="",
                error=f"Dosya okunamadı: {exc}",
                duration_ms=duration_ms,
            )

        return self.import_content(raw_bytes, target_path.name)
