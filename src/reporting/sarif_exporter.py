"""Industry-standard SARIF 2.1.0 report exporter with mandatory secret redaction."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from src.core.security_guard import SecurityGuard

SARIF_SCHEMA_URL = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
)
SARIF_VERSION = "2.1.0"
TOOL_NAME = "Siber Ajan"
TOOL_VERSION = "3.3.0"

_SEVERITY_TO_LEVEL: dict[str, str] = {
    "critical": "error",
    "high": "error",
    "error": "error",
    "medium": "warning",
    "warning": "warning",
    "low": "note",
    "info": "note",
    "informational": "note",
    "note": "note",
}

_MD_CODE_RE = re.compile(r"`([^`]+)`")
_MD_BOLD_RE = re.compile(r"\*\*(.+?)\*\*")
_TABLE_SEP_RE = re.compile(r"^\s*\|?(?:\s*:?-+:?\s*\|)+\s*:?-+:?\s*\|?\s*$")


def _clean_md_cell(text: str) -> str:
    cleaned = _MD_BOLD_RE.sub(r"\1", text)
    cleaned = _MD_CODE_RE.sub(r"\1", cleaned)
    return cleaned.replace("\\|", "|").strip()


def _split_md_row(line: str) -> list[str]:
    stripped = line.strip()
    if stripped.startswith("|"):
        stripped = stripped[1:]
    if stripped.endswith("|"):
        stripped = stripped[:-1]
    return [_clean_md_cell(cell) for cell in re.split(r"(?<!\\)\|", stripped)]


def _parse_location(raw_loc: str) -> tuple[str, int | None]:
    """Split 'path/to/file.py:42' into ('path/to/file.py', 42)."""
    loc = raw_loc.strip()
    if not loc or loc == "-":
        return "unknown", None

    # Handle URLs (e.g., https://127.0.0.1:8000/login) without misreading port as line number
    if loc.startswith(("http://", "https://")):
        return loc, None

    if ":" in loc:
        head, tail = loc.rsplit(":", 1)
        if tail.isdigit():
            line_num = int(tail)
            return head.replace("\\", "/"), (line_num if line_num >= 1 else None)

    return loc.replace("\\", "/"), None


class SarifReportExporter:
    """Converts verified security findings or saved reports into SARIF 2.1.0 JSON."""

    def __init__(
        self,
        security_guard: SecurityGuard | None = None,
        *,
        tool_name: str = TOOL_NAME,
        tool_version: str = TOOL_VERSION,
    ) -> None:
        self.security_guard = security_guard or SecurityGuard()
        self.tool_name = tool_name
        self.tool_version = tool_version

    def _redact(self, value: Any) -> str:
        if value is None:
            return ""
        return self.security_guard.redact_secrets(str(value))

    @staticmethod
    def map_severity_to_level(severity: str) -> str:
        return _SEVERITY_TO_LEVEL.get(str(severity or "low").strip().lower(), "note")

    def export_findings_to_sarif(
        self,
        findings: list[dict[str, Any]],
        *,
        target: str = "",
    ) -> dict[str, Any]:
        """Convert a list of security findings into a SARIF 2.1.0 document dict."""
        rules_by_id: dict[str, dict[str, Any]] = {}
        results: list[dict[str, Any]] = []

        for finding in findings:
            if finding.get("verified") is False:
                continue

            rule_id = self._redact(finding.get("rule_id") or "SEC-FINDING").strip() or "SEC-FINDING"
            severity = str(finding.get("severity") or "low").strip().lower()
            level = self.map_severity_to_level(severity)

            raw_msg = (
                finding.get("message")
                or finding.get("description")
                or finding.get("summary")
                or f"Security finding detected ({rule_id})"
            )
            message_text = self._redact(raw_msg)
            recommendation = self._redact(finding.get("recommendation") or "")
            verification_note = self._redact(finding.get("verification_note") or "")

            cwe = self._redact(finding.get("cwe") or "").strip()
            cve = self._redact(finding.get("cve") or "").strip()
            confidence = self._redact(finding.get("confidence") or severity).strip()

            if rule_id not in rules_by_id:
                tags = ["security"]
                if cwe and cwe.upper() != "N/A":
                    tags.append(cwe)
                if cve and cve.upper() != "N/A":
                    tags.append(cve)
                rule_entry: dict[str, Any] = {
                    "id": rule_id,
                    "shortDescription": {"text": message_text[:200]},
                    "defaultConfiguration": {"level": level},
                    "properties": {"tags": tags},
                }
                if recommendation:
                    rule_entry["help"] = {"text": recommendation}
                rules_by_id[rule_id] = rule_entry

            # Resolve artifact location URI & optional startLine
            raw_artifact = (
                finding.get("file")
                or finding.get("url")
                or finding.get("component")
                or finding.get("target")
                or target
                or "unknown"
            )
            artifact_uri = self._redact(raw_artifact).replace("\\", "/")

            line_val = finding.get("line")
            start_line: int | None = None
            if isinstance(line_val, int) and line_val >= 1:
                start_line = line_val
            elif isinstance(line_val, str) and line_val.strip().isdigit():
                parsed_line = int(line_val.strip())
                if parsed_line >= 1:
                    start_line = parsed_line
            else:
                artifact_uri, start_line = _parse_location(artifact_uri)

            physical_location: dict[str, Any] = {
                "artifactLocation": {"uri": artifact_uri or "unknown"}
            }
            if start_line is not None:
                physical_location["region"] = {"startLine": start_line}

            result_props: dict[str, Any] = {
                "severity": severity,
                "confidence": confidence,
            }
            if recommendation:
                result_props["recommendation"] = recommendation
            if verification_note:
                result_props["verificationNote"] = verification_note
            if cwe and cwe.upper() != "N/A":
                result_props["cwe"] = cwe
            if cve and cve.upper() != "N/A":
                result_props["cve"] = cve

            results.append(
                {
                    "ruleId": rule_id,
                    "level": level,
                    "message": {"text": message_text},
                    "locations": [{"physicalLocation": physical_location}],
                    "properties": result_props,
                }
            )

        sarif_doc: dict[str, Any] = {
            "$schema": SARIF_SCHEMA_URL,
            "version": SARIF_VERSION,
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": self.tool_name,
                            "version": self.tool_version,
                            "rules": list(rules_by_id.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }
        return sarif_doc

    def export_findings_to_sarif_bytes(
        self,
        findings: list[dict[str, Any]],
        *,
        target: str = "",
    ) -> bytes:
        sarif_doc = self.export_findings_to_sarif(findings, target=target)
        serialized = json.dumps(sarif_doc, indent=2, ensure_ascii=False)
        redacted_json = self.security_guard.redact_secrets(serialized)
        return redacted_json.encode("utf-8")

    @staticmethod
    def extract_findings_from_markdown(markdown_text: str) -> tuple[str, list[dict[str, Any]]]:
        """Extract target metadata and verified findings table rows from a Markdown report."""
        target = ""
        findings: list[dict[str, Any]] = []
        recommendations_by_rule: dict[str, str] = {}

        lines = markdown_text.splitlines()
        i = 0
        while i < len(lines):
            stripped = lines[i].strip()

            # Target metadata line: - **Hedef:** `...`
            if stripped.startswith("- **Hedef:**") or stripped.startswith("- **Target:**"):
                _, val = stripped.split(":**", 1)
                target = _clean_md_cell(val)
                i += 1
                continue

            # Recommendation items: 1. **`RULE-ID` (`file:line`):** Recommendation text
            rec_match = re.match(r"^\d+\.\s+\*\*`?([A-Za-z0-9_.\-]+)`?[^*]*:\*\*\s*(.+)$", stripped)
            if rec_match:
                recommendations_by_rule[rec_match.group(1)] = _clean_md_cell(rec_match.group(2))
                i += 1
                continue

            # Verified Findings Markdown table
            if (
                stripped.startswith("|")
                and i + 1 < len(lines)
                and _TABLE_SEP_RE.match(lines[i + 1].strip())
            ):
                headers = [h.lower() for h in _split_md_row(stripped)]
                is_findings_table = any("kural" in h or "rule" in h for h in headers) and any(
                    "önem" in h or "severity" in h for h in headers
                )
                i += 2
                while i < len(lines) and lines[i].strip().startswith("|"):
                    row = _split_md_row(lines[i])
                    if is_findings_table and len(row) >= 5:
                        sev = row[0].lower()
                        rule_id = row[1]
                        file_uri, line_num = _parse_location(row[2])
                        confidence = row[3].lower() if len(row) > 3 else sev
                        message = row[4] if len(row) > 4 else ""
                        ver_note = row[5] if len(row) > 5 else ""
                        findings.append(
                            {
                                "severity": sev,
                                "rule_id": rule_id,
                                "file": file_uri,
                                "line": line_num,
                                "confidence": confidence,
                                "message": message,
                                "verification_note": ver_note,
                                "verified": True,
                            }
                        )
                    i += 1
                continue

            i += 1

        for item in findings:
            rec = recommendations_by_rule.get(str(item.get("rule_id", "")))
            if rec and not item.get("recommendation"):
                item["recommendation"] = rec

        return target, findings

    def export_file_to_sarif_bytes(self, report_path: str | Path) -> bytes:
        """Convert a saved Markdown or JSON report file into SARIF 2.1.0 bytes."""
        path = Path(report_path)
        suffix = path.suffix.lower()

        if suffix == ".json":
            raw = path.read_text(encoding="utf-8", errors="replace")
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError:
                parsed = {}

            if isinstance(parsed, dict):
                # Already SARIF 2.1.0? Redact and return cleanly.
                if parsed.get("version") == SARIF_VERSION and isinstance(parsed.get("runs"), list):
                    redacted = self.security_guard.redact_secrets(
                        json.dumps(parsed, indent=2, ensure_ascii=False)
                    )
                    return redacted.encode("utf-8")

                findings = parsed.get("verified_findings")
                if not isinstance(findings, list):
                    findings = parsed.get("findings")
                if not isinstance(findings, list):
                    findings = []
                target = str(parsed.get("target") or path.name)
                return self.export_findings_to_sarif_bytes(findings, target=target)

            if isinstance(parsed, list):
                dict_items = [item for item in parsed if isinstance(item, dict)]
                return self.export_findings_to_sarif_bytes(dict_items, target=path.name)

            return self.export_findings_to_sarif_bytes([], target=path.name)

        # Markdown report: prefer sibling .json if present for full fidelity, else parse table
        sibling_json = path.with_suffix(".json")
        if sibling_json.is_file():
            try:
                parsed_sibling = json.loads(sibling_json.read_text(encoding="utf-8", errors="replace"))
                if isinstance(parsed_sibling, dict) and isinstance(
                    parsed_sibling.get("verified_findings"), list
                ):
                    return self.export_findings_to_sarif_bytes(
                        parsed_sibling["verified_findings"],
                        target=str(parsed_sibling.get("target") or path.name),
                    )
            except (OSError, json.JSONDecodeError):
                pass

        md_text = path.read_text(encoding="utf-8", errors="replace")
        target, findings = self.extract_findings_from_markdown(md_text)
        return self.export_findings_to_sarif_bytes(findings, target=target or path.name)
