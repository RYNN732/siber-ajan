"""Security report diff and trend analysis engine (fixed / new / persistent + risk delta)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from src.core.security_guard import SecurityGuard
from src.reporting.sarif_exporter import SarifReportExporter

_SEVERITY_WEIGHTS: dict[str, int] = {
    "critical": 5,
    "high": 5,
    "medium": 2,
    "low": 1,
    "info": 1,
    "informational": 1,
}


def _normalize_severity(raw: Any) -> str:
    val = str(raw or "low").strip().lower()
    if val in {"critical", "high", "error"}:
        return "high"
    if val in {"medium", "warning"}:
        return "medium"
    return "low"


class ReportDiffEngine:
    """Compares two security reports (.md or .json) and computes fixed, new, and persistent findings."""

    def __init__(self, security_guard: SecurityGuard | None = None) -> None:
        self.security_guard = security_guard or SecurityGuard()

    def _redact(self, value: Any) -> str:
        if value is None:
            return ""
        return self.security_guard.redact_secrets(str(value))

    def _normalize_finding(self, raw: dict[str, Any], default_target: str = "") -> dict[str, Any]:
        rule_id = self._redact(raw.get("rule_id") or "SEC-FINDING").strip() or "SEC-FINDING"
        severity = _normalize_severity(raw.get("severity"))
        location = (
            self._redact(
                raw.get("file")
                or raw.get("url")
                or raw.get("component")
                or raw.get("target")
                or default_target
                or "unknown"
            )
            .replace("\\", "/")
            .strip()
        )
        line_val = raw.get("line")
        line_norm = ""
        if isinstance(line_val, int) and line_val >= 1:
            line_norm = str(line_val)
        elif isinstance(line_val, str) and line_val.strip().isdigit():
            line_norm = line_val.strip()

        component = self._redact(raw.get("component") or "").strip()
        message = self._redact(
            raw.get("message") or raw.get("description") or raw.get("summary") or ""
        ).strip()
        recommendation = self._redact(raw.get("recommendation") or "").strip()
        verification_note = self._redact(raw.get("verification_note") or "").strip()

        # Deterministic fingerprint: rule_id + normalized file/target + line or component
        loc_detail = line_norm or component.lower()
        fp_seed = f"{rule_id.upper()}|{location.lower()}|{loc_detail}"
        fingerprint = hashlib.sha256(fp_seed.encode("utf-8")).hexdigest()[:16]

        return {
            "fingerprint": fingerprint,
            "rule_id": rule_id,
            "severity": severity,
            "file": location,
            "line": int(line_norm) if line_norm.isdigit() else None,
            "component": component,
            "message": message,
            "recommendation": recommendation,
            "verification_note": verification_note,
        }

    def load_report_findings(self, report_path: str | Path) -> tuple[str, list[dict[str, Any]]]:
        """Extract verified findings from a Markdown (.md) or JSON (.json) report file."""
        path = Path(report_path)
        suffix = path.suffix.lower()
        raw_text = path.read_text(encoding="utf-8", errors="replace")

        if suffix == ".json":
            try:
                parsed = json.loads(raw_text)
            except json.JSONDecodeError:
                return path.name, []

            if isinstance(parsed, dict):
                target = str(parsed.get("target") or path.name)
                raw_findings = parsed.get("verified_findings")
                if not isinstance(raw_findings, list):
                    raw_findings = parsed.get("findings")
                if not isinstance(raw_findings, list):
                    raw_findings = []
                verified = [
                    f
                    for f in raw_findings
                    if isinstance(f, dict) and f.get("verified", True) is not False
                ]
                return target, verified

            if isinstance(parsed, list):
                verified = [
                    f
                    for f in parsed
                    if isinstance(f, dict) and f.get("verified", True) is not False
                ]
                return path.name, verified

            return path.name, []

        # Markdown report
        target, md_findings = SarifReportExporter.extract_findings_from_markdown(raw_text)
        return target or path.name, md_findings

    @staticmethod
    def _count_severities(items: list[dict[str, Any]]) -> dict[str, int]:
        counts = {"high": 0, "medium": 0, "low": 0, "total": len(items)}
        for item in items:
            sev = _normalize_severity(item.get("severity"))
            counts[sev] += 1
        return counts

    @staticmethod
    def _risk_score(counts: dict[str, int]) -> int:
        return (
            counts["high"] * _SEVERITY_WEIGHTS["high"]
            + counts["medium"] * _SEVERITY_WEIGHTS["medium"]
            + counts["low"] * _SEVERITY_WEIGHTS["low"]
        )

    def compare_findings(
        self,
        base_findings: list[dict[str, Any]],
        target_findings: list[dict[str, Any]],
        *,
        base_name: str = "base",
        target_name: str = "target",
    ) -> dict[str, Any]:
        """Compare two lists of findings and compute fixed, new, persistent, and risk_delta."""
        base_map: dict[str, dict[str, Any]] = {}
        for item in base_findings:
            if not isinstance(item, dict) or item.get("verified", True) is False:
                continue
            norm = self._normalize_finding(item, default_target=base_name)
            base_map.setdefault(norm["fingerprint"], norm)

        target_map: dict[str, dict[str, Any]] = {}
        for item in target_findings:
            if not isinstance(item, dict) or item.get("verified", True) is False:
                continue
            norm = self._normalize_finding(item, default_target=target_name)
            target_map.setdefault(norm["fingerprint"], norm)

        fixed = [
            base_map[fp] for fp in sorted(base_map.keys() - target_map.keys())
        ]
        new = [
            target_map[fp] for fp in sorted(target_map.keys() - base_map.keys())
        ]
        persistent = [
            target_map[fp] for fp in sorted(base_map.keys() & target_map.keys())
        ]

        # Sort by severity (high -> medium -> low) then rule_id
        sev_order = {"high": 0, "medium": 1, "low": 2}
        for bucket in (fixed, new, persistent):
            bucket.sort(key=lambda x: (sev_order.get(x["severity"], 3), x["rule_id"], x["file"]))

        base_counts = self._count_severities(list(base_map.values()))
        target_counts = self._count_severities(list(target_map.values()))
        delta = {
            "high": target_counts["high"] - base_counts["high"],
            "medium": target_counts["medium"] - base_counts["medium"],
            "low": target_counts["low"] - base_counts["low"],
            "total": target_counts["total"] - base_counts["total"],
        }

        base_score = self._risk_score(base_counts)
        target_score = self._risk_score(target_counts)
        if target_score < base_score or (target_score == base_score and len(fixed) > len(new)):
            overall_status = "improved"
        elif target_score > base_score or (target_score == base_score and len(new) > len(fixed)):
            overall_status = "regressed"
        else:
            overall_status = "unchanged"

        return {
            "base_report": self._redact(base_name),
            "target_report": self._redact(target_name),
            "summary": {
                "fixed_count": len(fixed),
                "new_count": len(new),
                "persistent_count": len(persistent),
                "base_total": base_counts["total"],
                "target_total": target_counts["total"],
            },
            "risk_delta": {
                "base": base_counts,
                "target": target_counts,
                "delta": delta,
                "status": overall_status,
            },
            "fixed": fixed,
            "new": new,
            "persistent": persistent,
        }

    def compare_files(self, base_path: str | Path, target_path: str | Path) -> dict[str, Any]:
        """Compare two saved report files (.md or .json) on disk."""
        base_file = Path(base_path)
        target_file = Path(target_path)
        _, base_findings = self.load_report_findings(base_file)
        _, target_findings = self.load_report_findings(target_file)
        return self.compare_findings(
            base_findings,
            target_findings,
            base_name=base_file.name,
            target_name=target_file.name,
        )
