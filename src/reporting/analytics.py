"""Executive risk trend analytics over historical security reports."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.core.security_guard import SecurityGuard
from src.reporting.compliance_mapper import ComplianceMapper
from src.reporting.diff_engine import ReportDiffEngine, _normalize_severity


class SecurityAnalytics:
    """Aggregates historical reports into executive timeline, top rules, and risk trend metrics."""

    def __init__(
        self,
        reports_dir: str | Path = "reports",
        security_guard: SecurityGuard | None = None,
    ) -> None:
        self.reports_dir = Path(reports_dir)
        self.security_guard = security_guard or SecurityGuard()
        self._diff_engine = ReportDiffEngine(security_guard=self.security_guard)
        self._compliance_mapper = ComplianceMapper(security_guard=self.security_guard)

    def _redact(self, value: Any) -> str:
        if value is None:
            return ""
        return self.security_guard.redact_secrets(str(value))

    def _collect_unique_report_files(self) -> list[Path]:
        """Collect .md/.json reports sorted oldest-to-newest, deduplicating sibling .md/.json stems."""
        if not self.reports_dir.exists():
            return []

        by_stem: dict[str, Path] = {}
        for path in self.reports_dir.iterdir():
            if not path.is_file():
                continue
            suffix = path.suffix.lower()
            if suffix not in {".md", ".json"}:
                continue
            existing = by_stem.get(path.stem)
            # Prefer structured .json over sibling .md for higher metadata fidelity
            if existing is None or (existing.suffix.lower() == ".md" and suffix == ".json"):
                by_stem[path.stem] = path

        files = list(by_stem.values())
        files.sort(key=lambda p: (p.stat().st_mtime, p.name))
        return files

    @staticmethod
    def _risk_score(high: int, medium: int, low: int) -> int:
        return high * 5 + medium * 2 + low

    def get_summary(self, *, max_timeline: int = 10, top_n_rules: int = 5) -> dict[str, Any]:
        """Scan reports_dir and return redacted executive analytics summary JSON."""
        report_files = self._collect_unique_report_files()

        rule_counts: Counter[str] = Counter()
        rule_meta: dict[str, dict[str, str]] = {}
        all_verified_findings: list[dict[str, Any]] = []
        all_points: list[dict[str, Any]] = []
        totals = {"high": 0, "medium": 0, "low": 0}

        for path in report_files:
            _, raw_findings = self._diff_engine.load_report_findings(path)
            sev_counts = {"high": 0, "medium": 0, "low": 0}

            for item in raw_findings:
                if not isinstance(item, dict) or item.get("verified", True) is False:
                    continue
                all_verified_findings.append(item)
                sev = _normalize_severity(item.get("severity"))
                sev_counts[sev] += 1
                totals[sev] += 1

                rule_id = self._redact(item.get("rule_id") or "SEC-FINDING").strip() or "SEC-FINDING"
                cwe = self._redact(item.get("cwe") or "").strip()
                rule_counts[rule_id] += 1
                if rule_id not in rule_meta:
                    rule_meta[rule_id] = {
                        "severity": sev,
                        "cwe": cwe if (cwe and cwe.upper() != "N/A") else "",
                    }

            mtime_iso = datetime.fromtimestamp(
                path.stat().st_mtime, tz=timezone.utc
            ).strftime("%Y-%m-%d %H:%M")

            all_points.append(
                {
                    "filename": self._redact(path.name),
                    "date": mtime_iso,
                    "high": sev_counts["high"],
                    "medium": sev_counts["medium"],
                    "low": sev_counts["low"],
                    "total": sev_counts["high"] + sev_counts["medium"] + sev_counts["low"],
                }
            )

        timeline = all_points[-max(1, int(max_timeline)) :]

        top_rules = [
            {
                "rule_id": rule_id,
                "count": count,
                "severity": rule_meta[rule_id]["severity"],
                "cwe": rule_meta[rule_id]["cwe"],
            }
            for rule_id, count in rule_counts.most_common(max(1, int(top_n_rules)))
        ]

        # Determine overall risk trend comparing oldest vs latest in timeline (or previous vs latest)
        trend = "stable"
        if len(timeline) >= 2:
            prev_pt = timeline[-2]
            curr_pt = timeline[-1]
            prev_score = self._risk_score(prev_pt["high"], prev_pt["medium"], prev_pt["low"])
            curr_score = self._risk_score(curr_pt["high"], curr_pt["medium"], curr_pt["low"])
            if curr_score < prev_score:
                trend = "improved"
            elif curr_score > prev_score:
                trend = "regressed"
            else:
                trend = "stable"

        compliance_summary = self._compliance_mapper.summarize_findings(
            all_verified_findings
        )

        return {
            "total_reports": len(report_files),
            "trend": trend,
            "total_findings": {
                **totals,
                "total": totals["high"] + totals["medium"] + totals["low"],
            },
            "timeline": timeline,
            "top_rules": top_rules,
            "compliance_summary": compliance_summary,
        }
