"""Reporting agent that produces structured Turkish Markdown security reports."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.agents.base import AgentResult, BaseAgent
from src.core.audit import AuditLogger
from src.core.llm_client import OmniRouteClient
from src.core.policy import COVERAGE_GAPS_HEADING, PolicyGate
from src.reporting.impact_remediation import ImpactRemediationEngine
from src.reporting.sarif_exporter import SarifReportExporter

REPORTING_SYSTEM_PROMPT = (
    "Sen kıdemli bir uygulama güvenliği (AppSec) mimarısın. "
    "Sana verilen doğrulanmış güvenlik bulguları ve risk dağılımına dayanarak "
    "kısa ve profesyonel bir Türkçe yönetici özeti ile öncelikli aksiyon tavsiyeleri yaz. "
    "Gerçek gizli anahtarları tekrarlama ve istismar kodu üretme."
)


def _sanitize_slug(value: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]+", "_", value).strip("_") or "target"


def _escape_md_cell(value: Any) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ").strip()


class ReportingAgent(BaseAgent):
    """Generates a Turkish Markdown security report from verified findings."""

    def __init__(
        self,
        llm_client: OmniRouteClient | None = None,
        audit_logger: AuditLogger | None = None,
        *,
        use_llm: bool = True,
    ) -> None:
        super().__init__(llm_client=llm_client, audit_logger=audit_logger)
        self.use_llm = use_llm

    @property
    def name(self) -> str:
        return "reporting_agent"

    @property
    def role(self) -> str:
        return "Turkish Technical Security Report Author"

    def _generate_executive_narrative(
        self,
        *,
        target: str,
        task: str,
        verified_findings: list[dict[str, Any]],
        false_positive_count: int,
        risk_distribution: dict[str, int],
        model: str | None = None,
    ) -> tuple[str, dict[str, int]]:
        zero_usage = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
        if self.use_llm:
            payload = {
                "target": target,
                "task": task,
                "risk_distribution": risk_distribution,
                "verified_count": len(verified_findings),
                "false_positive_count": false_positive_count,
                "verified_findings": [
                    {
                        "file": f.get("file"),
                        "line": f.get("line"),
                        "rule_id": f.get("rule_id"),
                        "severity": f.get("severity"),
                        "confidence": f.get("confidence"),
                        "message": f.get("message"),
                    }
                    for f in verified_findings
                ],
            }
            user_prompt = (
                "Aşağıdaki doğrulanmış güvenlik bulguları için Türkçe yönetici özeti ve "
                "öncelikli aksiyon önerileri üret:\n\n"
                f"{json.dumps(payload, ensure_ascii=False, indent=2)}"
            )
            try:
                narrative = self.llm_client.chat(
                    system_prompt=REPORTING_SYSTEM_PROMPT,
                    user_prompt=user_prompt,
                    model=model,
                    tier="strong",
                    agent_name=self.name,
                    target=target,
                ).strip()
                usage = self._read_last_token_usage()
                if narrative:
                    return narrative, usage
            except Exception:
                pass

        if not verified_findings:
            return (
                f"`{target}` hedefinde gerçekleştirilen çoklu ajan güvenlik analizinde "
                f"doğrulanmış aktif güvenlik bulgusu tespit edilmemiştir "
                f"(elenen yanlış pozitif sayısı: {false_positive_count}).",
                zero_usage,
            )

        return (
            f"`{target}` hedefinde gerçekleştirilen çoklu ajan güvenlik analizinde "
            f"**{len(verified_findings)} doğrulanmış bulgu** tespit edilmiş, "
            f"**{false_positive_count} olası yanlış pozitif** doğrulama aşamasında elenmiştir. "
            f"Risk dağılımı: **{risk_distribution['high']} High**, "
            f"**{risk_distribution['medium']} Medium**, "
            f"**{risk_distribution['low']} Low**.",
            zero_usage,
        )

    def _build_markdown_report(
        self,
        *,
        generated_at: str,
        target: str,
        task: str,
        executed_agents: list[str],
        executive_narrative: str,
        verification_summary: str,
        risk_distribution: dict[str, int],
        verified_findings: list[dict[str, Any]],
        false_positives: list[dict[str, Any]],
        historical_context: list[dict[str, Any]],
        recurring_rule_ids: list[str],
        quality_gate_status: str = "PASS",
        suppressed_count: int = 0,
        coverage_gaps: list[str] | None = None,
    ) -> str:
        lines: list[str] = [
            "# Çoklu Ajan Güvenlik Değerlendirme Raporu",
            "",
            f"- **Oluşturulma Zamanı (UTC):** {generated_at}",
            f"- **Hedef:** `{target}`",
            f"- **Görev:** {task}",
            f"- **Çalıştırılan Ajanlar:** {', '.join(executed_agents) if executed_agents else 'N/A'}",
            f"- **Kalite Kapısı (Quality Gate):** **{quality_gate_status}** (Susturulmuş Bulgu: {suppressed_count})",
            "",
            "---",
            "",
            "## 1. Yönetici Özeti",
            "",
        ]
        if coverage_gaps:
            lines.extend(
                [
                    COVERAGE_GAPS_HEADING,
                    "",
                    "Aşağıdaki kontroller sonuç üretmedi. Bu alanlarda bulgu olmaması hedefin "
                    "güvenli olduğu anlamına gelmez; sorunu giderip taramayı tekrarlayın.",
                    "",
                    *(f"- {_escape_md_cell(gap)}" for gap in coverage_gaps),
                    "",
                    "### Değerlendirme",
                    "",
                ]
            )
        lines.extend([executive_narrative, ""])

        if verification_summary:
            lines.extend(
                [
                    "### Doğrulama Değerlendirmesi",
                    "",
                    verification_summary,
                    "",
                ]
            )

        lines.extend(
            [
                "## 2. Risk Dağılımı ve Doğrulama Özeti",
                "",
                "| Kategori | Adet |",
                "| --- | ---: |",
                f"| High (Yüksek) | {risk_distribution['high']} |",
                f"| Medium (Orta) | {risk_distribution['medium']} |",
                f"| Low (Düşük) | {risk_distribution['low']} |",
                f"| **Toplam Doğrulanmış Bulgu** | **{len(verified_findings)}** |",
                f"| Susturulmuş Bulgu (Suppressed) | {suppressed_count} |",
                f"| Elenen Yanlış Pozitif | {len(false_positives)} |",
                f"| **Quality Gate Durumu** | **{quality_gate_status}** |",
                "",
                "## 3. Doğrulanmış Bulgular Tablosu",
                "",
            ]
        )

        if verified_findings:
            lines.extend(
                [
                    "| Önem | Kural ID | Dosya:Satır | Güven | Açıklama | Doğrulama Notu |",
                    "| --- | --- | --- | --- | --- | --- |",
                ]
            )
            for item in verified_findings:
                severity = _escape_md_cell(str(item.get("severity", "low")).upper())
                rule_id = _escape_md_cell(item.get("rule_id", "-"))
                location = _escape_md_cell(f"{item.get('file', '-')}:{item.get('line', 0)}")
                confidence = _escape_md_cell(item.get("confidence", "-"))
                message = _escape_md_cell(item.get("message", "-"))
                note = _escape_md_cell(item.get("verification_note", "-"))
                lines.append(
                    f"| {severity} | `{rule_id}` | `{location}` | {confidence} | {message} | {note} |"
                )
        else:
            lines.append("Doğrulanmış güvenlik bulgusu bulunmamaktadır.")

        lines.extend(
            [
                "",
                "## 4. Elenen Yanlış Pozitifler",
                "",
                f"Doğrulama aşamasında toplam **{len(false_positives)}** bulgu yanlış pozitif olarak elenmiştir.",
                "",
            ]
        )

        if false_positives:
            lines.extend(
                [
                    "| Kural ID | Dosya:Satır | Güven | Eleme Nedeni |",
                    "| --- | --- | --- | --- |",
                ]
            )
            for fp in false_positives:
                rule_id = _escape_md_cell(fp.get("rule_id", "-"))
                location = _escape_md_cell(f"{fp.get('file', '-')}:{fp.get('line', 0)}")
                confidence = _escape_md_cell(fp.get("confidence", "low"))
                note = _escape_md_cell(fp.get("verification_note", "Yanlış pozitif"))
                lines.append(f"| `{rule_id}` | `{location}` | {confidence} | {note} |")

        lines.extend(
            [
                "",
                "## 5. Somut Çözüm Önerileri",
                "",
            ]
        )

        if verified_findings:
            seen_rules: set[tuple[str, str]] = set()
            idx = 1
            for item in verified_findings:
                rule_id = str(item.get("rule_id", "GENERAL"))
                recommendation = str(
                    item.get("recommendation")
                    or "Güvenli kodlama pratiklerini uygulayın ve bağımlılıkları gözden geçirin."
                )
                location = f"{item.get('file', '-')}:{item.get('line', 0)}"
                key = (rule_id, location)
                if key in seen_rules:
                    continue
                seen_rules.add(key)
                lines.append(f"{idx}. **`{rule_id}` (`{location}`):** {recommendation}")
                idx += 1
        else:
            lines.append(
                "- Mevcut bulgu bulunmamaktadır; CI/CD hattında statik kod analizini düzenli olarak sürdürün."
            )

        next_section_num = 6
        if historical_context:
            recurring_set = set(recurring_rule_ids)
            lines.extend(
                [
                    "",
                    f"## {next_section_num}. Geçmiş Bulgularla Karşılaştırma",
                    "",
                    (
                        f"Bilgi tabanında bu hedef için **{len(historical_context)} önceki kayıt** "
                        f"bulunmuştur; mevcut taramada **{len(recurring_set)} tekrarlayan kural/bulgu** "
                        f"tespit edilmiştir."
                    ),
                    "",
                    "| Kural ID | Durum | Güven Skoru | Son Güncelleme (UTC) | Önceki Kayıt Özeti |",
                    "| --- | --- | ---: | --- | --- |",
                ]
            )
            for entry in historical_context:
                rule_id = str(entry.get("rule_id") or "-")
                status_label = (
                    "**Tekrarlayan Bulgu**" if rule_id in recurring_set else "Önceki Kayıt"
                )
                trust = f"{float(entry.get('trust_score', 0.0)):.2f}"
                updated_at = _escape_md_cell(entry.get("updated_at", "-"))
                content = _escape_md_cell(entry.get("content", "-"))
                lines.append(
                    f"| `{_escape_md_cell(rule_id)}` | {status_label} | {trust} | {updated_at} | {content} |"
                )
            next_section_num += 1

        impact_analysis = ImpactRemediationEngine().analyze_findings(
            verified_findings,
            target=target,
        )
        if impact_analysis.get("analyzed_count", 0) > 0:
            lines.extend(
                [
                    "",
                    f"## {next_section_num}. Tehdit Senaryosu, Veri/Yetki Etkisi & Düzeltme Planı",
                    "",
                ]
            )
            compound_risks = impact_analysis.get("compound_risks") or []
            if compound_risks:
                lines.append("### Bileşik Risk Korelasyonu")
                lines.append("")
                for comp in compound_risks:
                    lines.append(
                        f"- **[{str(comp.get('severity', 'high')).upper()}] {comp.get('title')}:** "
                        f"{comp.get('description')} *(Öncelikli Aksiyon: {comp.get('priority_action')})*"
                    )
                lines.append("")

            for item in impact_analysis.get("items", [])[:15]:
                impact = item.get("data_and_access_impact", {})
                remed = item.get("remediation_plan", {})
                lines.extend(
                    [
                        f"### `{item['rule_id']}` ({item['severity'].upper()}) — `{item['location']}`",
                        "",
                        f"- **Tehdit Senaryosu:** {item['threat_scenario']}",
                        f"- **Erişilebilecek Veriler:** {impact.get('readable_data', '-')}",
                        f"- **Değiştirilebilecek Varlıklar:** {impact.get('modifiable_assets', '-')}",
                        f"- **Etkilenen Yetki Alanı:** {impact.get('affected_privilege_scope', '-')}",
                        "- **Düzeltme Adımları:**",
                    ]
                )
                for step in remed.get("steps", []):
                    lines.append(f"  - {step}")
                code_ex = remed.get("secure_code_example")
                if code_ex:
                    lines.extend(["", "```", str(code_ex), "```", ""])

        lines.append("")
        return "\n".join(lines)

    def execute(self, context: dict[str, Any]) -> AgentResult:
        all_findings: list[dict[str, Any]] = list(context.get("findings", []))
        target = str(
            context.get("full_audit_path")
            or context.get("scan_path")
            or context.get("report_path")
            or context.get("config_path")
            or context.get("cloud_path")
            or context.get("deps_path")
            or context.get("forensics_path")
            or context.get("os_path")
            or context.get("target")
            or "project"
        )
        task = str(context.get("task") or "Multi-agent security assessment")
        output_dir = Path(context.get("output_dir") or "reports")
        export_json = bool(context.get("export_json", False))
        export_sarif = bool(context.get("export_sarif", False))
        executed_agents: list[str] = list(context.get("executed_agents", []))
        if self.name not in executed_agents:
            executed_agents.append(self.name)
        verification_summary = str(context.get("llm_verification_summary") or "")
        historical_context: list[dict[str, Any]] = list(context.get("historical_context", []))
        model = context.get("model")
        coverage_gaps: list[str] = [str(gap) for gap in context.get("coverage_gaps") or []]

        self.audit_logger.log_event(
            agent_name=self.name,
            action="generate_report",
            target=target,
            status="STARTED",
            details={
                "total_findings": len(all_findings),
                "historical_context_count": len(historical_context),
                "output_dir": str(output_dir),
            },
        )

        verified_findings = [f for f in all_findings if f.get("verified", True)]
        false_positives = [f for f in all_findings if not f.get("verified", True)]

        suppression_store = context.get("suppression_store")
        policy_gate = context.get("policy_gate") or PolicyGate(load_env=True)
        policy_eval = policy_gate.evaluate_findings(
            verified_findings,
            suppression_store=suppression_store,
            default_target=target,
            coverage_gaps=coverage_gaps,
        )
        quality_gate_status = str(policy_eval.get("status", "PASS"))
        suppressed_count = int(policy_eval.get("counts", {}).get("suppressed", 0))

        historical_rule_ids = {
            str(entry.get("rule_id"))
            for entry in historical_context
            if entry.get("rule_id")
        }
        recurring_rule_ids = sorted(
            {
                str(item.get("rule_id"))
                for item in verified_findings
                if item.get("rule_id") and str(item.get("rule_id")) in historical_rule_ids
            }
        )

        risk_distribution = {"high": 0, "medium": 0, "low": 0}
        for item in verified_findings:
            sev = str(item.get("severity", "low")).lower()
            if sev in risk_distribution:
                risk_distribution[sev] += 1
            else:
                risk_distribution["low"] += 1

        executive_narrative, token_usage = self._generate_executive_narrative(
            target=target,
            task=task,
            verified_findings=verified_findings,
            false_positive_count=len(false_positives),
            risk_distribution=risk_distribution,
            model=model,
        )

        now = datetime.now(timezone.utc)
        generated_at = now.isoformat()
        markdown_content = self._build_markdown_report(
            generated_at=generated_at,
            target=target,
            task=task,
            executed_agents=executed_agents,
            executive_narrative=executive_narrative,
            verification_summary=verification_summary,
            risk_distribution=risk_distribution,
            verified_findings=verified_findings,
            false_positives=false_positives,
            historical_context=historical_context,
            recurring_rule_ids=recurring_rule_ids,
            quality_gate_status=quality_gate_status,
            suppressed_count=suppressed_count,
            coverage_gaps=coverage_gaps,
        )

        json_report_path: Path | None = None
        sarif_report_path: Path | None = None
        try:
            output_dir.mkdir(parents=True, exist_ok=True)
            target_label = Path(target).name or target
            safe_slug = _sanitize_slug(target_label)
            timestamp_slug = now.strftime("%Y%m%dT%H%M%SZ")
            report_prefix = "full_audit_report" if context.get("full_audit") else "multi_agent_report"
            report_path = output_dir / f"{report_prefix}_{safe_slug}_{timestamp_slug}.md"
            report_path.write_text(markdown_content, encoding="utf-8")

            if export_json:
                json_report_path = output_dir / f"{report_prefix}_{safe_slug}_{timestamp_slug}.json"
                json_payload = {
                    "generated_at_utc": generated_at,
                    "target": target,
                    "task": task,
                    "full_audit": bool(context.get("full_audit", False)),
                    "executed_agents": executed_agents,
                    "executive_summary": executive_narrative,
                    "verification_summary": verification_summary,
                    "risk_distribution": risk_distribution,
                    "verified_count": len(verified_findings),
                    "suppressed_count": suppressed_count,
                    "false_positive_count": len(false_positives),
                    "quality_gate": quality_gate_status,
                    "policy_evaluation": policy_eval,
                    "verified_findings": verified_findings,
                    "false_positives": false_positives,
                    "historical_context": historical_context,
                    "recurring_rule_ids": recurring_rule_ids,
                    "markdown_report_path": str(report_path),
                }
                json_report_path.write_text(
                    json.dumps(json_payload, indent=2, ensure_ascii=False),
                    encoding="utf-8",
                )

            if export_sarif:
                sarif_report_path = output_dir / f"{report_prefix}_{safe_slug}_{timestamp_slug}.sarif"
                sarif_bytes = SarifReportExporter().export_findings_to_sarif_bytes(
                    verified_findings,
                    target=target,
                )
                sarif_report_path.write_bytes(sarif_bytes)
        except OSError as exc:
            self.audit_logger.log_event(
                agent_name=self.name,
                action="generate_report",
                target=target,
                status="FAILED",
                details={"error": str(exc)},
            )
            return AgentResult(
                agent_name=self.name,
                task=task,
                status="FAILED",
                summary=f"Rapor dosyası kaydedilemedi: {exc}",
                findings=verified_findings,
                metadata={"error": str(exc)},
            )

        self.audit_logger.log_event(
            agent_name=self.name,
            action="generate_report",
            target=target,
            status="COMPLETED",
            details={
                "report_path": str(report_path),
                "json_report_path": str(json_report_path) if json_report_path else None,
                "sarif_report_path": str(sarif_report_path) if sarif_report_path else None,
                "verified_count": len(verified_findings),
                "suppressed_count": suppressed_count,
                "false_positive_count": len(false_positives),
                "quality_gate": quality_gate_status,
                "risk_distribution": risk_distribution,
                "model_tier": "strong",
                "total_tokens": token_usage["total_tokens"],
            },
        )

        return AgentResult(
            agent_name=self.name,
            task=task,
            status="SUCCESS",
            summary=(
                f"Türkçe Markdown güvenlik raporu oluşturuldu: {report_path} "
                f"({len(verified_findings)} doğrulanmış bulgu, "
                f"{len(false_positives)} elenen yanlış pozitif)."
            ),
            findings=verified_findings,
            metadata={
                "report_path": str(report_path),
                "json_report_path": str(json_report_path) if json_report_path else None,
                "sarif_report_path": str(sarif_report_path) if sarif_report_path else None,
                "verified_count": len(verified_findings),
                "suppressed_count": suppressed_count,
                "false_positive_count": len(false_positives),
                "quality_gate": quality_gate_status,
                "policy_evaluation": policy_eval,
                "risk_distribution": risk_distribution,
                "historical_count": len(historical_context),
                "recurring_rule_ids": recurring_rule_ids,
                "model_tier": "strong",
                "token_usage": token_usage,
                "report_content": markdown_content,
            },
        )
