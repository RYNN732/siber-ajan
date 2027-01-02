"""Verification agent that triages findings and filters out false positives."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from src.agents.base import AgentResult, BaseAgent
from src.core.audit import AuditLogger
from src.core.llm_client import OmniRouteClient
from src.core.memory import KnowledgeBase, MemoryEntry

_TEST_PATH_RE = re.compile(
    r"(?:^|/)(?:tests?|__tests__|fixtures?|mocks?|samples?|examples?)(?:/|$)"
    r"|(?:^|/)test_[^/]+\.py$"
    r"|_test\.py$"
    r"|(?:^|/)conftest\.py$",
    re.IGNORECASE,
)

_TEMPLATE_FILE_RE = re.compile(
    r"(?:^|/)\.env\.(?:example|sample|template)$|\.(?:example|sample|template)$",
    re.IGNORECASE,
)

_COMMENT_LINE_RE = re.compile(r"^\s*(?:#|//|/\*|\*|<!--)")

_PLACEHOLDER_MARKERS = (
    "your_api_key",
    "your-api-key",
    "changeme",
    "change_me",
    "placeholder",
    "dummy",
    "fake_",
    "fake-",
    "example_",
    "example-",
    "mock_",
    "sample_",
    "test_key",
    "sk-test",
    "sk-fake",
    "sk-demo",
    "sk-example",
)

VERIFICATION_SYSTEM_PROMPT = (
    "Sen bir siber güvenlik bulgu doğrulama (triage) uzmanısın. "
    "Verilen statik analiz bulgularını ve ön doğrulama etiketlerini inceleyip "
    "kısa, net ve Türkçe bir doğrulama özeti (en fazla 4-5 cümle) yaz. "
    "Gerçek riskleri ve elenen yanlış pozitifleri özetle."
)


class VerificationAgent(BaseAgent):
    """Validates specialist findings using deterministic heuristics and optional LLM review."""

    def __init__(
        self,
        llm_client: OmniRouteClient | None = None,
        audit_logger: AuditLogger | None = None,
        knowledge_base: KnowledgeBase | None = None,
        *,
        use_llm: bool = True,
    ) -> None:
        super().__init__(llm_client=llm_client, audit_logger=audit_logger)
        self.knowledge_base = knowledge_base
        self.use_llm = use_llm

    @property
    def name(self) -> str:
        return "verification_agent"

    @property
    def role(self) -> str:
        return "Finding Verification & False-Positive Triage Specialist"

    @staticmethod
    def _read_source_line(scan_path: str | None, rel_file: str, line_no: int) -> str | None:
        if not scan_path or not rel_file or line_no <= 0:
            return None
        base = Path(scan_path)
        file_path = base if base.is_file() else base / rel_file
        if not file_path.is_file():
            return None
        try:
            lines = file_path.read_text(encoding="utf-8", errors="ignore").splitlines()
            if 1 <= line_no <= len(lines):
                return lines[line_no - 1]
        except OSError:
            return None
        return None

    def _evaluate_finding(
        self,
        finding: dict[str, Any],
        scan_path: str | None,
        *,
        explicit_single_file: bool = False,
    ) -> dict[str, Any]:
        rel_file = str(finding.get("file", "")).replace("\\", "/")
        line_no = int(finding.get("line", 0) or 0)
        rule_id = str(finding.get("rule_id", ""))
        severity = str(finding.get("severity", "low")).lower()

        source_line = self._read_source_line(scan_path, rel_file, line_no)

        # 1. Test / mock / example paths -> likely false positive
        # Skip this exclusion when the user explicitly targeted a single file, and for scan findings:
        # their "file" is a URL or host:port, so a path such as /test/ says nothing about the risk.
        is_network_finding = rule_id.startswith(("NMAP-", "ZAP-", "KALI-"))
        if not explicit_single_file and not is_network_finding and _TEST_PATH_RE.search(rel_file):
            return {
                **finding,
                "verified": False,
                "confidence": "low",
                "verification_note": (
                    "Bulgu test/örnek dosyası içinde yer alıyor; üretim kodu riski "
                    "olmadığı için yanlış pozitif olarak işaretlendi."
                ),
            }

        # 2. Example / template config files
        if not is_network_finding and _TEMPLATE_FILE_RE.search(rel_file):
            return {
                **finding,
                "verified": False,
                "confidence": "low",
                "verification_note": (
                    "Örnek/şablon yapılandırma dosyası tespit edildi; yanlış pozitif."
                ),
            }

        # 3. Commented-out line check (skip for aggregated log, binary forensics, and imported reports)
        if (
            not is_network_finding
            and not rule_id.startswith(("LOG-", "FORENSICS-"))
            and source_line is not None
            and _COMMENT_LINE_RE.match(source_line)
        ):
            return {
                **finding,
                "verified": False,
                "confidence": "low",
                "verification_note": (
                    "Bulgu yorum satırı içinde yer alıyor; çalıştırılabilir kod olmadığı "
                    "için yanlış pozitif olarak işaretlendi."
                ),
            }

        # 4. Placeholder / dummy secret value check
        if rule_id.startswith("SECRET-") and source_line is not None:
            lowered_line = source_line.lower()
            if any(marker in lowered_line for marker in _PLACEHOLDER_MARKERS):
                return {
                    **finding,
                    "verified": False,
                    "confidence": "low",
                    "verification_note": (
                        "Şablon/örnek (dummy/placeholder) anahtar kalıbı tespit edildi; "
                        "yanlış pozitif olarak işaretlendi."
                    ),
                }

        # 5. Verified real finding in non-test code
        if severity == "high":
            confidence = "high"
            note = "Üretim kodunda yüksek riskli güvenlik deseni doğrulandı."
        elif severity == "medium":
            confidence = "medium"
            note = "Üretim kodunda orta seviyeli güvenlik riski doğrulandı."
        else:
            confidence = "low"
            note = "Üretim kodunda düşük öncelikli iyileştirme bulgusu doğrulandı."

        return {
            **finding,
            "verified": True,
            "confidence": confidence,
            "verification_note": note,
        }

    def _run_llm_verification(
        self,
        triaged_findings: list[dict[str, Any]],
        *,
        target: str = "unknown",
        model: str | None = None,
    ) -> tuple[str, dict[str, int]]:
        zero_usage = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
        if not self.use_llm or not triaged_findings:
            return "", zero_usage
        compact_payload = [
            {
                "file": item.get("file"),
                "line": item.get("line"),
                "rule_id": item.get("rule_id"),
                "severity": item.get("severity"),
                "verified": item.get("verified"),
                "confidence": item.get("confidence"),
                "verification_note": item.get("verification_note"),
            }
            for item in triaged_findings
        ]
        user_prompt = (
            "Aşağıdaki ön doğrulamadan geçmiş bulgu listesini değerlendir ve kısa Türkçe "
            "doğrulama özeti sun:\n\n"
            f"{json.dumps(compact_payload, ensure_ascii=False, indent=2)}"
        )
        try:
            text = self.llm_client.chat(
                system_prompt=VERIFICATION_SYSTEM_PROMPT,
                user_prompt=user_prompt,
                model=model,
                tier="fast",
                agent_name=self.name,
                target=target,
            ).strip()
            return text, self._read_last_token_usage()
        except Exception:
            return "", zero_usage

    def execute(self, context: dict[str, Any]) -> AgentResult:
        raw_findings: list[dict[str, Any]] = list(context.get("findings", []))
        scan_path = (
            context.get("scan_path")
            or context.get("config_path")
            or context.get("cloud_path")
            or context.get("deps_path")
            or context.get("forensics_path")
            or context.get("os_path")
            or context.get("report_path")
        )
        target = str(scan_path or context.get("target") or "unknown")
        task = str(context.get("task") or "Finding verification and false-positive triage")
        model = context.get("model")

        self.audit_logger.log_event(
            agent_name=self.name,
            action="verify_findings",
            target=target,
            status="STARTED",
            details={"input_findings_count": len(raw_findings)},
        )

        explicit_single_file = bool(scan_path and Path(str(scan_path)).is_file())
        triaged = [
            self._evaluate_finding(f, scan_path, explicit_single_file=explicit_single_file)
            for f in raw_findings
        ]
        verified_count = sum(1 for item in triaged if item["verified"])
        false_positive_count = len(triaged) - verified_count

        saved_to_memory_count = 0
        if self.knowledge_base is not None:
            for item in triaged:
                if not item.get("verified"):
                    continue
                location = f"{item.get('file', '-')}:{item.get('line', 0)}"
                severity_tag = str(item.get("severity", "low")).upper()
                content = (
                    f"[{severity_tag}] {location} - {item.get('message', '')} "
                    f"| Öneri: {item.get('recommendation', '')}"
                ).strip()
                self.knowledge_base.add_entry(
                    MemoryEntry(
                        category="finding",
                        target=target,
                        rule_id=str(item.get("rule_id")) if item.get("rule_id") else None,
                        content=content,
                        source=self.name,
                        trust_score=0.9,
                    )
                )
                saved_to_memory_count += 1

        llm_note, token_usage = self._run_llm_verification(
            triaged, target=target, model=model
        )

        summary = (
            f"Toplam {len(triaged)} bulgu incelendi: "
            f"{verified_count} doğrulandı, {false_positive_count} yanlış pozitif elendi."
        )

        self.audit_logger.log_event(
            agent_name=self.name,
            action="verify_findings",
            target=target,
            status="COMPLETED",
            details={
                "total": len(triaged),
                "verified_count": verified_count,
                "false_positive_count": false_positive_count,
                "saved_to_memory_count": saved_to_memory_count,
                "llm_analysis_used": bool(llm_note),
                "model_tier": "fast",
                "total_tokens": token_usage["total_tokens"],
            },
        )

        return AgentResult(
            agent_name=self.name,
            task=task,
            status="SUCCESS",
            summary=summary,
            findings=triaged,
            metadata={
                "total_count": len(triaged),
                "verified_count": verified_count,
                "false_positive_count": false_positive_count,
                "saved_to_memory_count": saved_to_memory_count,
                "llm_verification_summary": llm_note,
                "model_tier": "fast",
                "token_usage": token_usage,
            },
        )
