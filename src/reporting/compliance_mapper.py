"""Offline Compliance Framework Mapper (OWASP Top 10 2021 & MITRE ATT&CK)."""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path
from typing import Any

from src.core.security_guard import SecurityGuard

OWASP_A01 = "A01:2021 Broken Access Control"
OWASP_A02 = "A02:2021 Cryptographic Failures"
OWASP_A03 = "A03:2021 Injection"
OWASP_A05 = "A05:2021 Security Misconfiguration"
OWASP_A06 = "A06:2021 Vulnerable and Outdated Components"
OWASP_A07 = "A07:2021 Identification and Authentication Failures"
OWASP_A08 = "A08:2021 Software and Data Integrity Failures"
OWASP_A10 = "A10:2021 Server-Side Request Forgery (SSRF)"

MITRE_TECHNIQUE_NAMES: dict[str, str] = {
    "T1190": "Exploit Public-Facing Application",
    "T1059": "Command and Scripting Interpreter",
    "T1552": "Unsecured Credentials",
    "T1557": "Adversary-in-the-Middle",
    "T1083": "File and Directory Discovery",
    "T1195": "Supply Chain Compromise",
    "T1068": "Exploitation for Privilege Escalation",
    "T1611": "Escape to Host",
    "T1110": "Brute Force",
    "T1078": "Valid Accounts",
    "T1027": "Obfuscated Files or Information",
}

_CWE_MAP: dict[str, tuple[str, tuple[str, ...]]] = {
    # A03: Injection
    "CWE-89": (OWASP_A03, ("T1190",)),
    "CWE-79": (OWASP_A03, ("T1190", "T1059")),
    "CWE-78": (OWASP_A03, ("T1059", "T1190")),
    "CWE-77": (OWASP_A03, ("T1059",)),
    "CWE-94": (OWASP_A03, ("T1059",)),
    "CWE-95": (OWASP_A03, ("T1059",)),
    "CWE-611": (OWASP_A05, ("T1190",)),
    # A02: Cryptographic Failures
    "CWE-798": (OWASP_A02, ("T1552",)),
    "CWE-259": (OWASP_A02, ("T1552",)),
    "CWE-321": (OWASP_A02, ("T1552",)),
    "CWE-295": (OWASP_A02, ("T1557",)),
    "CWE-319": (OWASP_A02, ("T1557",)),
    "CWE-327": (OWASP_A02, ("T1557",)),
    # A01: Broken Access Control
    "CWE-22": (OWASP_A01, ("T1083", "T1190")),
    "CWE-98": (OWASP_A01, ("T1083", "T1190")),
    "CWE-352": (OWASP_A01, ("T1190",)),
    "CWE-942": (OWASP_A01, ("T1190",)),
    "CWE-250": (OWASP_A01, ("T1068",)),
    "CWE-269": (OWASP_A01, ("T1068",)),
    "CWE-284": (OWASP_A01, ("T1068",)),
    "CWE-732": (OWASP_A01, ("T1068",)),
    # A02 additions (cleartext / mixed content)
    "CWE-311": (OWASP_A02, ("T1557",)),
    # A08 additions (Subresource Integrity)
    "CWE-345": (OWASP_A08, ("T1195",)),
    "CWE-353": (OWASP_A08, ("T1195",)),
    "CWE-829": (OWASP_A08, ("T1195",)),
    # A05 additions (Clickjacking & Cookie flags)
    "CWE-1021": (OWASP_A05, ("T1190",)),
    "CWE-614": (OWASP_A05, ("T1557",)),
    "CWE-1004": (OWASP_A05, ("T1190",)),
    "CWE-1275": (OWASP_A05, ("T1190",)),
    # A06: Vulnerable & Outdated Components
    "CWE-1104": (OWASP_A06, ("T1195",)),
    "CWE-1035": (OWASP_A06, ("T1195",)),
    "CWE-937": (OWASP_A06, ("T1195",)),
    # A07: Identification & Authentication Failures
    "CWE-287": (OWASP_A07, ("T1078", "T1110")),
    "CWE-306": (OWASP_A07, ("T1078",)),
    "CWE-307": (OWASP_A07, ("T1110",)),
    "CWE-521": (OWASP_A07, ("T1110",)),
    # A08: Software & Data Integrity Failures
    "CWE-502": (OWASP_A08, ("T1059", "T1027")),
    "CWE-494": (OWASP_A08, ("T1195",)),
    # A10: SSRF
    "CWE-918": (OWASP_A10, ("T1190",)),
    # A05: Security Misconfiguration
    "CWE-16": (OWASP_A05, ("T1190",)),
    "CWE-200": (OWASP_A05, ("T1083",)),
    "CWE-489": (OWASP_A05, ("T1190",)),
    "CWE-693": (OWASP_A05, ("T1190",)),
}

_RULE_PATTERNS: tuple[tuple[re.Pattern[str], str, tuple[str, ...]], ...] = (
    # SSRF
    (re.compile(r"SSRF|METADATA|169\.254", re.IGNORECASE), OWASP_A10, ("T1190",)),
    # SQL Injection
    (re.compile(r"SQLI|SQL[-_ ]?INJECT", re.IGNORECASE), OWASP_A03, ("T1190",)),
    # XSS / DOM XSS
    (
        re.compile(r"XSS|INNERHTML|DANGEROUSLYSETINNERHTML", re.IGNORECASE),
        OWASP_A03,
        ("T1190", "T1059"),
    ),
    # Command Injection / Code Execution
    (
        re.compile(
            r"CMD[-_ ]?INJECT|COMMAND[-_ ]?INJECT|EXEC|EVAL|POPEN|SHELL|PROCESS[-_ ]?START|NEW[-_ ]?FUNCTION",
            re.IGNORECASE,
        ),
        OWASP_A03,
        ("T1059",),
    ),
    # Hardcoded Secrets & Credentials
    (
        re.compile(
            r"SECRET|HARDCODED|API[-_ ]?KEY|PASSWORD|TOKEN|CREDENTIAL|CONN[-_ ]?STR|PRIVATE[-_ ]?KEY",
            re.IGNORECASE,
        ),
        OWASP_A02,
        ("T1552",),
    ),
    # SSL / TLS Bypass & Weak Crypto
    (
        re.compile(r"SSL|TLS|CERT|CRYPTO|WEAK[-_ ]?HASH|INSECURE[-_ ]?PROTOCOL", re.IGNORECASE),
        OWASP_A02,
        ("T1557",),
    ),
    # SCA / Vulnerable & Unpinned Dependencies
    (
        re.compile(r"SCA-|DEPS?-|VULN[-_ ]?PKG|KNOWN[-_ ]?VULNERABLE|UNPINNED|OUTDATED|SBOM|CVE-", re.IGNORECASE),
        OWASP_A06,
        ("T1195",),
    ),
    # Deserialization & Integrity / Packed Artifacts
    (
        re.compile(
            r"PICKLE|UNSERIALIZE|YAML[-_ ]?LOAD|DESERIAL|ENTROPY|EXTENSION[-_ ]?MISMATCH",
            re.IGNORECASE,
        ),
        OWASP_A08,
        ("T1027", "T1059"),
    ),
    # Path Traversal / LFI / RFI / CORS / IAM Wildcard
    (
        re.compile(r"LFI|RFI|TRAVERSAL|CORS|IAM[-_ ]?WILDCARD|PRINCIPAL", re.IGNORECASE),
        OWASP_A01,
        ("T1083", "T1190"),
    ),
    # Container Escape / Root / Privilege Escalation
    (
        re.compile(
            r"PRIVILEGED|DOCKER[-_ ]?SOCK|ROOT[-_ ]?USER|RUNASUSER|HOSTNETWORK|HOSTPID|PRIV[-_ ]?ESC",
            re.IGNORECASE,
        ),
        OWASP_A01,
        ("T1611", "T1068"),
    ),
    # Authentication / SSH Login Hardening
    (
        re.compile(
            r"PERMITROOTLOGIN|PASSWORDAUTH|AUTH[-_ ]?BYPASS|BRUTE|FAILED[-_ ]?LOGIN|WEAK[-_ ]?AUTH",
            re.IGNORECASE,
        ),
        OWASP_A07,
        ("T1078", "T1110"),
    ),
    # Misconfiguration (Debug, Bind All, Headers, XXE, etc.)
    (
        re.compile(r"DEBUG|BIND[-_ ]?ALL|HEADER|MISCONFIG|CFG-|OS-|CLOUD-|ZAP-|NMAP-", re.IGNORECASE),
        OWASP_A05,
        ("T1190",),
    ),
)

_CWE_EXTRACT_RE = re.compile(r"CWE-\d+", re.IGNORECASE)


class ComplianceMapper:
    """Offline mapper translating findings into OWASP Top 10 (2021) and MITRE ATT&CK summaries."""

    def __init__(self, security_guard: SecurityGuard | None = None) -> None:
        self.security_guard = security_guard or SecurityGuard()

    def map_finding(self, finding: dict[str, Any]) -> dict[str, Any]:
        """Map a single finding dict to an OWASP Top 10 (2021) category and MITRE ATT&CK IDs."""
        # 1. Check explicit CWE field first
        raw_cwe = str(finding.get("cwe") or "").strip().upper()
        cwe_match = _CWE_EXTRACT_RE.search(raw_cwe)
        if cwe_match:
            cwe_key = cwe_match.group(0).upper()
            if cwe_key in _CWE_MAP:
                owasp, mitre_ids = _CWE_MAP[cwe_key]
                return {"owasp": owasp, "mitre": list(mitre_ids)}

        # 2. Check rule_id and message against curated offline rule patterns
        rule_id = str(finding.get("rule_id") or "")
        message = str(finding.get("message") or finding.get("description") or "")
        combined = f"{rule_id} {message}"

        for pattern, owasp, mitre_ids in _RULE_PATTERNS:
            if pattern.search(combined):
                return {"owasp": owasp, "mitre": list(mitre_ids)}

        # 3. Safe fallback
        return {"owasp": OWASP_A05, "mitre": ["T1190"]}

    def summarize_findings(self, findings: list[dict[str, Any]]) -> dict[str, Any]:
        """Build an OWASP Top 10 (2021) & MITRE ATT&CK distribution summary for verified findings."""
        owasp_counts: Counter[str] = Counter()
        mitre_counts: Counter[str] = Counter()
        total_mapped = 0

        for item in findings:
            if not isinstance(item, dict) or item.get("verified", True) is False:
                continue
            mapping = self.map_finding(item)
            owasp_counts[mapping["owasp"]] += 1
            for tech_id in mapping["mitre"]:
                mitre_counts[tech_id] += 1
            total_mapped += 1

        owasp_distribution = [
            {"category": cat, "count": count}
            for cat, count in owasp_counts.most_common()
        ]
        mitre_distribution = [
            {
                "technique": tech_id,
                "name": MITRE_TECHNIQUE_NAMES.get(tech_id, "Security Technique"),
                "count": count,
            }
            for tech_id, count in mitre_counts.most_common()
        ]

        return {
            "total_mapped": total_mapped,
            "owasp_distribution": owasp_distribution,
            "mitre_distribution": mitre_distribution,
        }

    def summarize_report_file(self, report_path: str | Path) -> dict[str, Any]:
        """Load findings from a saved .md or .json report and produce compliance_summary."""
        from src.reporting.diff_engine import ReportDiffEngine

        diff_engine = ReportDiffEngine(security_guard=self.security_guard)
        _, findings = diff_engine.load_report_findings(report_path)
        return self.summarize_findings(findings)
