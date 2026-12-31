"""Offline Software Composition Analysis (SCA) dependency vulnerability scanner."""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any

from src.core.audit import AuditLogger
from src.core.security_guard import SecurityGuard, SecurityGuardError
from src.tools.base import BaseTool, ToolResult

_SKIP_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "node_modules",
        "dist",
        "build",
    }
)

# Offline local advisory table:
# pkg_name -> (min_safe_version_tuple | None, severity, cve, cwe, summary, recommendation)
_PYTHON_ADVISORIES: dict[str, tuple[tuple[int, ...] | None, str, str, str, str, str]] = {
    "flask": (
        (2, 3, 2),
        "high",
        "CVE-2023-30861",
        "CWE-539",
        "Flask < 2.3.2 sürümünde Vary: Cookie başlığı eksikliği nedeniyle oturum çerezi önbellek sızıntısı riski bulunur.",
        "Flask paketini >= 2.3.2 (tercihen güncel 3.x) sürümüne yükseltin ve sürümü sabitleyin.",
    ),
    "django": (
        (4, 2, 11),
        "high",
        "CVE-2024-27351",
        "CWE-1333",
        "Django < 4.2.11 sürümünde bilinen DoS/ReDoS ve güvenlik açıkları bulunur.",
        "Django paketini güncel LTS (>= 4.2.11 veya 5.x) sürümüne yükseltin.",
    ),
    "pyyaml": (
        (5, 4),
        "high",
        "CVE-2020-14343",
        "CWE-502",
        "PyYAML < 5.4 sürümlerinde FullLoader üzerinden rastgele kod çalıştırma (RCE) zafiyeti vardır.",
        "PyYAML >= 5.4 sürümüne yükseltin ve yalnızca yaml.safe_load() kullanın.",
    ),
    "requests": (
        (2, 31, 0),
        "medium",
        "CVE-2023-32681",
        "CWE-200",
        "requests < 2.31.0 yönlendirmelerde Proxy-Authorization başlığı sızıntısına yol açabilir.",
        "requests paketini >= 2.31.0 sürümüne yükseltin.",
    ),
    "urllib3": (
        (1, 26, 18),
        "medium",
        "CVE-2023-45803",
        "CWE-200",
        "urllib3 < 1.26.18 çapraz kaynak yönlendirmelerinde hassas gövde/başlık sızıntısı riski taşır.",
        "urllib3 paketini >= 1.26.18 (veya 2.x) sürümüne yükseltin.",
    ),
    "cryptography": (
        (41, 0, 6),
        "high",
        "CVE-2023-49083",
        "CWE-476",
        "cryptography < 41.0.6 PKCS7 ayrıştırmasında NULL pointer dereference/DoS zafiyeti içerir.",
        "cryptography paketini >= 41.0.6 (tercihen güncel 42+) sürümüne yükseltin.",
    ),
    "pillow": (
        (10, 0, 1),
        "high",
        "CVE-2023-4863",
        "CWE-787",
        "Pillow < 10.0.1 libwebp heap buffer overflow zafiyetinden etkilenir.",
        "Pillow paketini >= 10.0.1 sürümüne yükseltin.",
    ),
    "pycrypto": (
        None,
        "high",
        "CVE-2013-7459",
        "CWE-327",
        "pycrypto bakımı sonlanmış ve bilinen kriptografik/bellek güvenlik açıkları içeren pakettir.",
        "pycrypto paketini kaldırıp aktif desteklenen 'cryptography' paketine geçin.",
    ),
}

_NPM_ADVISORIES: dict[str, tuple[tuple[int, ...] | None, str, str, str, str, str]] = {
    "lodash": (
        (4, 17, 21),
        "high",
        "CVE-2021-23337",
        "CWE-78",
        "lodash < 4.17.21 template komut enjeksiyonu ve prototype pollution (CWE-1321) zafiyetleri içerir.",
        "lodash paketini >= 4.17.21 sürümüne yükseltin.",
    ),
    "moment": (
        (2, 29, 4),
        "high",
        "CVE-2022-31129",
        "CWE-1333",
        "moment < 2.29.4 ReDoS ve path traversal (CVE-2022-24785) güvenlik açıkları içerir.",
        "moment paketini >= 2.29.4 sürümüne yükseltin veya dayjs/luxon gibi modern alternatife geçin.",
    ),
    "express": (
        (4, 19, 2),
        "medium",
        "CVE-2024-29041",
        "CWE-601",
        "express < 4.19.2 açık yönlendirme (Open Redirect) zafiyeti içerir.",
        "express paketini >= 4.19.2 sürümüne yükseltin.",
    ),
    "jquery": (
        (3, 5, 0),
        "high",
        "CVE-2020-11022",
        "CWE-79",
        "jquery < 3.5.0 HTML ayrıştırma sırasında XSS (Cross-Site Scripting) zafiyetleri içerir.",
        "jquery paketini >= 3.5.0 (tercihen >= 3.7.x) sürümüne yükseltin.",
    ),
    "minimist": (
        (1, 2, 6),
        "high",
        "CVE-2021-44906",
        "CWE-1321",
        "minimist < 1.2.6 prototype pollution zafiyeti içerir.",
        "minimist paketini >= 1.2.6 sürümüne yükseltin.",
    ),
    "axios": (
        (1, 6, 0),
        "medium",
        "CVE-2023-45857",
        "CWE-352",
        "axios < 1.6.0 XSRF-TOKEN çerezini üçüncü taraf sunuculara sızdırabilir.",
        "axios paketini >= 1.6.0 sürümüne yükseltin.",
    ),
}

_CRITICAL_UNPINNED_PACKAGES = frozenset(
    set(_PYTHON_ADVISORIES.keys()) | set(_NPM_ADVISORIES.keys()) | {"fastapi", "pydantic", "openai", "sqlalchemy", "next", "react"}
)

_PY_REQ_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9_.-]*)(?:\[[^\]]+\])?\s*(?:(===|==|>=|<=|~=|!=|>|<)\s*([^\s;,#]+))?"
)
_EXACT_SEMVER_RE = re.compile(r"^v?\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?$")


def _parse_version_tuple(raw: str) -> tuple[int, ...] | None:
    cleaned = raw.strip().lstrip("vV^~>=<! ")
    match = re.match(r"^(\d+(?:\.\d+)*)", cleaned)
    if not match:
        return None
    try:
        return tuple(int(p) for p in match.group(1).split("."))
    except ValueError:
        return None


def _is_below(actual: tuple[int, ...], minimum: tuple[int, ...]) -> bool:
    max_len = max(len(actual), len(minimum))
    return (actual + (0,) * (max_len - len(actual))) < (minimum + (0,) * (max_len - len(minimum)))


class DependencyVulnerabilityScanner(BaseTool):
    """Offline SCA scanner for requirements.txt and package.json with CVE/CWE references."""

    def __init__(
        self,
        audit_logger: AuditLogger | None = None,
        security_guard: SecurityGuard | None = None,
        audit_db: str | Path = "logs/audit.db",
    ) -> None:
        self._audit_logger = audit_logger or AuditLogger(db_path=audit_db)
        self._security_guard = security_guard or SecurityGuard()

    @property
    def name(self) -> str:
        return "dependency_vulnerability_scanner"

    @property
    def description(self) -> str:
        return (
            "Offline Software Composition Analysis (SCA) scanner for requirements.txt and "
            "package.json detecting unpinned versions and known vulnerable legacy packages "
            "with CVE/CWE references."
        )

    @staticmethod
    def _classify_file(path: Path) -> str | None:
        lower = path.name.lower()
        if re.match(r"^requirements.*\.txt$", lower):
            return "requirements_txt"
        if lower == "package.json":
            return "package_json"
        return None

    def _iter_targets(self, target_path: Path) -> list[tuple[Path, str]]:
        if target_path.is_file():
            kind = self._classify_file(target_path)
            return [(target_path, kind)] if kind else []

        matched: list[tuple[Path, str]] = []
        for path in sorted(target_path.rglob("*")):
            if not path.is_file():
                continue
            if any(part in _SKIP_DIRS for part in path.parts):
                continue
            kind = self._classify_file(path)
            if kind:
                matched.append((path, kind))
        return matched

    def _scan_requirements_txt(self, content: str, rel_file: str) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        for line_no, raw_line in enumerate(content.lstrip("\ufeff").splitlines(), start=1):
            line = raw_line.lstrip("\ufeff").split("#", 1)[0].strip()
            if not line or line.startswith("-"):
                continue

            match = _PY_REQ_RE.match(line)
            if not match:
                continue

            pkg_name, op, ver = match.group(1), match.group(2), match.group(3)
            norm_pkg = pkg_name.lower().replace("_", "-")
            is_wildcard = bool(ver and ("*" in ver or ver.lower() == "latest"))
            is_pinned = op in {"==", "==="} and bool(ver) and not is_wildcard

            if not is_pinned:
                sev = "high" if (is_wildcard or norm_pkg in _CRITICAL_UNPINNED_PACKAGES) else "medium"
                findings.append(
                    {
                        "severity": sev,
                        "file": rel_file,
                        "component": f"pypi:{pkg_name}",
                        "line": line_no,
                        "rule_id": "SCA-UNPINNED-VERSION",
                        "cve": "N/A",
                        "cwe": "CWE-1104",
                        "message": self._security_guard.redact_secrets(
                            f"Python bağımlılığı '{pkg_name}' sabitlenmemiş veya wildcard sürüm içeriyor ('{line}')."
                        ),
                        "recommendation": (
                            f"Tedarik zinciri bütünlüğü için '{pkg_name}' paketini kesin sürümle "
                            f"(ör. {pkg_name}==x.y.z) sabitleyin."
                        ),
                    }
                )

            if norm_pkg in _PYTHON_ADVISORIES:
                min_safe, sev, cve, cwe, summary, rec = _PYTHON_ADVISORIES[norm_pkg]
                if min_safe is None:
                    findings.append(
                        {
                            "severity": sev,
                            "file": rel_file,
                            "component": f"pypi:{pkg_name}@{ver or 'any'}",
                            "line": line_no,
                            "rule_id": "SCA-VULNERABLE-PACKAGE",
                            "cve": cve,
                            "cwe": cwe,
                            "message": f"[{cve} / {cwe}] {summary}",
                            "recommendation": rec,
                        }
                    )
                elif ver and not is_wildcard:
                    parsed = _parse_version_tuple(ver)
                    if parsed is not None and _is_below(parsed, min_safe):
                        findings.append(
                            {
                                "severity": sev,
                                "file": rel_file,
                                "component": f"pypi:{pkg_name}@{ver}",
                                "line": line_no,
                                "rule_id": "SCA-VULNERABLE-PACKAGE",
                                "cve": cve,
                                "cwe": cwe,
                                "message": f"[{cve} / {cwe}] '{pkg_name}=={ver}': {summary}",
                                "recommendation": rec,
                            }
                        )
        return findings

    def _scan_package_json(self, content: str, rel_file: str) -> list[dict[str, Any]]:
        try:
            data = self._security_guard.safe_parse_json(content)
        except SecurityGuardError:
            return []

        if not isinstance(data, dict):
            return []

        findings: list[dict[str, Any]] = []
        lines = content.splitlines()

        def _find_line(pkg: str) -> int:
            needle = f'"{pkg}"'.lower()
            for idx, ln in enumerate(lines, start=1):
                if needle in ln.lower():
                    return idx
            return 1

        for section in ("dependencies", "devDependencies", "optionalDependencies"):
            deps = data.get(section)
            if not isinstance(deps, dict):
                continue
            for pkg_name, raw_ver in deps.items():
                ver_str = str(raw_ver).strip()
                norm_pkg = str(pkg_name).lower()
                line_no = _find_line(str(pkg_name))
                is_wildcard = ver_str in {"*", "latest", ""} or "*" in ver_str
                is_pinned = bool(_EXACT_SEMVER_RE.match(ver_str))

                if not is_pinned:
                    sev = "high" if (is_wildcard or norm_pkg in _CRITICAL_UNPINNED_PACKAGES) else "medium"
                    findings.append(
                        {
                            "severity": sev,
                            "file": rel_file,
                            "component": f"npm:{pkg_name}",
                            "line": line_no,
                            "rule_id": "SCA-UNPINNED-VERSION",
                            "cve": "N/A",
                            "cwe": "CWE-1104",
                            "message": self._security_guard.redact_secrets(
                                f"npm bağımlılığı '{pkg_name}': '{ver_str}' kesin sürümle sabitlenmemiş."
                            ),
                            "recommendation": (
                                f"'{pkg_name}' için kesin semver sürümü sabitleyin ve package-lock.json + 'npm ci' kullanın."
                            ),
                        }
                    )

                if norm_pkg in _NPM_ADVISORIES:
                    min_safe, sev, cve, cwe, summary, rec = _NPM_ADVISORIES[norm_pkg]
                    if min_safe is None:
                        findings.append(
                            {
                                "severity": sev,
                                "file": rel_file,
                                "component": f"npm:{pkg_name}@{ver_str}",
                                "line": line_no,
                                "rule_id": "SCA-VULNERABLE-PACKAGE",
                                "cve": cve,
                                "cwe": cwe,
                                "message": f"[{cve} / {cwe}] {summary}",
                                "recommendation": rec,
                            }
                        )
                    elif not is_wildcard:
                        parsed = _parse_version_tuple(ver_str)
                        if parsed is not None and _is_below(parsed, min_safe):
                            findings.append(
                                {
                                    "severity": sev,
                                    "file": rel_file,
                                    "component": f"npm:{pkg_name}@{ver_str}",
                                    "line": line_no,
                                    "rule_id": "SCA-VULNERABLE-PACKAGE",
                                    "cve": cve,
                                    "cwe": cwe,
                                    "message": f"[{cve} / {cwe}] '{pkg_name}@{ver_str}': {summary}",
                                    "recommendation": rec,
                                }
                            )
        return findings

    def run(self, target: str, **kwargs: Any) -> ToolResult:
        """Scan requirements.txt and package.json offline with size limits and secret masking."""
        start_time = time.perf_counter()
        target_path = Path(target).resolve()

        self._audit_logger.log_event(
            agent_name=self.name,
            action="sca_scan",
            target=str(target),
            status="STARTED",
            details={"resolved_path": str(target_path)},
        )

        if not target_path.exists():
            duration_ms = int((time.perf_counter() - start_time) * 1000)
            error_msg = f"SCA target path does not exist: '{target}'"
            self._audit_logger.log_event(
                agent_name=self.name,
                action="sca_scan",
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

        base_dir = target_path.parent if target_path.is_file() else target_path
        targets = self._iter_targets(target_path)
        findings: list[dict[str, Any]] = []

        for file_path, kind in targets:
            rel_file = file_path.relative_to(base_dir).as_posix()
            try:
                raw_bytes = file_path.read_bytes()
                self._security_guard.check_size_limit(raw_bytes, label=rel_file)
                content = raw_bytes.decode("utf-8-sig", errors="ignore").lstrip("\ufeff")
            except (OSError, SecurityGuardError):
                continue

            if kind == "requirements_txt":
                findings.extend(self._scan_requirements_txt(content, rel_file))
            elif kind == "package_json":
                findings.extend(self._scan_package_json(content, rel_file))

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
        raw_output = json.dumps(
            {
                "files_scanned": len(targets),
                "findings_count": len(findings),
                "findings": findings,
            },
            indent=2,
            ensure_ascii=False,
        )

        self._audit_logger.log_event(
            agent_name=self.name,
            action="sca_scan",
            target=str(target),
            status="COMPLETED",
            details={
                "files_scanned": len(targets),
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
