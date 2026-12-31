"""Read-only Dependency & Supply-Chain Security Auditor with Simple SBOM JSON generation."""

from __future__ import annotations

import json
import re
import time
import tomllib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.core.audit import AuditLogger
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

# Known insecure / deprecated / historically compromised package baselines (offline rules)
# Tuple: (min_safe_version_tuple or None if wholly deprecated/risky, reason)
_PY_KNOWN_RISKY: dict[str, tuple[tuple[int, ...] | None, str]] = {
    "pycrypto": (
        None,
        "Bakımı sonlanmış ve bilinen kriptografik zafiyetler içeren 'pycrypto' yerine 'cryptography' kullanın.",
    ),
    "pyyaml": (
        (5, 4),
        "PyYAML < 5.4 sürümleri güvensiz deserialization zafiyetleri (CVE-2020-14343) içerir; >= 5.4 sürümüne yükseltin.",
    ),
    "requests": (
        (2, 31),
        "requests < 2.31 sürümleri yönlendirme başlık sızıntısı (CVE-2023-32681) içerir; >= 2.31.0 sürümüne yükseltin.",
    ),
    "urllib3": (
        (1, 26, 18),
        "urllib3 < 1.26.18 sürümleri bilinen güvenlik açıkları içerir; güncel sürüme yükseltin.",
    ),
    "django": (
        (4, 2),
        "Django < 4.2 desteği sona ermiş eski sürümdür; güncel LTS sürümüne yükseltin.",
    ),
    "flask": (
        (2, 3),
        "Flask < 2.3 eski sürümdür; oturum çerezi/güvenlik yamaları için >= 2.3.x kullanın.",
    ),
    "cryptography": (
        (41, 0),
        "cryptography < 41.0 eski sürümdür; güncel sürüme yükseltin.",
    ),
}

_NPM_KNOWN_RISKY: dict[str, tuple[tuple[int, ...] | None, str]] = {
    "event-stream": (
        None,
        "'event-stream' tedarik zinciri saldırısına uğramış geçmişe sahiptir; güvenli alternatif kullanın.",
    ),
    "lodash": (
        (4, 17, 21),
        "lodash < 4.17.21 prototype pollution ve komut enjeksiyonu zafiyetleri içerir; >= 4.17.21 kullanın.",
    ),
    "minimist": (
        (1, 2, 6),
        "minimist < 1.2.6 prototype pollution (CVE-2021-44906) içerir; >= 1.2.6 kullanın.",
    ),
    "serialize-javascript": (
        (3, 1, 0),
        "serialize-javascript < 3.1.0 XSS/RCE riskleri içerir; güncel sürüme yükseltin.",
    ),
    "node-ipc": (
        None,
        "'node-ipc' tedarik zinciri riski geçmişine sahiptir; bağımlılığı kaldırın veya sıkı sabitleyin.",
    ),
}

_LIFECYCLE_SCRIPT_KEYS = frozenset({"preinstall", "install", "postinstall", "prepare"})
_RISKY_SCRIPT_CMD_RE = re.compile(
    r"\b(?:curl|wget|powershell|pwsh|bash\s+-c|sh\s+-c|node\s+-e|python\s+-c|eval|base64)\b",
    re.IGNORECASE,
)

_PY_REQ_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9_.-]*)(?:\[[^\]]+\])?\s*(?:(===|==|>=|<=|~=|!=|>|<)\s*([^\s;,#]+))?"
)
_EXACT_NPM_VERSION_RE = re.compile(r"^v?\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?$")


def _parse_version_tuple(version_str: str) -> tuple[int, ...] | None:
    """Extract leading numeric version tuple (e.g. '4.17.20' -> (4, 17, 20))."""
    cleaned = version_str.strip().lstrip("vV^~>=<! ")
    match = re.match(r"^(\d+(?:\.\d+)*)", cleaned)
    if not match:
        return None
    try:
        return tuple(int(part) for part in match.group(1).split("."))
    except ValueError:
        return None


def _is_version_below(actual: tuple[int, ...], minimum: tuple[int, ...]) -> bool:
    max_len = max(len(actual), len(minimum))
    padded_actual = actual + (0,) * (max_len - len(actual))
    padded_min = minimum + (0,) * (max_len - len(minimum))
    return padded_actual < padded_min


class DependencySupplyChainAuditor(BaseTool):
    """Read-only auditor for requirements.txt, package.json, and pyproject.toml + SBOM generator."""

    def __init__(
        self,
        audit_logger: AuditLogger | None = None,
        audit_db: str | Path = "logs/audit.db",
    ) -> None:
        self._audit_logger = audit_logger or AuditLogger(db_path=audit_db)
        self.last_sbom: dict[str, Any] = {}

    @property
    def name(self) -> str:
        return "dependency_supply_chain_auditor"

    @property
    def description(self) -> str:
        return (
            "Audits requirements.txt, package.json, and pyproject.toml in read-only mode "
            "for unpinned versions, known insecure/legacy packages, and risky install scripts, "
            "and generates a Simple SBOM JSON summary."
        )

    @staticmethod
    def _classify_manifest(path: Path) -> str | None:
        lower_name = path.name.lower()
        if re.match(r"^requirements.*\.txt$", lower_name):
            return "requirements_txt"
        if lower_name == "package.json":
            return "package_json"
        if lower_name == "pyproject.toml":
            return "pyproject_toml"
        return None

    def _iter_manifests(self, target_path: Path) -> list[tuple[Path, str]]:
        if target_path.is_file():
            kind = self._classify_manifest(target_path)
            return [(target_path, kind)] if kind else []

        matched: list[tuple[Path, str]] = []
        for path in sorted(target_path.rglob("*")):
            if not path.is_file():
                continue
            if any(part in _SKIP_DIRS for part in path.parts):
                continue
            kind = self._classify_manifest(path)
            if kind:
                matched.append((path, kind))
        return matched

    @staticmethod
    def _check_known_risky_python(
        pkg_name: str,
        version: str | None,
        rel_file: str,
        line_no: int,
    ) -> dict[str, Any] | None:
        key = pkg_name.lower().replace("_", "-")
        if key not in _PY_KNOWN_RISKY:
            return None
        min_safe, reason = _PY_KNOWN_RISKY[key]
        if min_safe is None:
            return {
                "severity": "high",
                "file": rel_file,
                "component": f"pypi:{pkg_name}",
                "line": line_no,
                "rule_id": "DEP-KNOWN-INSECURE-PACKAGE",
                "message": f"Bilinen güvensiz/bakımsız Python paketi '{pkg_name}' tespit edildi.",
                "recommendation": reason,
            }
        if version:
            parsed = _parse_version_tuple(version)
            if parsed is not None and _is_version_below(parsed, min_safe):
                return {
                    "severity": "high",
                    "file": rel_file,
                    "component": f"pypi:{pkg_name}@{version}",
                    "line": line_no,
                    "rule_id": "DEP-KNOWN-VULNERABLE-VERSION",
                    "message": (
                        f"Python paketi '{pkg_name}' eski/riskli sürümde ({version}) "
                        f"tanımlanmış."
                    ),
                    "recommendation": reason,
                }
        return None

    def _audit_requirements_txt(
        self,
        content: str,
        rel_file: str,
        sbom_components: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        for line_no, raw_line in enumerate(content.lstrip("\ufeff").splitlines(), start=1):
            line = raw_line.lstrip("\ufeff").split("#", 1)[0].strip()
            if not line or line.startswith("-"):
                continue

            if line.lower().startswith(("http://", "git+http://")):
                findings.append(
                    {
                        "severity": "high",
                        "file": rel_file,
                        "component": "pypi:direct-url",
                        "line": line_no,
                        "rule_id": "DEP-INSECURE-SOURCE-URL",
                        "message": f"Şifrelenmemiş HTTP bağımlılık kaynağı tespit edildi: '{line}'.",
                        "recommendation": "HTTPS + doğrulanan commit hash veya resmi paket deposu kullanın.",
                    }
                )
                continue

            match = _PY_REQ_RE.match(line)
            if not match:
                continue

            pkg_name, operator, version = match.group(1), match.group(2), match.group(3)
            pinned = operator in {"==", "==="} and bool(version)
            sbom_components.append(
                {
                    "name": pkg_name,
                    "version": version or "unspecified",
                    "ecosystem": "pypi",
                    "pinned": pinned,
                    "source_file": rel_file,
                }
            )

            if not pinned:
                findings.append(
                    {
                        "severity": "medium",
                        "file": rel_file,
                        "component": f"pypi:{pkg_name}",
                        "line": line_no,
                        "rule_id": "DEP-PY-UNPINNED",
                        "message": f"Python bağımlılığı '{line}' kesin bir sürümle (==) sabitlenmemiş.",
                        "recommendation": "Tedarik zinciri tutarlılığı için bağımlılığı 'paket==x.y.z' şeklinde sabitleyin.",
                    }
                )

            risky = self._check_known_risky_python(pkg_name, version, rel_file, line_no)
            if risky:
                findings.append(risky)

        return findings

    def _audit_pyproject_toml(
        self,
        content: str,
        rel_file: str,
        sbom_components: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        try:
            data = tomllib.loads(content)
        except tomllib.TOMLDecodeError:
            return []

        dep_specs: list[str] = []
        project = data.get("project")
        if isinstance(project, dict):
            deps = project.get("dependencies")
            if isinstance(deps, list):
                dep_specs.extend(str(item) for item in deps if isinstance(item, str))
            opt_deps = project.get("optional-dependencies")
            if isinstance(opt_deps, dict):
                for group_deps in opt_deps.values():
                    if isinstance(group_deps, list):
                        dep_specs.extend(str(item) for item in group_deps if isinstance(item, str))

        # Poetry support ([tool.poetry.dependencies])
        poetry_deps = data.get("tool", {}).get("poetry", {}).get("dependencies")
        if isinstance(poetry_deps, dict):
            for name, spec in poetry_deps.items():
                if str(name).lower() == "python":
                    continue
                spec_str = spec.get("version", "") if isinstance(spec, dict) else str(spec)
                dep_specs.append(f"{name}{spec_str}" if spec_str.startswith(("=", ">", "<", "~", "!")) else f"{name}=={spec_str}" if _EXACT_NPM_VERSION_RE.match(spec_str) else f"{name} {spec_str}")

        findings: list[dict[str, Any]] = []
        lines = content.splitlines()

        for spec in dep_specs:
            match = _PY_REQ_RE.match(spec.strip())
            if not match:
                continue
            pkg_name, operator, version = match.group(1), match.group(2), match.group(3)
            pinned = operator in {"==", "==="} and bool(version)
            line_no = 1
            for idx, ln in enumerate(lines, start=1):
                if pkg_name.lower() in ln.lower():
                    line_no = idx
                    break

            sbom_components.append(
                {
                    "name": pkg_name,
                    "version": version or "unspecified",
                    "ecosystem": "pypi",
                    "pinned": pinned,
                    "source_file": rel_file,
                }
            )

            if not pinned:
                findings.append(
                    {
                        "severity": "medium",
                        "file": rel_file,
                        "component": f"pypi:{pkg_name}",
                        "line": line_no,
                        "rule_id": "DEP-TOML-UNPINNED",
                        "message": f"pyproject.toml içindeki '{spec.strip()}' bağımlılığı kesin sürümle sabitlenmemiş.",
                        "recommendation": "Üretim derlemelerinde sürüm sabitlemesi (==) veya lockfile (uv.lock / poetry.lock) kullanın.",
                    }
                )

            risky = self._check_known_risky_python(pkg_name, version, rel_file, line_no)
            if risky:
                findings.append(risky)

        return findings

    def _audit_package_json(
        self,
        content: str,
        rel_file: str,
        sbom_components: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return []

        if not isinstance(data, dict):
            return []

        findings: list[dict[str, Any]] = []
        lines = content.splitlines()

        def _find_line(needle: str) -> int:
            lower_needle = needle.lower()
            for idx, ln in enumerate(lines, start=1):
                if lower_needle in ln.lower():
                    return idx
            return 1

        # 1. Inspect dependencies & devDependencies
        for section in ("dependencies", "devDependencies", "optionalDependencies"):
            deps = data.get(section)
            if not isinstance(deps, dict):
                continue
            for pkg_name, raw_ver in deps.items():
                ver_str = str(raw_ver).strip()
                pinned = bool(_EXACT_NPM_VERSION_RE.match(ver_str))
                line_no = _find_line(f'"{pkg_name}"')

                sbom_components.append(
                    {
                        "name": str(pkg_name),
                        "version": ver_str or "unspecified",
                        "ecosystem": "npm",
                        "pinned": pinned,
                        "source_file": rel_file,
                    }
                )

                if ver_str.lower().startswith(("http://", "git+http://")):
                    findings.append(
                        {
                            "severity": "high",
                            "file": rel_file,
                            "component": f"npm:{pkg_name}",
                            "line": line_no,
                            "rule_id": "DEP-INSECURE-SOURCE-URL",
                            "message": f"npm paketi '{pkg_name}' güvensiz HTTP kaynağından ('{ver_str}') tanımlanmış.",
                            "recommendation": "Resmi npm kayıt defteri + package-lock.json integrity hash doğrulaması kullanın.",
                        }
                    )
                elif not pinned:
                    severity = "high" if ver_str in {"*", "latest", ""} else "medium"
                    findings.append(
                        {
                            "severity": severity,
                            "file": rel_file,
                            "component": f"npm:{pkg_name}",
                            "line": line_no,
                            "rule_id": "DEP-NPM-UNPINNED",
                            "message": f"npm bağımlılığı '{pkg_name}': '{ver_str}' kesin sürümle sabitlenmemiş.",
                            "recommendation": "Wildcard (*, latest) ve aralık (^, ~) yerine kesin sürüm sabitleyin ve 'npm ci' kullanın.",
                        }
                    )

                lower_pkg = str(pkg_name).lower()
                if lower_pkg in _NPM_KNOWN_RISKY:
                    min_safe, reason = _NPM_KNOWN_RISKY[lower_pkg]
                    if min_safe is None:
                        findings.append(
                            {
                                "severity": "high",
                                "file": rel_file,
                                "component": f"npm:{pkg_name}",
                                "line": line_no,
                                "rule_id": "DEP-KNOWN-INSECURE-PACKAGE",
                                "message": f"Bilinen tedarik zinciri riskli npm paketi '{pkg_name}' tespit edildi.",
                                "recommendation": reason,
                            }
                        )
                    else:
                        parsed_ver = _parse_version_tuple(ver_str)
                        if parsed_ver is not None and _is_version_below(parsed_ver, min_safe):
                            findings.append(
                                {
                                    "severity": "high",
                                    "file": rel_file,
                                    "component": f"npm:{pkg_name}@{ver_str}",
                                    "line": line_no,
                                    "rule_id": "DEP-KNOWN-VULNERABLE-VERSION",
                                    "message": f"npm paketi '{pkg_name}' eski/zafiyetli sürümde ('{ver_str}') tanımlı.",
                                    "recommendation": reason,
                                }
                            )

        # 2. Inspect risky install lifecycle scripts (preinstall, install, postinstall, prepare)
        scripts = data.get("scripts")
        if isinstance(scripts, dict):
            for script_name, script_cmd in scripts.items():
                if str(script_name).lower() not in _LIFECYCLE_SCRIPT_KEYS:
                    continue
                cmd_str = str(script_cmd)
                is_high_risk = bool(_RISKY_SCRIPT_CMD_RE.search(cmd_str))
                findings.append(
                    {
                        "severity": "high" if is_high_risk else "medium",
                        "file": rel_file,
                        "component": f"npm:script:{script_name}",
                        "line": _find_line(f'"{script_name}"'),
                        "rule_id": "DEP-NPM-INSTALL-SCRIPT",
                        "message": (
                            f"package.json içinde otomatik çalışan kurulum betiği "
                            f"('{script_name}') tespit edildi: '{cmd_str[:120]}'."
                        ),
                        "recommendation": (
                            "Kurulum yaşam döngüsü betiklerini (postinstall/preinstall) denetleyin; "
                            "CI/CD'de mümkünse '--ignore-scripts' bayrağını kullanın."
                        ),
                    }
                )

        return findings

    def run(self, target: str, **kwargs: Any) -> ToolResult:
        """Audit dependency manifests and generate a Simple SBOM JSON summary."""
        start_time = time.perf_counter()
        target_path = Path(target).resolve()

        self._audit_logger.log_event(
            agent_name=self.name,
            action="audit_deps",
            target=str(target),
            status="STARTED",
            details={"resolved_path": str(target_path)},
        )

        if not target_path.exists():
            duration_ms = int((time.perf_counter() - start_time) * 1000)
            error_msg = f"Dependency audit path does not exist: '{target}'"
            self._audit_logger.log_event(
                agent_name=self.name,
                action="audit_deps",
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
        manifests = self._iter_manifests(target_path)
        findings: list[dict[str, Any]] = []
        sbom_components: list[dict[str, Any]] = []

        for file_path, kind in manifests:
            rel_file = file_path.relative_to(base_dir).as_posix()
            try:
                content = file_path.read_text(encoding="utf-8-sig", errors="ignore").lstrip("\ufeff")
            except OSError:
                continue

            if kind == "requirements_txt":
                findings.extend(self._audit_requirements_txt(content, rel_file, sbom_components))
            elif kind == "package_json":
                findings.extend(self._audit_package_json(content, rel_file, sbom_components))
            elif kind == "pyproject_toml":
                findings.extend(self._audit_pyproject_toml(content, rel_file, sbom_components))

        severity_rank = {"high": 0, "medium": 1, "low": 2}
        findings.sort(
            key=lambda item: (
                severity_rank.get(item.get("severity", "low"), 3),
                str(item.get("file", "")),
                int(item.get("line", 0)),
                str(item.get("rule_id", "")),
            )
        )

        sbom = {
            "bomFormat": "SimpleSBOM",
            "specVersion": "1.0",
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "target": str(target),
            "manifests_audited": len(manifests),
            "components_count": len(sbom_components),
            "components": sbom_components,
        }
        self.last_sbom = sbom

        duration_ms = int((time.perf_counter() - start_time) * 1000)
        raw_output = json.dumps(sbom, indent=2, ensure_ascii=False)

        self._audit_logger.log_event(
            agent_name=self.name,
            action="audit_deps",
            target=str(target),
            status="COMPLETED",
            details={
                "manifests_audited": len(manifests),
                "sbom_components_count": len(sbom_components),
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
