"""Read-only Cloud & Container security auditor (AWS IAM, Docker Compose, Kubernetes)."""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any

import yaml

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

_SECRET_ENV_KEY_RE = re.compile(
    r"(?:PASSWORD|PASSWD|PWD|SECRET|API[_-]?KEY|TOKEN|PRIVATE[_-]?KEY|ACCESS[_-]?KEY)",
    re.IGNORECASE,
)

_PLACEHOLDER_SECRETS = frozenset(
    {
        "",
        "changeme",
        "change_me",
        "placeholder",
        "example",
        "your_api_key_here",
        "none",
        "null",
    }
)


def _find_line_number(content: str, needle: str, default: int = 1) -> int:
    """Best-effort 1-based line lookup for a matched key/value snippet."""
    lower_needle = needle.lower()
    for idx, line in enumerate(content.splitlines(), start=1):
        if lower_needle in line.lower():
            return idx
    return default


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _has_wildcard_principal(principal: Any) -> bool:
    if principal == "*":
        return True
    if isinstance(principal, list):
        return any(item == "*" for item in principal)
    if isinstance(principal, dict):
        for val in principal.values():
            if val == "*" or (isinstance(val, list) and any(item == "*" for item in val)):
                return True
    return False


def _is_plaintext_secret_value(value: Any) -> bool:
    if value is None or isinstance(value, bool):
        return False
    text = str(value).strip()
    if not text:
        return False
    # Ignore variable interpolations like ${DB_PASSWORD} or $SECRET
    if text.startswith("$"):
        return False
    if text.lower() in _PLACEHOLDER_SECRETS or text.startswith("<"):
        return False
    return True


class CloudContainerAuditor(BaseTool):
    """Read-only auditor for AWS IAM Policy JSON, Docker Compose, and Kubernetes manifests."""

    def __init__(
        self,
        audit_logger: AuditLogger | None = None,
        audit_db: str | Path = "logs/audit.db",
    ) -> None:
        self._audit_logger = audit_logger or AuditLogger(db_path=audit_db)

    @property
    def name(self) -> str:
        return "cloud_container_auditor"

    @property
    def description(self) -> str:
        return (
            "Audits AWS IAM policy JSON files, Docker Compose files, and Kubernetes YAML "
            "manifests in read-only mode to identify overprivileged or unsafe container settings."
        )

    def _iter_candidate_files(self, target_path: Path) -> list[Path]:
        if target_path.is_file():
            return [target_path] if target_path.suffix.lower() in {".json", ".yml", ".yaml"} else []

        files: list[Path] = []
        for path in sorted(target_path.rglob("*")):
            if not path.is_file():
                continue
            if any(part in _SKIP_DIRS for part in path.parts):
                continue
            if path.suffix.lower() in {".json", ".yml", ".yaml"}:
                files.append(path)
        return files

    def _audit_iam_json(self, content: str, rel_file: str) -> list[dict[str, Any]]:
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return []

        if not isinstance(data, dict):
            return []

        policy_docs: list[dict[str, Any]] = []
        if "Statement" in data:
            policy_docs.append(data)
        if isinstance(data.get("PolicyDocument"), dict) and "Statement" in data["PolicyDocument"]:
            policy_docs.append(data["PolicyDocument"])

        findings: list[dict[str, Any]] = []
        for doc in policy_docs:
            statements = _as_list(doc.get("Statement"))
            for idx, stmt in enumerate(statements, start=1):
                if not isinstance(stmt, dict):
                    continue
                effect = str(stmt.get("Effect", "")).strip().lower()
                if effect != "allow":
                    continue

                sid = str(stmt.get("Sid") or f"Statement#{idx}")
                actions = [str(a).strip() for a in _as_list(stmt.get("Action"))]
                resources = [str(r).strip() for r in _as_list(stmt.get("Resource"))]
                principal = stmt.get("Principal")

                if any(a == "*" or a.endswith(":*") for a in actions):
                    severity = "high" if "*" in actions else "medium"
                    findings.append(
                        {
                            "severity": severity,
                            "file": rel_file,
                            "component": "aws_iam_policy",
                            "line": _find_line_number(content, '"Action"'),
                            "rule_id": "CLOUD-IAM-WILDCARD-ACTION",
                            "message": (
                                f"IAM politikasında ({sid}) 'Effect: Allow' ile aşırı geniş "
                                f"wildcard Action tanımı ('*') tespit edildi."
                            ),
                            "recommendation": (
                                "En az ayrıcalık (least privilege) ilkesi gereği yalnızca "
                                "gerekli olan spesifik AWS eylemlerini açıkça listeleyin."
                            ),
                        }
                    )

                if "*" in resources:
                    findings.append(
                        {
                            "severity": "high" if "*" in actions else "medium",
                            "file": rel_file,
                            "component": "aws_iam_policy",
                            "line": _find_line_number(content, '"Resource"'),
                            "rule_id": "CLOUD-IAM-WILDCARD-RESOURCE",
                            "message": (
                                f"IAM politikasında ({sid}) 'Effect: Allow' ile 'Resource: *' "
                                f"(tüm kaynaklar) yetkisi verilmiş."
                            ),
                            "recommendation": (
                                "Yetkiyi belirli ARN kalıpları veya kaynak etiket (Condition) "
                                "kısıtlamaları ile sınırlandırın."
                            ),
                        }
                    )

                if _has_wildcard_principal(principal):
                    findings.append(
                        {
                            "severity": "high",
                            "file": rel_file,
                            "component": "aws_iam_policy",
                            "line": _find_line_number(content, '"Principal"'),
                            "rule_id": "CLOUD-IAM-WILDCARD-PRINCIPAL",
                            "message": (
                                f"IAM politikasında ({sid}) 'Principal: *' ile herkese açık "
                                f"erişim izni tanımlanmış."
                            ),
                            "recommendation": (
                                "'Principal: *' tanımını kaldırın; yalnızca yetkili AWS hesap, "
                                "rol ARN'leri veya sıkı Condition kısıtlamaları belirleyin."
                            ),
                        }
                    )

        return findings

    def _audit_docker_compose(
        self,
        doc: dict[str, Any],
        content: str,
        rel_file: str,
    ) -> list[dict[str, Any]]:
        services = doc.get("services")
        if not isinstance(services, dict):
            return []

        findings: list[dict[str, Any]] = []
        for svc_name, svc_cfg in services.items():
            if not isinstance(svc_cfg, dict):
                continue

            if svc_cfg.get("privileged") is True:
                findings.append(
                    {
                        "severity": "high",
                        "file": rel_file,
                        "component": f"docker-compose:{svc_name}",
                        "line": _find_line_number(content, "privileged"),
                        "rule_id": "CLOUD-COMPOSE-PRIVILEGED",
                        "message": f"Docker Compose servisi '{svc_name}' için 'privileged: true' etkin.",
                        "recommendation": (
                            "'privileged: true' ayarını kaldırın; gerekliyse yalnızca "
                            "minimum Linux capability (cap_add) tanımı yapın."
                        ),
                    }
                )

            if str(svc_cfg.get("network_mode", "")).strip().lower() == "host":
                findings.append(
                    {
                        "severity": "high",
                        "file": rel_file,
                        "component": f"docker-compose:{svc_name}",
                        "line": _find_line_number(content, "network_mode"),
                        "rule_id": "CLOUD-COMPOSE-HOST-NETWORK",
                        "message": f"Docker Compose servisi '{svc_name}' için 'network_mode: host' kullanılıyor.",
                        "recommendation": (
                            "Ana makine ağ izolasyonunu korumak için izole bridge ağı ve "
                            "açık port eşlemeleri kullanın."
                        ),
                    }
                )

            volumes = svc_cfg.get("volumes")
            if isinstance(volumes, list):
                for vol in volumes:
                    vol_str = ""
                    if isinstance(vol, str):
                        vol_str = vol
                    elif isinstance(vol, dict):
                        vol_str = str(vol.get("source") or vol.get("target") or "")
                    if "/var/run/docker.sock" in vol_str:
                        findings.append(
                            {
                                "severity": "high",
                                "file": rel_file,
                                "component": f"docker-compose:{svc_name}",
                                "line": _find_line_number(content, "docker.sock"),
                                "rule_id": "CLOUD-COMPOSE-DOCKER-SOCK",
                                "message": (
                                    f"Docker Compose servisi '{svc_name}' içine ana makine "
                                    f"'/var/run/docker.sock' soketi bağlanmış."
                                ),
                                "recommendation": (
                                    "docker.sock bağlamasını kaldırın; konteyner içinden Docker "
                                    "daemon erişimi ana makinede tam ayrıcalık yükseltme riski taşır."
                                ),
                            }
                        )
                        break

            env_block = svc_cfg.get("environment")
            env_pairs: list[tuple[str, Any]] = []
            if isinstance(env_block, dict):
                env_pairs = [(str(k), v) for k, v in env_block.items()]
            elif isinstance(env_block, list):
                for item in env_block:
                    if isinstance(item, str) and "=" in item:
                        k, v = item.split("=", 1)
                        env_pairs.append((k.strip(), v.strip()))

            for env_key, env_val in env_pairs:
                if _SECRET_ENV_KEY_RE.search(env_key) and _is_plaintext_secret_value(env_val):
                    findings.append(
                        {
                            "severity": "high",
                            "file": rel_file,
                            "component": f"docker-compose:{svc_name}",
                            "line": _find_line_number(content, env_key),
                            "rule_id": "CLOUD-COMPOSE-PLAINTEXT-SECRET",
                            "message": (
                                f"Docker Compose servisi '{svc_name}' environment bloğunda "
                                f"'{env_key}' için düz metin gizli bilgi tespit edildi."
                            ),
                            "recommendation": (
                                "Düz metin gizli değerleri Compose dosyasından kaldırın; "
                                "Docker secrets veya dış ortam değişkeni enjeksiyonu (${VAR}) kullanın."
                            ),
                        }
                    )

        return findings

    @staticmethod
    def _extract_k8s_pod_specs(doc: dict[str, Any]) -> list[dict[str, Any]]:
        kind = str(doc.get("kind", "")).strip()
        spec = doc.get("spec")
        if not isinstance(spec, dict):
            return []

        if kind == "Pod":
            return [spec]

        template = spec.get("template")
        if isinstance(template, dict) and isinstance(template.get("spec"), dict):
            return [template["spec"]]

        job_template = spec.get("jobTemplate")
        if isinstance(job_template, dict):
            job_spec = job_template.get("spec")
            if isinstance(job_spec, dict):
                tpl = job_spec.get("template")
                if isinstance(tpl, dict) and isinstance(tpl.get("spec"), dict):
                    return [tpl["spec"]]

        return []

    def _audit_kubernetes_doc(
        self,
        doc: dict[str, Any],
        content: str,
        rel_file: str,
    ) -> list[dict[str, Any]]:
        if not (doc.get("apiVersion") and doc.get("kind")):
            return []

        kind = str(doc.get("kind"))
        meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
        resource_name = str(meta.get("name") or kind)
        component = f"k8s:{kind}/{resource_name}"

        findings: list[dict[str, Any]] = []
        for pod_spec in self._extract_k8s_pod_specs(doc):
            if pod_spec.get("hostNetwork") is True:
                findings.append(
                    {
                        "severity": "high",
                        "file": rel_file,
                        "component": component,
                        "line": _find_line_number(content, "hostNetwork"),
                        "rule_id": "CLOUD-K8S-HOST-NETWORK",
                        "message": f"Kubernetes {kind} '{resource_name}' için 'hostNetwork: true' etkin.",
                        "recommendation": (
                            "'hostNetwork: false' yapın (veya kaldırın) ve Pod trafiğini "
                            "NetworkPolicy + Service katmanı üzerinden izole edin."
                        ),
                    }
                )

            if pod_spec.get("hostPID") is True:
                findings.append(
                    {
                        "severity": "high",
                        "file": rel_file,
                        "component": component,
                        "line": _find_line_number(content, "hostPID"),
                        "rule_id": "CLOUD-K8S-HOST-PID",
                        "message": f"Kubernetes {kind} '{resource_name}' için 'hostPID: true' etkin.",
                        "recommendation": (
                            "Node süreç alanına erişimi engellemek için 'hostPID: false' ayarlayın."
                        ),
                    }
                )

            pod_sc = pod_spec.get("securityContext")
            if isinstance(pod_sc, dict) and pod_sc.get("runAsUser") == 0:
                findings.append(
                    {
                        "severity": "high",
                        "file": rel_file,
                        "component": component,
                        "line": _find_line_number(content, "runAsUser"),
                        "rule_id": "CLOUD-K8S-RUN-AS-ROOT",
                        "message": (
                            f"Kubernetes {kind} '{resource_name}' pod securityContext içinde "
                            f"'runAsUser: 0' (root) tanımlı."
                        ),
                        "recommendation": (
                            "'runAsNonRoot: true' ve sıfır olmayan bir 'runAsUser' (ör. 10001) ayarlayın."
                        ),
                    }
                )

            containers: list[Any] = []
            for key in ("containers", "initContainers", "ephemeralContainers"):
                c_list = pod_spec.get(key)
                if isinstance(c_list, list):
                    containers.extend(c_list)

            for container in containers:
                if not isinstance(container, dict):
                    continue
                c_name = str(container.get("name") or "container")
                c_sc = container.get("securityContext")
                if not isinstance(c_sc, dict):
                    continue

                if c_sc.get("privileged") is True:
                    findings.append(
                        {
                            "severity": "high",
                            "file": rel_file,
                            "component": f"{component}:{c_name}",
                            "line": _find_line_number(content, "privileged"),
                            "rule_id": "CLOUD-K8S-PRIVILEGED",
                            "message": (
                                f"Kubernetes konteyneri '{c_name}' ({resource_name}) için "
                                f"'privileged: true' etkin."
                            ),
                            "recommendation": (
                                "'privileged: false' ayarlayın ve Pod Security Standards "
                                "'restricted' profiline uyum sağlayın."
                            ),
                        }
                    )

                if c_sc.get("runAsUser") == 0:
                    findings.append(
                        {
                            "severity": "high",
                            "file": rel_file,
                            "component": f"{component}:{c_name}",
                            "line": _find_line_number(content, "runAsUser"),
                            "rule_id": "CLOUD-K8S-RUN-AS-ROOT",
                            "message": (
                                f"Kubernetes konteyneri '{c_name}' ({resource_name}) için "
                                f"'runAsUser: 0' (root) tanımlı."
                            ),
                            "recommendation": (
                                "'runAsNonRoot: true' ve root-olmayan bir UID (ör. 10001) kullanın."
                            ),
                        }
                    )

                if c_sc.get("allowPrivilegeEscalation") is True:
                    findings.append(
                        {
                            "severity": "medium",
                            "file": rel_file,
                            "component": f"{component}:{c_name}",
                            "line": _find_line_number(content, "allowPrivilegeEscalation"),
                            "rule_id": "CLOUD-K8S-PRIV-ESCALATION",
                            "message": (
                                f"Kubernetes konteyneri '{c_name}' ({resource_name}) için "
                                f"'allowPrivilegeEscalation: true' açık."
                            ),
                            "recommendation": (
                                "Ayrıcalık yükseltmeyi engellemek için "
                                "'allowPrivilegeEscalation: false' olarak sabitleyin."
                            ),
                        }
                    )

        return findings

    def _audit_yaml_file(self, content: str, rel_file: str, filename: str) -> list[dict[str, Any]]:
        try:
            docs = list(yaml.safe_load_all(content))
        except yaml.YAMLError:
            return []

        findings: list[dict[str, Any]] = []
        lower_name = filename.lower()
        is_compose_name = "compose" in lower_name

        for doc in docs:
            if not isinstance(doc, dict):
                continue
            if is_compose_name or (isinstance(doc.get("services"), dict) and not doc.get("apiVersion")):
                findings.extend(self._audit_docker_compose(doc, content, rel_file))
            if doc.get("apiVersion") and doc.get("kind"):
                findings.extend(self._audit_kubernetes_doc(doc, content, rel_file))

        return findings

    def run(self, target: str, **kwargs: Any) -> ToolResult:
        """Audit cloud & container manifests under ``target`` in read-only mode."""
        start_time = time.perf_counter()
        target_path = Path(target).resolve()

        self._audit_logger.log_event(
            agent_name=self.name,
            action="audit_cloud",
            target=str(target),
            status="STARTED",
            details={"resolved_path": str(target_path)},
        )

        if not target_path.exists():
            duration_ms = int((time.perf_counter() - start_time) * 1000)
            error_msg = f"Cloud/container configuration path does not exist: '{target}'"
            self._audit_logger.log_event(
                agent_name=self.name,
                action="audit_cloud",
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
        candidate_files = self._iter_candidate_files(target_path)
        findings: list[dict[str, Any]] = []

        for file_path in candidate_files:
            rel_file = file_path.relative_to(base_dir).as_posix()
            try:
                content = file_path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            suffix = file_path.suffix.lower()
            if suffix == ".json":
                findings.extend(self._audit_iam_json(content, rel_file))
            elif suffix in {".yml", ".yaml"}:
                findings.extend(self._audit_yaml_file(content, rel_file, file_path.name))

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
            f"Audited {len(candidate_files)} cloud/container file(s) under '{target_path}'.",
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
            action="audit_cloud",
            target=str(target),
            status="COMPLETED",
            details={
                "files_audited": len(candidate_files),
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
