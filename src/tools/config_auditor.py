"""Read-only configuration hardening auditor implementing BaseTool."""

from __future__ import annotations

import re
import time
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

_WEAK_ENV_SECRETS = frozenset(
    {
        "admin",
        "root",
        "password",
        "1234",
        "12345",
        "123456",
        "secret",
        "qwerty",
        "default",
        "test",
    }
)

_REQ_PINNED_RE = re.compile(r"^[A-Za-z0-9_.\-\[\]]+\s*==\s*[^\s;]+")
_PKG_INSTALL_RE = re.compile(
    r"\b(?:apt-get\s+install|apt\s+install|apk\s+add|pip3?\s+install)\b",
    re.IGNORECASE,
)


class ConfigHardeningAuditor(BaseTool):
    """Audits local configuration files (Dockerfile, sshd_config, requirements.txt, .env)."""

    def __init__(
        self,
        audit_logger: AuditLogger | None = None,
        audit_db: str | Path = "logs/audit.db",
    ) -> None:
        self._audit_logger = audit_logger or AuditLogger(db_path=audit_db)

    @property
    def name(self) -> str:
        return "config_hardening_auditor"

    @property
    def description(self) -> str:
        return (
            "Audits local configuration files (Dockerfile, sshd_config, requirements.txt, .env) "
            "in read-only mode and outputs defensive hardening recommendations."
        )

    @staticmethod
    def _classify_config_file(path: Path) -> str | None:
        lower_name = path.name.lower()
        if lower_name == "dockerfile" or lower_name.startswith("dockerfile.") or lower_name.endswith(".dockerfile"):
            return "dockerfile"
        if lower_name == "sshd_config" or lower_name.endswith(".sshd_config") or "sshd_config.d" in {
            p.lower() for p in path.parts
        }:
            return "sshd_config"
        if re.match(r"^requirements.*\.txt$", lower_name):
            return "requirements"
        if lower_name == ".env" or (
            lower_name.startswith(".env.")
            and not lower_name.endswith((".example", ".sample", ".template"))
        ):
            return "dotenv"
        return None

    def _iter_config_files(self, target_path: Path) -> list[tuple[Path, str]]:
        if target_path.is_file():
            kind = self._classify_config_file(target_path)
            return [(target_path, kind)] if kind else []

        matched: list[tuple[Path, str]] = []
        for path in sorted(target_path.rglob("*")):
            if not path.is_file():
                continue
            if any(part in _SKIP_DIRS for part in path.parts):
                continue
            kind = self._classify_config_file(path)
            if kind:
                matched.append((path, kind))
        return matched

    @staticmethod
    def _audit_dockerfile(content: str, rel_file: str) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        stage_aliases: set[str] = set()
        has_from = False
        last_user: str | None = None
        last_user_line = 1

        for line_no, raw_line in enumerate(content.splitlines(), start=1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue

            upper = line.upper()

            if upper.startswith("FROM "):
                has_from = True
                tokens = line.split()
                # Skip flags like --platform=...
                idx = 1
                while idx < len(tokens) and tokens[idx].startswith("--"):
                    idx += 1
                if idx < len(tokens):
                    image_ref = tokens[idx]
                    # Record multi-stage alias if `AS <name>` is present
                    for pos in range(idx + 1, len(tokens) - 1):
                        if tokens[pos].upper() == "AS":
                            stage_aliases.add(tokens[pos + 1].lower())
                    lower_img = image_ref.lower()
                    if lower_img != "scratch" and lower_img not in stage_aliases:
                        if ":latest" in lower_img:
                            findings.append(
                                {
                                    "severity": "medium",
                                    "file": rel_file,
                                    "component": "Dockerfile",
                                    "line": line_no,
                                    "rule_id": "CFG-DOCKER-LATEST-TAG",
                                    "message": f"Base imaj '{image_ref}' için sabitlenmemiş ':latest' etiketi kullanılıyor.",
                                    "recommendation": (
                                        "Tekrarlanabilir ve güvenli derlemeler için belirli bir "
                                        "sürüm etiketi veya SHA-256 digest (ör. python:3.11-slim@sha256:...) sabitleyin."
                                    ),
                                }
                            )
                        elif ":" not in image_ref and "@" not in image_ref:
                            findings.append(
                                {
                                    "severity": "medium",
                                    "file": rel_file,
                                    "component": "Dockerfile",
                                    "line": line_no,
                                    "rule_id": "CFG-DOCKER-UNPINNED-IMAGE",
                                    "message": f"Base imaj '{image_ref}' için sürüm etiketi veya digest belirtilmemiş.",
                                    "recommendation": (
                                        "İmajı açık bir sürüm etiketi veya SHA-256 digest ile sabitleyin."
                                    ),
                                }
                            )

            elif upper.startswith("USER "):
                parts = line.split()
                if len(parts) >= 2:
                    user_val = parts[1].split(":")[0].strip().lower()
                    last_user = user_val
                    last_user_line = line_no
                    if user_val in {"root", "0"}:
                        findings.append(
                            {
                                "severity": "high",
                                "file": rel_file,
                                "component": "Dockerfile",
                                "line": line_no,
                                "rule_id": "CFG-DOCKER-ROOT-USER",
                                "message": "Konteyner 'USER root' (ayrıcalıklı kullanıcı) ile yapılandırılmış.",
                                "recommendation": (
                                    "Ayrıcalıksız bir sistem kullanıcısı oluşturun ve son aşamada "
                                    "'USER appuser' benzeri root-olmayan kullanıcıya geçin."
                                ),
                            }
                        )

            elif upper.startswith("RUN ") and _PKG_INSTALL_RE.search(line):
                # Check if package installation lacks explicit version pins (= or ==) and isn't -r requirements.txt
                if "-r " not in line and "--requirement" not in line and "=" not in line:
                    findings.append(
                        {
                            "severity": "medium",
                            "file": rel_file,
                            "component": "Dockerfile",
                            "line": line_no,
                            "rule_id": "CFG-DOCKER-UNPINNED-PACKAGE",
                            "message": "RUN komutunda sürüm sabitlenmeden paket kurulumu tespit edildi.",
                            "recommendation": (
                                "Paket kurulumlarında sürüm sabitlemesi yapın (ör. pkg=1.2.3 veya "
                                "sabitlenmiş requirements.txt kullanın) ve önbelleği temizleyin."
                            ),
                        }
                    )

        if has_from and last_user is None:
            findings.append(
                {
                    "severity": "medium",
                    "file": rel_file,
                    "component": "Dockerfile",
                    "line": last_user_line,
                    "rule_id": "CFG-DOCKER-MISSING-USER",
                    "message": "Dockerfile içinde root-olmayan bir USER direktifi tanımlanmamış.",
                    "recommendation": (
                        "Varsayılan root çalıştırmasını önlemek için en az ayrıcalık ilkesine "
                        "uygun bir 'USER <non-root>' satırı ekleyin."
                    ),
                }
            )

        return findings

    @staticmethod
    def _audit_sshd_config(content: str, rel_file: str) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        for line_no, raw_line in enumerate(content.splitlines(), start=1):
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) < 2:
                continue
            directive = parts[0].lower()
            value = parts[1].lower()

            if directive == "permitrootlogin" and value == "yes":
                findings.append(
                    {
                        "severity": "high",
                        "file": rel_file,
                        "component": "sshd_config",
                        "line": line_no,
                        "rule_id": "CFG-SSH-PERMIT-ROOT-LOGIN",
                        "message": "SSH yapılandırmasında 'PermitRootLogin yes' etkin.",
                        "recommendation": (
                            "'PermitRootLogin no' olarak güncelleyin ve yönetici işlemleri için "
                            "ayrıcalıksız kullanıcı + sudo kullanın."
                        ),
                    }
                )
            elif directive == "passwordauthentication" and value == "yes":
                findings.append(
                    {
                        "severity": "high",
                        "file": rel_file,
                        "component": "sshd_config",
                        "line": line_no,
                        "rule_id": "CFG-SSH-PASSWORD-AUTH",
                        "message": "SSH yapılandırmasında 'PasswordAuthentication yes' etkin.",
                        "recommendation": (
                            "'PasswordAuthentication no' ayarlayın ve yalnızca SSH anahtarı "
                            "tabanlı kimlik doğrulamaya izin verin."
                        ),
                    }
                )
            elif directive == "permitemptypasswords" and value == "yes":
                findings.append(
                    {
                        "severity": "high",
                        "file": rel_file,
                        "component": "sshd_config",
                        "line": line_no,
                        "rule_id": "CFG-SSH-EMPTY-PASSWORDS",
                        "message": "SSH yapılandırmasında 'PermitEmptyPasswords yes' etkin.",
                        "recommendation": "'PermitEmptyPasswords no' olarak ayarlayın.",
                    }
                )
            elif directive == "x11forwarding" and value == "yes":
                findings.append(
                    {
                        "severity": "low",
                        "file": rel_file,
                        "component": "sshd_config",
                        "line": line_no,
                        "rule_id": "CFG-SSH-X11-FORWARDING",
                        "message": "SSH yapılandırmasında 'X11Forwarding yes' açık.",
                        "recommendation": "Gerekli değilse 'X11Forwarding no' olarak kapatın.",
                    }
                )
            elif directive == "protocol" and "1" in value.split(","):
                findings.append(
                    {
                        "severity": "high",
                        "file": rel_file,
                        "component": "sshd_config",
                        "line": line_no,
                        "rule_id": "CFG-SSH-PROTOCOL-1",
                        "message": "Güvensiz SSH Protocol 1 etkinleştirilmiş.",
                        "recommendation": "Yalnızca 'Protocol 2' kullanın.",
                    }
                )

        return findings

    @staticmethod
    def _audit_requirements(content: str, rel_file: str) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        clean_content = content.lstrip("\ufeff")
        for line_no, raw_line in enumerate(clean_content.splitlines(), start=1):
            line = raw_line.lstrip("\ufeff").split("#", 1)[0].strip()
            if not line or line.startswith("-"):
                continue
            if not _REQ_PINNED_RE.match(line):
                findings.append(
                    {
                        "severity": "medium",
                        "file": rel_file,
                        "component": "requirements.txt",
                        "line": line_no,
                        "rule_id": "CFG-REQ-UNPINNED-DEP",
                        "message": f"Bağımlılık '{line}' kesin bir sürümle (==) sabitlenmemiş.",
                        "recommendation": (
                            "Tedarik zinciri ve beklenmedik sürüm değişimi risklerini azaltmak "
                            "için bağımlılıkları kesin sürümle (ör. paket==1.2.3) sabitleyin."
                        ),
                    }
                )
        return findings

    @staticmethod
    def _audit_dotenv(content: str, rel_file: str) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        for line_no, raw_line in enumerate(content.splitlines(), start=1):
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, raw_val = line.split("=", 1)
            key_clean = key.strip().upper()
            val_clean = raw_val.strip().strip('"').strip("'")
            val_lower = val_clean.lower()

            if key_clean in {"DEBUG", "FLASK_DEBUG", "APP_DEBUG"} and val_lower in {"true", "1", "yes", "on"}:
                findings.append(
                    {
                        "severity": "medium",
                        "file": rel_file,
                        "component": ".env",
                        "line": line_no,
                        "rule_id": "CFG-ENV-DEBUG-ENABLED",
                        "message": f"Ortam dosyasında '{key_clean}={val_clean}' hata ayıklama modu açık.",
                        "recommendation": "Üretim ortamlarında DEBUG bayrağını 'false' olarak ayarlayın.",
                    }
                )
            elif key_clean == "ALLOWED_TARGETS" and any(
                broad in val_lower for broad in ("0.0.0.0/0", "::/0", "*")
            ):
                findings.append(
                    {
                        "severity": "high",
                        "file": rel_file,
                        "component": ".env",
                        "line": line_no,
                        "rule_id": "CFG-ENV-BROAD-SCOPE",
                        "message": "ALLOWED_TARGETS aşırı geniş kapsam (0.0.0.0/0 veya *) içeriyor.",
                        "recommendation": "ALLOWED_TARGETS değerini yalnızca yetkili dar alt ağlarla sınırlandırın.",
                    }
                )
            elif any(tok in key_clean for tok in ("PASSWORD", "SECRET", "API_KEY", "TOKEN")):
                if val_lower in _WEAK_ENV_SECRETS:
                    findings.append(
                        {
                            "severity": "high",
                            "file": rel_file,
                            "component": ".env",
                            "line": line_no,
                            "rule_id": "CFG-ENV-WEAK-SECRET",
                            "message": f"'{key_clean}' için zayıf/varsayılan gizli değer tespit edildi.",
                            "recommendation": "Güçlü, rastgele üretilmiş anahtar/parola kullanın ve gizli yöneticisinden enjekte edin.",
                        }
                    )
        return findings

    def run(self, target: str, **kwargs: Any) -> ToolResult:
        """Audit a configuration file or directory and log results via AuditLogger."""
        start_time = time.perf_counter()
        target_path = Path(target).resolve()

        self._audit_logger.log_event(
            agent_name=self.name,
            action="audit_config",
            target=str(target),
            status="STARTED",
            details={"resolved_path": str(target_path)},
        )

        if not target_path.exists():
            duration_ms = int((time.perf_counter() - start_time) * 1000)
            error_msg = f"Configuration path does not exist: '{target}'"
            self._audit_logger.log_event(
                agent_name=self.name,
                action="audit_config",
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
        config_files = self._iter_config_files(target_path)
        findings: list[dict[str, Any]] = []

        for file_path, kind in config_files:
            rel_file = file_path.relative_to(base_dir).as_posix()
            try:
                content = file_path.read_text(encoding="utf-8-sig", errors="ignore").lstrip("\ufeff")
            except OSError:
                continue

            if kind == "dockerfile":
                findings.extend(self._audit_dockerfile(content, rel_file))
            elif kind == "sshd_config":
                findings.extend(self._audit_sshd_config(content, rel_file))
            elif kind == "requirements":
                findings.extend(self._audit_requirements(content, rel_file))
            elif kind == "dotenv":
                findings.extend(self._audit_dotenv(content, rel_file))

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
            f"Audited {len(config_files)} configuration file(s) under '{target_path}'.",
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
            action="audit_config",
            target=str(target),
            status="COMPLETED",
            details={
                "files_audited": len(config_files),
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
