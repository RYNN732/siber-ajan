"""Safe read-only subprocess runner for local passive DevSecOps audit tools.

Security guarantees:
- Strictly limited to registered passive tools (`semgrep`, `gitleaks`, `trivy`, `bandit`, `pip_audit`).
- Enforces path traversal protection and workspace-root containment (`allowed_root`).
- Always uses fixed argument lists with `shell=False` and explicit execution timeout.
- Redacts any discovered secrets from stdout/stderr via `SecurityGuard.redact_secrets()`.
- Logs every attempt (COMPLETED, NOT_INSTALLED, BLOCKED, TIMEOUT, FAILED) to `AuditLogger`.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any, Callable

from src.core.audit import AuditLogger
from src.core.security_guard import SecurityGuard
from src.tools.defense_tools import DefenseToolProfile, get_defense_tool

MAX_OUTPUT_CHARS = 64_000
DEFAULT_RUNNER_TIMEOUT_SECONDS = 90

_SHELL_METACHAR_RE = re.compile(r"[;&|`$><\r\n\x00]")


class DefenseRunnerError(ValueError):
    """Raised when a defense tool request violates allowlist or path-containment rules."""


def _count_findings_from_json(tool_id: str, raw_stdout: str) -> int | None:
    """Best-effort count of reported findings from standard JSON outputs of supported tools."""
    text = raw_stdout.strip()
    if not text or not (text.startswith("{") or text.startswith("[")):
        return None
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return None

    if tool_id in {"semgrep", "bandit"} and isinstance(parsed, dict):
        results = parsed.get("results")
        if isinstance(results, list):
            return len(results)
    if tool_id == "gitleaks" and isinstance(parsed, list):
        return len(parsed)
    if tool_id == "trivy" and isinstance(parsed, dict):
        total = 0
        for res in parsed.get("Results") or []:
            if not isinstance(res, dict):
                continue
            for key in ("Vulnerabilities", "Misconfigurations", "Secrets"):
                items = res.get(key)
                if isinstance(items, list):
                    total += len(items)
        return total
    if tool_id == "pip_audit" and isinstance(parsed, dict):
        deps = parsed.get("dependencies")
        if isinstance(deps, list):
            return sum(
                len(d.get("vulns") or [])
                for d in deps
                if isinstance(d, dict) and isinstance(d.get("vulns"), list)
            )
    return None


class DefenseToolRunner:
    """Executes registered passive local DevSecOps tools within an allowed project root."""

    def __init__(
        self,
        *,
        allowed_root: str | Path | None = None,
        audit_logger: AuditLogger | None = None,
        security_guard: SecurityGuard | None = None,
        timeout_seconds: int = DEFAULT_RUNNER_TIMEOUT_SECONDS,
        which_fn: Callable[[str], str | None] = shutil.which,
        subprocess_run: Callable[..., Any] = subprocess.run,
    ) -> None:
        self.allowed_root = Path(allowed_root or Path.cwd()).resolve()
        self.audit_logger = audit_logger or AuditLogger()
        self.security_guard = security_guard or SecurityGuard()
        self.timeout_seconds = max(5, min(300, int(timeout_seconds)))
        self._which = which_fn
        self._subprocess_run = subprocess_run

    def resolve_safe_target(self, target_path: str) -> Path:
        """Validate and resolve a local target path strictly inside `self.allowed_root`."""
        raw = str(target_path or "").strip()
        if not raw:
            raise DefenseRunnerError("Hedef klasör veya dosya yolu boş olamaz.")
        if _SHELL_METACHAR_RE.search(raw):
            raise DefenseRunnerError(
                "Güvenlik engeli: Hedef yolda geçersiz kabuk/kontrol karakteri tespit edildi."
            )

        # Reject explicit parent-directory traversal segments before resolution
        parts = re.split(r"[\\/]+", raw)
        if ".." in parts:
            raise DefenseRunnerError(
                "Güvenlik engeli: Dizin geçişi ('..') içeren hedef yolları reddedildi."
            )

        candidate = Path(raw)
        resolved = (
            candidate.resolve()
            if candidate.is_absolute()
            else (self.allowed_root / candidate).resolve()
        )

        try:
            resolved.relative_to(self.allowed_root)
        except ValueError as exc:
            raise DefenseRunnerError(
                "Güvenlik engeli: Hedef yol izinli proje kök dizininin dışına çıkamaz."
            ) from exc

        if not resolved.exists():
            raise DefenseRunnerError(f"Hedef yol bulunamadı: '{raw}'")
        return resolved

    def _build_argv(
        self,
        profile: DefenseToolProfile,
        executable_path: str,
        safe_target: Path,
    ) -> list[str]:
        effective_target = safe_target
        if profile.id == "pip_audit" and safe_target.is_dir():
            req_candidate = safe_target / "requirements.txt"
            if req_candidate.is_file():
                effective_target = req_candidate
            else:
                raise DefenseRunnerError(
                    "pip-audit için bir requirements.txt dosyası veya içinde requirements.txt "
                    "bulunan bir klasör belirtilmelidir."
                )

        argv = [executable_path]
        for token in profile.fixed_args_template:
            if token == "{target}":
                argv.append(str(effective_target))
            else:
                argv.append(token)
        return argv

    def run_tool(self, *, tool_id: str, target_path: str = ".") -> dict[str, Any]:
        """Validate tool & target, check local installation, and execute read-only audit safely."""
        profile = get_defense_tool(tool_id)
        if profile is None:
            self.audit_logger.log_event(
                agent_name="defense_runner",
                action="defense_tool_run",
                target=str(tool_id),
                status="BLOCKED",
                details={"error": "unknown_tool_id"},
            )
            raise DefenseRunnerError(
                f"Desteklenmeyen veya izinli olmayan araç kimliği: '{tool_id}'."
            )

        try:
            safe_target = self.resolve_safe_target(target_path)
        except DefenseRunnerError as exc:
            self.audit_logger.log_event(
                agent_name="defense_runner",
                action="defense_tool_run",
                target=f"{profile.id}:{str(target_path)[:120]}",
                status="BLOCKED",
                details={"tool_id": profile.id, "error": str(exc)},
            )
            raise

        rel_display = (
            "."
            if safe_target == self.allowed_root
            else safe_target.relative_to(self.allowed_root).as_posix()
        )

        # Check read-only local tool availability via shutil.which
        resolved_exe = self._which(profile.executable)
        if not resolved_exe:
            manual_cmd = profile.manual_command_example
            self.audit_logger.log_event(
                agent_name="defense_runner",
                action="defense_tool_run",
                target=f"{profile.id}:{rel_display}",
                status="NOT_INSTALLED",
                details={"tool_id": profile.id, "executable": profile.executable},
            )
            return {
                "status": "NOT_INSTALLED",
                "tool_id": profile.id,
                "tool_name": profile.name,
                "category": profile.category,
                "installed": False,
                "target_path": rel_display,
                "exit_code": None,
                "duration_ms": 0,
                "findings_count": None,
                "message": (
                    f"'{profile.name}' bu sistemde kurulu değil. "
                    f"Kurulum sonrası aşağıdaki komutu yerel terminalinizde çalıştırabilirsiniz."
                ),
                "manual_command": manual_cmd,
                "install_hint": profile.install_hint,
                "output": "",
            }

        argv = self._build_argv(profile, str(resolved_exe), safe_target)
        display_argv = [profile.executable, *argv[1:]]
        start_time = time.perf_counter()

        try:
            completed = self._subprocess_run(
                argv,
                shell=False,
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                cwd=str(self.allowed_root),
            )
        except subprocess.TimeoutExpired:
            duration_ms = int((time.perf_counter() - start_time) * 1000)
            self.audit_logger.log_event(
                agent_name="defense_runner",
                action="defense_tool_run",
                target=f"{profile.id}:{rel_display}",
                status="TIMEOUT",
                details={"tool_id": profile.id, "duration_ms": duration_ms},
            )
            return {
                "status": "TIMEOUT",
                "tool_id": profile.id,
                "tool_name": profile.name,
                "category": profile.category,
                "installed": True,
                "target_path": rel_display,
                "exit_code": None,
                "duration_ms": duration_ms,
                "findings_count": None,
                "message": f"'{profile.name}' zaman aşımına ({self.timeout_seconds} sn) uğradı.",
                "command_preview": " ".join(display_argv),
                "output": "",
            }
        except OSError as exc:
            duration_ms = int((time.perf_counter() - start_time) * 1000)
            self.audit_logger.log_event(
                agent_name="defense_runner",
                action="defense_tool_run",
                target=f"{profile.id}:{rel_display}",
                status="FAILED",
                details={"tool_id": profile.id, "error_type": type(exc).__name__},
            )
            return {
                "status": "FAILED",
                "tool_id": profile.id,
                "tool_name": profile.name,
                "category": profile.category,
                "installed": True,
                "target_path": rel_display,
                "exit_code": None,
                "duration_ms": duration_ms,
                "findings_count": None,
                "message": f"'{profile.name}' çalıştırılamadı ({type(exc).__name__}).",
                "command_preview": " ".join(display_argv),
                "output": "",
            }

        duration_ms = int((time.perf_counter() - start_time) * 1000)
        raw_stdout = str(getattr(completed, "stdout", "") or "")
        raw_stderr = str(getattr(completed, "stderr", "") or "")
        exit_code = int(getattr(completed, "returncode", 0))

        findings_count = _count_findings_from_json(profile.id, raw_stdout)
        combined_output = raw_stdout.strip() or raw_stderr.strip()
        if len(combined_output) > MAX_OUTPUT_CHARS:
            combined_output = (
                combined_output[:MAX_OUTPUT_CHARS]
                + "\n...[çıktı güvenlik/boyut sınırı nedeniyle kırpıldı]"
            )
        redacted_output = self.security_guard.redact_secrets(combined_output)

        self.audit_logger.log_event(
            agent_name="defense_runner",
            action="defense_tool_run",
            target=f"{profile.id}:{rel_display}",
            status="COMPLETED",
            details={
                "tool_id": profile.id,
                "exit_code": exit_code,
                "findings_count": findings_count,
                "duration_ms": duration_ms,
            },
        )

        return {
            "status": "COMPLETED",
            "tool_id": profile.id,
            "tool_name": profile.name,
            "category": profile.category,
            "installed": True,
            "target_path": rel_display,
            "exit_code": exit_code,
            "duration_ms": duration_ms,
            "findings_count": findings_count,
            "message": (
                f"'{profile.name}' salt-okunur denetimi tamamlandı "
                f"(çıkış kodu: {exit_code}, süre: {duration_ms} ms)."
            ),
            "command_preview": " ".join(display_argv),
            "output": redacted_output,
        }
