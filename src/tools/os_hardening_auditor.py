"""Read-only Linux & Windows OS hardening and PowerShell script auditor."""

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

# PowerShell defensive detection patterns (read-only static inspection)
_PS_PATTERNS: tuple[tuple[str, str, re.Pattern[str], str, str], ...] = (
    (
        "OS-WIN-PS-IEX",
        "high",
        re.compile(r"\b(?:Invoke-Expression|iex)\b", re.IGNORECASE),
        "PowerShell betiğinde dinamik kod çalıştıran Invoke-Expression (IEX) tespit edildi.",
        "Invoke-Expression kullanımını kaldırın; bunun yerine parametreli ve sabit komut çağrıları kullanın.",
    ),
    (
        "OS-WIN-PS-ENCODED-CMD",
        "high",
        re.compile(r"(?:^|\s)-(?:EncodedCommand|enc|ec)\b", re.IGNORECASE),
        "PowerShell betiğinde gizlenmiş/kodlanmış komut parametresi (-EncodedCommand) tespit edildi.",
        "Kodlanmış komut kullanımını engelleyin; betikleri açık metin olarak sürüm kontrolünde ve imzalı tutun.",
    ),
    (
        "OS-WIN-PS-EXEC-BYPASS",
        "high",
        re.compile(
            r"(?:-(?:ExecutionPolicy|ep)\s+(?:Bypass|Unrestricted)\b|"
            r"Set-ExecutionPolicy\s+(?:-\w+\s+)*(?:Bypass|Unrestricted)\b)",
            re.IGNORECASE,
        ),
        "PowerShell yürütme politikasını atlatan Bypass/Unrestricted ayarı tespit edildi.",
        "AllSigned veya RemoteSigned yürütme politikasını GPO üzerinden zorunlu kılın.",
    ),
    (
        "OS-WIN-PS-DOWNLOAD-CRADLE",
        "high",
        re.compile(
            r"\b(?:DownloadString|DownloadFile|Net\.WebClient|Invoke-RestMethod|Invoke-WebRequest)\b.*(?:\||\bIEX\b|\bInvoke-Expression\b)",
            re.IGNORECASE,
        ),
        "Uzak içerik indirip doğrudan bellekten çalıştırma deseni tespit edildi.",
        "Uzak kaynaklardan doğrudan betik yürütmeyi engelleyin; imzalı paket depoları ve AppLocker/WDAC kullanın.",
    ),
    (
        "OS-WIN-PS-DEFENDER-DISABLE",
        "high",
        re.compile(
            r"\b(?:Set-MpPreference|Add-MpPreference)\b.*(?:DisableRealtimeMonitoring|ExclusionPath|DisableBehaviorMonitoring)",
            re.IGNORECASE,
        ),
        "Windows Defender korumasını zayıflatan/devre dışı bırakan komut tespit edildi.",
        "Tamper Protection etkinleştirin ve Defender ayarlarını yalnızca merkezi yönetim (Intune/GPO) ile yönetin.",
    ),
)

_CRON_REMOTE_PIPE_RE = re.compile(
    r"\b(?:curl|wget)\b[^#\n]*\|\s*(?:ba|da|z|k)?sh\b",
    re.IGNORECASE,
)
_CRON_TMP_EXEC_RE = re.compile(r"(?:^|\s)(?:/tmp/|/var/tmp/|/dev/shm/)\S+")
_CRON_CHMOD_777_RE = re.compile(r"\bchmod\s+(?:-R\s+)?(?:0?777|a\+rwx)\b")


class OSSecurityAuditor(BaseTool):
    """Read-only auditor for Linux system configs and Windows security/PowerShell exports."""

    def __init__(
        self,
        audit_logger: AuditLogger | None = None,
        audit_db: str | Path = "logs/audit.db",
    ) -> None:
        self._audit_logger = audit_logger or AuditLogger(db_path=audit_db)

    @property
    def name(self) -> str:
        return "os_security_auditor"

    @property
    def description(self) -> str:
        return (
            "Audits Linux system configs (sysctl.conf, sudoers, cron) and Windows security "
            "exports / PowerShell scripts (.ps1, .reg, .inf) in read-only mode for hardening issues."
        )

    @staticmethod
    def _classify_file(path: Path) -> str | None:
        lower_name = path.name.lower()
        lower_parts = {p.lower() for p in path.parts}
        suffix = path.suffix.lower()

        if lower_name == "sysctl.conf" or lower_name.endswith(".sysctl.conf") or "sysctl.d" in lower_parts:
            return "linux_sysctl"
        if lower_name == "sudoers" or lower_name.endswith(".sudoers") or "sudoers.d" in lower_parts:
            return "linux_sudoers"
        if (
            lower_name == "crontab"
            or lower_name.startswith("cron")
            or any(d in lower_parts for d in ("cron.d", "cron.daily", "cron.hourly", "cron.weekly"))
        ):
            return "linux_cron"
        if suffix in {".ps1", ".psm1", ".psd1"}:
            return "windows_powershell"
        if suffix in {".reg", ".inf"}:
            return "windows_registry_policy"
        return None

    def _iter_os_files(self, target_path: Path) -> list[tuple[Path, str]]:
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

    @staticmethod
    def _audit_linux_sysctl(content: str, rel_file: str) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        for line_no, raw_line in enumerate(content.splitlines(), start=1):
            line = raw_line.split("#", 1)[0].strip()
            if not line or "=" not in line:
                continue
            key, val = [part.strip() for part in line.split("=", 1)]
            key_lower = key.lower()

            if key_lower == "kernel.randomize_va_space" and val == "0":
                findings.append(
                    {
                        "severity": "high",
                        "file": rel_file,
                        "component": "linux:sysctl",
                        "line": line_no,
                        "rule_id": "OS-LINUX-SYSCTL-ASLR-DISABLED",
                        "message": "kernel.randomize_va_space=0 ile ASLR bellek koruması devre dışı bırakılmış.",
                        "recommendation": "'kernel.randomize_va_space = 2' olarak ayarlayıp tam ASLR korumasını etkinleştirin.",
                    }
                )
            elif key_lower == "net.ipv4.ip_forward" and val == "1":
                findings.append(
                    {
                        "severity": "medium",
                        "file": rel_file,
                        "component": "linux:sysctl",
                        "line": line_no,
                        "rule_id": "OS-LINUX-SYSCTL-IP-FORWARD",
                        "message": "net.ipv4.ip_forward=1 ile IP yönlendirme etkinleştirilmiş.",
                        "recommendation": "Sistem yönlendirici/ağ geçidi değilse 'net.ipv4.ip_forward = 0' olarak kapatın.",
                    }
                )
            elif key_lower in {
                "net.ipv4.conf.all.accept_redirects",
                "net.ipv4.conf.default.accept_redirects",
                "net.ipv4.conf.all.accept_source_route",
            } and val == "1":
                findings.append(
                    {
                        "severity": "medium",
                        "file": rel_file,
                        "component": "linux:sysctl",
                        "line": line_no,
                        "rule_id": "OS-LINUX-SYSCTL-ICMP-REDIRECT",
                        "message": f"Güvensiz ağ parametresi '{key} = 1' etkin.",
                        "recommendation": f"MITM/yönlendirme manipülasyonunu önlemek için '{key} = 0' ayarlayın.",
                    }
                )
            elif key_lower == "kernel.dmesg_restrict" and val == "0":
                findings.append(
                    {
                        "severity": "low",
                        "file": rel_file,
                        "component": "linux:sysctl",
                        "line": line_no,
                        "rule_id": "OS-LINUX-SYSCTL-DMESG",
                        "message": "kernel.dmesg_restrict=0 ile çekirdek günlükleri ayrıcalıksız kullanıcılara açık.",
                        "recommendation": "'kernel.dmesg_restrict = 1' olarak kısıtlayın.",
                    }
                )
        return findings

    @staticmethod
    def _audit_linux_sudoers(content: str, rel_file: str) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        for line_no, raw_line in enumerate(content.splitlines(), start=1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue

            if "NOPASSWD:" in line.upper():
                findings.append(
                    {
                        "severity": "high",
                        "file": rel_file,
                        "component": "linux:sudoers",
                        "line": line_no,
                        "rule_id": "OS-LINUX-SUDOERS-NOPASSWD",
                        "message": "sudoers yapılandırmasında parolasız yetki yükseltme (NOPASSWD) tespit edildi.",
                        "recommendation": "NOPASSWD kullanımını kaldırın; zorunlu otomasyonlar için yalnızca tek bir salt komut yolu ile sınırlandırın.",
                    }
                )
            if "!AUTHENTICATE" in line.upper():
                findings.append(
                    {
                        "severity": "high",
                        "file": rel_file,
                        "component": "linux:sudoers",
                        "line": line_no,
                        "rule_id": "OS-LINUX-SUDOERS-NO-AUTH",
                        "message": "sudoers içinde kimlik doğrulamayı kapatan '!authenticate' direktifi tespit edildi.",
                        "recommendation": "'!authenticate' direktifini kaldırıp parola doğrulamasını zorunlu tutun.",
                    }
                )
            if re.search(r"^(?!root\b|%sudo\b|%wheel\b)\S+\s+ALL\s*=\s*\(ALL(?::ALL)?\)\s+(?:NOPASSWD:\s*)?ALL\b", line):
                findings.append(
                    {
                        "severity": "medium",
                        "file": rel_file,
                        "component": "linux:sudoers",
                        "line": line_no,
                        "rule_id": "OS-LINUX-SUDOERS-BROAD-ALL",
                        "message": "Kullanıcı/grup için aşırı geniş 'ALL=(ALL) ALL' sudo yetkisi verilmiş.",
                        "recommendation": "En az ayrıcalık ilkesi gereği yalnızca gerekli belirli komut yollarına izin verin.",
                    }
                )
        return findings

    @staticmethod
    def _audit_linux_cron(content: str, rel_file: str) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        for line_no, raw_line in enumerate(content.splitlines(), start=1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue

            if _CRON_REMOTE_PIPE_RE.search(line):
                findings.append(
                    {
                        "severity": "high",
                        "file": rel_file,
                        "component": "linux:cron",
                        "line": line_no,
                        "rule_id": "OS-LINUX-CRON-REMOTE-PIPE",
                        "message": "Cron görevinde uzak içerik indirilip doğrudan kabuğa (curl/wget | sh) aktarılıyor.",
                        "recommendation": "Zamanlanmış görevlerde uzaktan kod yürütmeyi kaldırın; doğrulanan yerel betikler kullanın.",
                    }
                )
            if _CRON_TMP_EXEC_RE.search(line):
                findings.append(
                    {
                        "severity": "high",
                        "file": rel_file,
                        "component": "linux:cron",
                        "line": line_no,
                        "rule_id": "OS-LINUX-CRON-TMP-EXEC",
                        "message": "Cron görevi herkesin yazabileceği geçici dizinden (/tmp, /var/tmp, /dev/shm) komut çalıştırıyor.",
                        "recommendation": "Betiği yalnızca root'un yazabileceği güvenli bir dizine (/usr/local/sbin) taşıyın ve 700/750 izinleri uygulayın.",
                    }
                )
            if _CRON_CHMOD_777_RE.search(line):
                findings.append(
                    {
                        "severity": "medium",
                        "file": rel_file,
                        "component": "linux:cron",
                        "line": line_no,
                        "rule_id": "OS-LINUX-CRON-CHMOD-777",
                        "message": "Cron görevinde aşırı gevşek dosya izni (chmod 777) uygulanıyor.",
                        "recommendation": "En az ayrıcalık ilkesine uygun izinler (ör. 640 / 750) kullanın.",
                    }
                )
        return findings

    @staticmethod
    def _audit_windows_powershell(content: str, rel_file: str) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        for line_no, raw_line in enumerate(content.splitlines(), start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            for rule_id, severity, pattern, message, recommendation in _PS_PATTERNS:
                if pattern.search(raw_line):
                    findings.append(
                        {
                            "severity": severity,
                            "file": rel_file,
                            "component": "windows:powershell",
                            "line": line_no,
                            "rule_id": rule_id,
                            "message": message,
                            "recommendation": recommendation,
                        }
                    )
        return findings

    @staticmethod
    def _audit_windows_registry_policy(content: str, rel_file: str) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        for line_no, raw_line in enumerate(content.splitlines(), start=1):
            line = raw_line.strip()
            if not line or line.startswith(";") or line.startswith("#"):
                continue

            if re.search(r'"?EnableLUA"?\s*=\s*dword:0*0\b', line, re.IGNORECASE):
                findings.append(
                    {
                        "severity": "high",
                        "file": rel_file,
                        "component": "windows:registry",
                        "line": line_no,
                        "rule_id": "OS-WIN-REG-UAC-DISABLED",
                        "message": "Windows Kullanıcı Hesabı Denetimi (EnableLUA=0 / UAC) devre dışı.",
                        "recommendation": "EnableLUA değerini 1 olarak ayarlayıp UAC korumasını etkinleştirin.",
                    }
                )
            elif re.search(
                r'"?(?:DisableAntiSpyware|DisableRealtimeMonitoring)"?\s*=\s*dword:0*1\b',
                line,
                re.IGNORECASE,
            ):
                findings.append(
                    {
                        "severity": "high",
                        "file": rel_file,
                        "component": "windows:registry",
                        "line": line_no,
                        "rule_id": "OS-WIN-REG-DEFENDER-DISABLED",
                        "message": "Kayıt defterinde Windows Defender gerçek zamanlı koruması kapatılmış.",
                        "recommendation": "İlgili kayıt defteri değerini 0 yapın ve Tamper Protection'ı etkinleştirin.",
                    }
                )
            elif re.search(r'"?UseLogonCredential"?\s*=\s*dword:0*1\b', line, re.IGNORECASE):
                findings.append(
                    {
                        "severity": "high",
                        "file": rel_file,
                        "component": "windows:registry",
                        "line": line_no,
                        "rule_id": "OS-WIN-REG-WDIGEST-CLEARTEXT",
                        "message": "WDigest UseLogonCredential=1 ile düz metin parola önbellekleme açık.",
                        "recommendation": "LSASS kimlik bilgisi sızıntı riskini önlemek için UseLogonCredential=0 ayarlayın.",
                    }
                )
            elif re.search(r'"?AutoAdminLogon"?\s*=\s*"?1"?\b', line, re.IGNORECASE):
                findings.append(
                    {
                        "severity": "high",
                        "file": rel_file,
                        "component": "windows:registry",
                        "line": line_no,
                        "rule_id": "OS-WIN-REG-AUTOLOGON",
                        "message": "Otomatik yönetici oturumu açma (AutoAdminLogon=1) etkin.",
                        "recommendation": "AutoAdminLogon değerini 0 yapın ve DefaultPassword kayıtlarını temizleyin.",
                    }
                )
            elif re.search(r'"?fDenyTSConnections"?\s*=\s*dword:0*0\b', line, re.IGNORECASE):
                findings.append(
                    {
                        "severity": "medium",
                        "file": rel_file,
                        "component": "windows:registry",
                        "line": line_no,
                        "rule_id": "OS-WIN-REG-RDP-ENABLED",
                        "message": "Uzak Masaüstü (RDP / fDenyTSConnections=0) açık yapılandırılmış.",
                        "recommendation": "Gerekli değilse RDP'yi kapatın; gerekiyorsa NLA + VPN/bastion arkasına alın.",
                    }
                )
            elif re.search(
                r"\b(?:PasswordComplexity\s*=\s*0|MinimumPasswordLength\s*=\s*[0-7]\b)",
                line,
                re.IGNORECASE,
            ):
                findings.append(
                    {
                        "severity": "high",
                        "file": rel_file,
                        "component": "windows:secpol",
                        "line": line_no,
                        "rule_id": "OS-WIN-SECPOL-WEAK-PASSWORD",
                        "message": "Zayıf yerel parola politikası (düşük uzunluk veya karmaşıklık kapalı) tespit edildi.",
                        "recommendation": "PasswordComplexity=1 ve MinimumPasswordLength >= 12 (veya 14) zorunlu kılın.",
                    }
                )
            elif re.search(
                r'"?ImagePath"?\s*=\s*"?(?!\\")([A-Za-z]:\\[^"\n]*\s+[^"\n]*\.exe)\b',
                line,
                re.IGNORECASE,
            ):
                findings.append(
                    {
                        "severity": "medium",
                        "file": rel_file,
                        "component": "windows:service",
                        "line": line_no,
                        "rule_id": "OS-WIN-UNQUOTED-SVC-PATH",
                        "message": "Boşluk içeren tırnaksız Windows servis yürütülebilir yolu (Unquoted Service Path) tespit edildi.",
                        "recommendation": "Servis ImagePath değerini çift tırnak içine alarak yerel ayrıcalık yükseltme riskini giderin.",
                    }
                )
        return findings

    def run(self, target: str, **kwargs: Any) -> ToolResult:
        """Audit Linux/Windows OS configuration exports & scripts in read-only mode."""
        start_time = time.perf_counter()
        target_path = Path(target).resolve()

        self._audit_logger.log_event(
            agent_name=self.name,
            action="audit_os",
            target=str(target),
            status="STARTED",
            details={"resolved_path": str(target_path)},
        )

        if not target_path.exists():
            duration_ms = int((time.perf_counter() - start_time) * 1000)
            error_msg = f"OS audit path does not exist: '{target}'"
            self._audit_logger.log_event(
                agent_name=self.name,
                action="audit_os",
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
        os_files = self._iter_os_files(target_path)
        findings: list[dict[str, Any]] = []

        for file_path, kind in os_files:
            rel_file = file_path.relative_to(base_dir).as_posix()
            try:
                content = file_path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            if kind == "linux_sysctl":
                findings.extend(self._audit_linux_sysctl(content, rel_file))
            elif kind == "linux_sudoers":
                findings.extend(self._audit_linux_sudoers(content, rel_file))
            elif kind == "linux_cron":
                findings.extend(self._audit_linux_cron(content, rel_file))
            elif kind == "windows_powershell":
                findings.extend(self._audit_windows_powershell(content, rel_file))
            elif kind == "windows_registry_policy":
                findings.extend(self._audit_windows_registry_policy(content, rel_file))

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
            f"Audited {len(os_files)} OS configuration/script file(s) under '{target_path}'.",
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
            action="audit_os",
            target=str(target),
            status="COMPLETED",
            details={
                "files_audited": len(os_files),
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
