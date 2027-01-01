import ipaddress
import os
import re
import shlex
from dataclasses import dataclass
from typing import Dict, List, Optional
import paramiko
from dotenv import load_dotenv

load_dotenv()

FORBIDDEN_CHARS = re.compile(r"[;&|`$><\n\r]")
ANSI_ESCAPE = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")

ALLOWED_TOOLS: Dict[str, Dict[str, str]] = {
    "nmap": {"risk": "active", "desc": "Port ve servis taraması"},
    "nikto": {"risk": "active", "desc": "Web sunucusu zafiyet taraması"},
    "ffuf": {"risk": "active", "desc": "Web dizin ve parametre fuzzing"},
    "nuclei": {"risk": "active", "desc": "Şablon tabanlı zafiyet taraması"},
    "gobuster": {"risk": "active", "desc": "Dizin ve DNS keşfi"},
    "whatweb": {"risk": "passive", "desc": "Web teknoloji parmak izi"},
    "dig": {"risk": "passive", "desc": "DNS kayıt sorgulama"},
    "whois": {"risk": "passive", "desc": "Alan adı / IP bilgi sorgusu"},
    "searchsploit": {"risk": "passive", "desc": "Yerel Exploit-DB araması"},
}


@dataclass
class KaliExecResult:
    status: str
    command: str
    stdout: str = ""
    stderr: str = ""
    exit_code: int = 0
    requires_approval: bool = False
    message: str = ""


class KaliBridge:
    def __init__(self) -> None:
        self.host = os.getenv("KALI_SSH_HOST", "127.0.0.1")
        self.port = int(os.getenv("KALI_SSH_PORT", "2222"))
        self.user = os.getenv("KALI_SSH_USER", "kali")
        self.key_path = os.getenv("KALI_SSH_KEY_PATH", "")

    def _is_lab_target(self, target: str) -> bool:
        clean = target.strip().lower()
        clean = re.sub(r"^https?://", "", clean).split("/")[0].split(":")[0]
        if clean in ("localhost", "127.0.0.1"):
            return True
        try:
            ip = ipaddress.ip_address(clean)
            return ip.is_private or ip.is_loopback
        except ValueError:
            return clean.endswith(".local") or clean.endswith(".lab")

    def _validate_args(self, args: List[str]) -> None:
        for arg in args:
            if FORBIDDEN_CHARS.search(arg):
                raise ValueError(f"Güvensiz karakter engellendi: {arg}")

    def test_connection(self) -> Dict[str, str]:
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(
                hostname=self.host,
                port=self.port,
                username=self.user,
                key_filename=self.key_path,
                timeout=10,
            )
            _, stdout, _ = client.exec_command("whoami && uname -n", timeout=10)
            out = stdout.read().decode("utf-8", errors="replace").strip()
            return {"status": "connected", "output": out}
        except Exception as exc:
            return {"status": "error", "output": str(exc)}
        finally:
            client.close()

    def run_tool(
        self,
        tool_id: str,
        target: str,
        extra_args: Optional[List[str]] = None,
        user_approved: bool = False,
        timeout: int = 120,
    ) -> KaliExecResult:
        if tool_id not in ALLOWED_TOOLS:
            return KaliExecResult(
                status="blocked",
                command="",
                message=f"İzin verilmeyen araç: {tool_id}",
            )

        if tool_id != "searchsploit" and not self._is_lab_target(target):
            return KaliExecResult(
                status="blocked",
                command="",
                message=f"Kapsam dışı hedef reddedildi (sadece yerel/lab IP izinli): {target}",
            )

        args = extra_args or []
        try:
            self._validate_args([target] + args)
        except ValueError as exc:
            return KaliExecResult(status="blocked", command="", message=str(exc))

        cmd_parts = [tool_id] + args + [target]
        safe_cmd = " ".join(shlex.quote(p) for p in cmd_parts)

        if ALLOWED_TOOLS[tool_id]["risk"] == "active" and not user_approved:
            return KaliExecResult(
                status="approval_required",
                command=safe_cmd,
                requires_approval=True,
                message="Aktif tarama aracı için açık kullanıcı onayı (user_approved=True) gerekiyor.",
            )

        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(
                hostname=self.host,
                port=self.port,
                username=self.user,
                key_filename=self.key_path,
                timeout=15,
            )
            _, stdout, stderr = client.exec_command(safe_cmd, timeout=timeout)
            exit_code = stdout.channel.recv_exit_status()
            out_text = ANSI_ESCAPE.sub("", stdout.read().decode("utf-8", errors="replace"))
            err_text = ANSI_ESCAPE.sub("", stderr.read().decode("utf-8", errors="replace"))
            return KaliExecResult(
                status="completed" if exit_code == 0 else "failed",
                command=safe_cmd,
                stdout=out_text,
                stderr=err_text,
                exit_code=exit_code,
            )
        except Exception as exc:
            return KaliExecResult(
                status="error",
                command=safe_cmd,
                stderr=str(exc),
                exit_code=-1,
            )
        finally:
            client.close()