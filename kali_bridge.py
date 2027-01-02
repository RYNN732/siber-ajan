import os
import re
import shlex
from dataclasses import dataclass, field
from typing import Dict, FrozenSet, List, Optional, Pattern
import paramiko
from dotenv import load_dotenv

from src.core.scope import ScopeViolationError, validate_lab_target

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


@dataclass(frozen=True)
class ArgPolicy:
    """Extra arguments one tool accepts. Anything not listed is rejected.

    An allowlist, because these tools have many options that leave the approved scope or run
    code: extra positional hosts, target lists (nmap -iL), proxies, output files,
    commands (ffuf -input-cmd).
    """

    switches: FrozenSet[str] = frozenset()
    values: Dict[str, Pattern[str]] = field(default_factory=dict)  # "-f v" or "-f=v"
    targets: FrozenSet[str] = frozenset()  # options whose value is scanned: scope-checked
    attached: Optional[Pattern[str]] = None  # whole-token forms such as -T4 or -p22,80
    words: Optional[Pattern[str]] = None  # bare words, e.g. "dir" for gobuster


def _flags(text: str) -> FrozenSet[str]:
    return frozenset(text.split())


_NUM = re.compile(r"\d{1,7}")
_TIME = re.compile(r"\d{1,6}(?:\.\d+)?(?:ms|s|m|h)?")
_CODES = re.compile(r"all|[\d,\-]+")
_NAMES = re.compile(r"[\w.,\-]+")
_HEADER = re.compile(r"[A-Za-z0-9\-]+:[\w .,\-/=+*]*")
_PORTS = re.compile(r"(?:[TUS]:)?[\d,\-TUS:]+")
# Wordlists: visible files under these roots only (no "..", no dotfiles such as ~/.ssh).
# The ffuf keyword must look like FUZZ, so it can never match part of a validated host.
_WORDLIST = re.compile(r"/(?:usr/share|opt|home/[\w\-]+)(?:/[\w\-+][\w.\-+]*)+(?::FUZ[A-Z0-9]*)?")
_TEMPLATES = re.compile(r"[a-z][\w\-]*(?:/[\w\-][\w.\-]*)*/?")
# NSE names and categories, minus the ones that reach other hosts or flood the target.
_NSE_ITEM = r"(?!(?:all|external|broadcast|dos|targets)(?:[,\-]|$))[a-z][a-z0-9\-]*(?:-\*)?"
_NSE = re.compile(rf"{_NSE_ITEM}(?:,{_NSE_ITEM})*")

ARG_POLICIES: Dict[str, ArgPolicy] = {
    "nmap": ArgPolicy(
        switches=_flags(
            "-A -F -O -Pn -PE -n -R -r -v -vv -vvv -d --open --reason --traceroute "
            "--version-light --version-all --osscan-guess --osscan-limit"
        ),
        values={
            "-p": _PORTS,
            "--script": _NSE,
            "--top-ports": _NUM,
            "--version-intensity": _NUM,
            "--max-retries": _NUM,
            "--min-rate": _NUM,
            "--max-rate": _NUM,
            "--min-parallelism": _NUM,
            "--max-parallelism": _NUM,
            "--host-timeout": _TIME,
            "--script-timeout": _TIME,
            "--scan-delay": _TIME,
        },
        attached=re.compile(r"-s[ACMNSTUVWFXnO]+|-T[0-5]|-p[\d,\-TUS:]+"),
    ),
    "nikto": ArgPolicy(
        switches=_flags("-ssl -nossl -no404 -nointeractive"),
        values={
            "-p": _PORTS,
            "-port": _PORTS,
            "-Tuning": re.compile(r"[0-9a-ex]+"),
            "-C": re.compile(r"all|none"),
            "-Display": re.compile(r"[1-4DEPSV]+"),
            "-ask": re.compile(r"no"),
            "-maxtime": _TIME,
            "-timeout": _NUM,
            "-vhost": _NAMES,
        },
        targets=_flags("-h -host"),
    ),
    "ffuf": ArgPolicy(
        switches=_flags("-ac -c -v -s -ic -recursion -sf -se -sa -noninteractive"),
        values={
            "-w": _WORDLIST,
            "-e": _NAMES,
            "-mc": _CODES,
            "-fc": _CODES,
            "-ms": _CODES,
            "-fs": _CODES,
            "-mw": _CODES,
            "-fw": _CODES,
            "-ml": _CODES,
            "-fl": _CODES,
            "-t": _NUM,
            "-rate": _NUM,
            "-timeout": _NUM,
            "-maxtime": _NUM,
            "-maxtime-job": _NUM,
            "-recursion-depth": _NUM,
            "-p": re.compile(r"[\d.\-]+"),
            "-X": re.compile(r"[A-Z]+"),
            "-H": _HEADER,
        },
        targets=_flags("-u"),
    ),
    "nuclei": ArgPolicy(
        switches=_flags("-silent -nc -duc -ni -stats -v -as -nh -or"),
        values={
            "-t": _TEMPLATES,
            "-templates": _TEMPLATES,
            "-tags": _NAMES,
            "-etags": _NAMES,
            "-id": _NAMES,
            "-eid": _NAMES,
            "-s": _NAMES,
            "-severity": _NAMES,
            "-es": _NAMES,
            "-c": _NUM,
            "-bs": _NUM,
            "-rl": _NUM,
            "-timeout": _NUM,
            "-retries": _NUM,
            "-H": _HEADER,
        },
        targets=_flags("-u -target"),
    ),
    "gobuster": ArgPolicy(
        switches=_flags(
            "-q -k -e -f -n -z --quiet --no-tls-validation --expanded --add-slash "
            "--no-status --no-progress --no-error --append-domain"
        ),
        values={
            "-w": _WORDLIST,
            "--wordlist": _WORDLIST,
            "-t": _NUM,
            "--threads": _NUM,
            "-x": _NAMES,
            "--extensions": _NAMES,
            "-s": _CODES,
            "--status-codes": _CODES,
            "-b": _CODES,
            "--status-codes-blacklist": _CODES,
            "--exclude-length": _CODES,
            "--timeout": _TIME,
            "--delay": _TIME,
            "-H": _HEADER,
            "--headers": _HEADER,
        },
        targets=_flags("-u --url -d --domain --do"),
        words=re.compile(r"dir|dns|vhost"),
    ),
    "whatweb": ArgPolicy(
        switches=_flags("-v -q --verbose --quiet --no-errors"),
        values={
            "-a": re.compile(r"[134]"),
            "--aggression": re.compile(r"[134]"),
            "-t": _NUM,
            "--max-threads": _NUM,
            "--max-redirects": _NUM,
            "--open-timeout": _NUM,
            "--read-timeout": _NUM,
            "--color": re.compile(r"never|always|auto"),
            "--follow-redirect": re.compile(r"never|same-site|same-domain"),
        },
    ),
    "dig": ArgPolicy(
        switches=_flags("-4"),
        values={"-t": re.compile(r"[A-Za-z]+"), "-p": _NUM},
        targets=_flags("-x"),
        # +trace and +nssearch are left out on purpose: they query public name servers.
        attached=re.compile(
            r"\+(?:no)?(?:short|all|answer|cmd|comments|question|stats|authority|additional"
            r"|multiline|recurse|tcp|ttlid)|\+(?:time|tries|retry)=\d{1,2}"
        ),
        words=re.compile(
            r"(?:A|AAAA|ANY|AXFR|CAA|CNAME|DNSKEY|DS|MX|NS|PTR|SOA|SRV|TXT)", re.IGNORECASE
        ),
    ),
    "whois": ArgPolicy(switches=_flags("-H")),
    "searchsploit": ArgPolicy(
        switches=_flags(
            "-c -e -i -j -o -s -t -v -w --case --exact --ignore-case --json --overflow "
            "--strict --title --verbose --www --id --disable-colour"
        ),
        values={"--cve": _NAMES, "--exclude": re.compile(r"[\w.\-/()]+")},
        words=re.compile(r"[\w.,:+/][\w.,:+/\-]*"),
    ),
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

    def _validate_target(self, tool_id: str, target: str) -> None:
        if FORBIDDEN_CHARS.search(target):
            raise ValueError(f"Güvensiz karakter engellendi: {target}")
        if tool_id == "searchsploit":  # a local search term, not a host
            if not target.strip() or target.strip().startswith("-"):
                raise ValueError("Geçersiz arama terimi.")
            return
        try:
            validate_lab_target(target, allow_network=tool_id == "nmap")
        except ScopeViolationError as exc:
            raise ValueError(str(exc)) from exc

    def _validate_args(self, tool_id: str, args: List[str]) -> None:
        policy = ARG_POLICIES[tool_id]
        pending = list(args)
        while pending:
            arg = pending.pop(0)
            if FORBIDDEN_CHARS.search(arg):
                raise ValueError(f"Güvensiz karakter engellendi: {arg}")
            if (
                arg in policy.switches
                or (policy.attached and policy.attached.fullmatch(arg))
                or (policy.words and policy.words.fullmatch(arg))
            ):
                continue
            if tool_id == "dig" and arg.startswith("@"):
                self._validate_target(tool_id, arg[1:])
                continue

            option, has_inline_value, value = arg.partition("=")
            if option not in policy.targets and option not in policy.values:
                raise ValueError(f"{tool_id} için izin verilmeyen parametre: {arg}")
            if not has_inline_value:
                if not pending:
                    raise ValueError(f"{option} parametresi bir değer bekliyor.")
                value = pending.pop(0)
            if option in policy.targets:
                self._validate_target(tool_id, value)
            elif FORBIDDEN_CHARS.search(value) or not policy.values[option].fullmatch(value):
                raise ValueError(f"{option} için izin verilmeyen değer: {value}")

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

        target = target.strip()
        args = extra_args or []
        try:
            self._validate_target(tool_id, target)
            self._validate_args(tool_id, args)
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