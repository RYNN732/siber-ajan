"""Regression tests: Kali scope enforcement, honest results for scans that did not run, and packaging."""

from __future__ import annotations

import ast
import re
import sys
from importlib.metadata import packages_distributions
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient

# Ensure project root is on sys.path when invoked via bare `pytest`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import kali_bridge
from src.agents.verification_agent import VerificationAgent
from src.core.audit import AuditLogger
from src.core.auth import AuthManager
from src.core.llm_client import OmniRouteClient
from src.core.policy import PolicyGate
from src.core.scope import ScopeViolationError, validate_lab_target
from src.web import kali_orchestrator
from src.web.app import create_app

LAB_SCOPE = "10.0.2.0/24,juice.lab"


@pytest.fixture(autouse=True)
def _lab_scope(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ALLOWED_TARGETS", LAB_SCOPE)


@pytest.fixture
def sent_commands(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Replace SSH with a recorder: nothing leaves the machine."""
    commands: list[str] = []

    class _FakeSSHClient:
        def set_missing_host_key_policy(self, _policy: Any) -> None: ...

        def connect(self, **_kwargs: Any) -> None: ...

        def close(self) -> None: ...

        def exec_command(self, command: str, timeout: int | None = None) -> tuple[Any, Any, Any]:
            commands.append(command)
            stream = SimpleNamespace(
                read=lambda: b"done", channel=SimpleNamespace(recv_exit_status=lambda: 0)
            )
            return None, stream, stream

    monkeypatch.setattr(kali_bridge.paramiko, "SSHClient", _FakeSSHClient)
    return commands


def _make_client(tmp_path: Path) -> TestClient:
    audit_db = tmp_path / "logs" / "audit.db"
    llm = OmniRouteClient(
        strong_model="mock-strong",
        fast_model="mock-fast",
        fallback_models=[],
        audit_logger=AuditLogger(db_path=audit_db),
    )
    reply = SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content="Özet."))],
        usage=SimpleNamespace(prompt_tokens=1, completion_tokens=1, total_tokens=2),
    )
    llm.client = SimpleNamespace(
        chat=SimpleNamespace(completions=SimpleNamespace(create=lambda **_kw: reply)),
        models=SimpleNamespace(list=lambda **_kw: SimpleNamespace(data=[])),
    )
    return TestClient(
        create_app(
            reports_dir=tmp_path / "reports",
            audit_db=audit_db,
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            llm_client=llm,
            auth_manager=AuthManager(enabled=False, load_env=False),
            rate_limit_enabled=False,
        )
    )


class TestLabTargetScope:
    @pytest.mark.parametrize(
        "target",
        ["127.0.0.1", "localhost", "http://127.0.0.1:8888/a?b=1", "10.0.2.20", "http://juice.lab:3000"],
    )
    def test_accepts_kali_loopback_and_listed_lab_targets(self, target: str) -> None:
        assert validate_lab_target(target).host in {"127.0.0.1", "localhost", "10.0.2.20", "juice.lab"}

    @pytest.mark.parametrize(
        "target",
        [
            "",
            "8.8.8.8",
            "example.com",
            "169.254.169.254",
            "0.0.0.0",
            "192.168.1.1",  # private, but not in ALLOWED_TARGETS
            "other.lab",
            "http://127.0.0.1:80@example.com/",
            "http://example.com\\@127.0.0.1/",
            "http://127.0.0.1/;id",
            "http://127.0.0.1/$(id)",
            "http://127.0.0.1:99999/",
            "file:///etc/passwd",
            "-iLhosts.lab",
            "10.0.2.0/8",
        ],
    )
    def test_rejects_everything_else(self, target: str) -> None:
        with pytest.raises(ScopeViolationError):
            validate_lab_target(target, allow_network=True)
        with pytest.raises(ValueError):
            kali_orchestrator.validate_lab_target(target)

    def test_network_must_fit_inside_allowed_targets(self) -> None:
        assert validate_lab_target("10.0.2.0/25", allow_network=True).host == "10.0.2.0/25"
        with pytest.raises(ScopeViolationError):
            validate_lab_target("10.0.0.0/16", allow_network=True)


class TestKaliBridgeArguments:
    def test_every_tool_has_an_argument_policy(self) -> None:
        assert set(kali_bridge.ARG_POLICIES) == set(kali_bridge.ALLOWED_TOOLS)

    @pytest.mark.parametrize(
        ("tool", "target", "args"),
        [
            ("nmap", "127.0.0.1", "8.8.8.8"),
            ("nmap", "127.0.0.1", "-iL /home/kali/hosts"),
            ("nmap", "127.0.0.1", "-iR 10"),
            ("nmap", "127.0.0.1", "-oN /home/kali/.bashrc"),
            ("nmap", "127.0.0.1", "--script /tmp/x.nse"),
            ("nmap", "127.0.0.1", "--script=default,external"),
            ("nmap", "127.0.0.1", "--script broadcast-*"),
            ("nmap", "127.0.0.1", "--proxies http://example.com"),
            ("nmap", "127.0.0.1", "-p"),
            ("whatweb", "127.0.0.1", "http://example.com"),
            ("whatweb", "127.0.0.1", "-i /etc/passwd"),
            ("whatweb", "10.0.2.0/24", ""),  # whatweb would expand the range itself
            ("nikto", "127.0.0.1", "-h example.com"),
            ("nikto", "127.0.0.1", "-useproxy http://example.com"),
            ("nuclei", "127.0.0.1", "-u http://example.com"),
            ("nuclei", "127.0.0.1", "-l /home/kali/hosts"),
            ("nuclei", "127.0.0.1", "-t ../../tmp/x.yaml"),
            ("ffuf", "127.0.0.1", "-input-cmd id"),
            ("ffuf", "127.0.0.1", "-x http://example.com"),
            ("ffuf", "127.0.0.1", "-u=http://example.com/FUZZ"),
            ("ffuf", "127.0.0.1", "-w /home/kali/.ssh/id_rsa"),
            ("ffuf", "127.0.0.1", "-w /usr/share/../../etc/shadow"),
            ("ffuf", "127.0.0.1", "-w /usr/share/wordlists/a.txt:LOCALHOST"),
            ("gobuster", "127.0.0.1", "dir -u http://example.com"),
            ("dig", "127.0.0.1", "@8.8.8.8"),
            ("dig", "127.0.0.1", "+trace"),
            ("dig", "127.0.0.1", "-f /etc/passwd"),
            ("whois", "127.0.0.1", "-h example.com"),
            ("searchsploit", "-u", ""),
            ("searchsploit", "apache", "-m 1234"),
        ],
    )
    def test_out_of_scope_or_unsafe_arguments_never_reach_kali(
        self, sent_commands: list[str], tool: str, target: str, args: str
    ) -> None:
        result = kali_bridge.KaliBridge().run_tool(tool, target, args.split(), user_approved=True)
        assert result.status == "blocked"
        assert result.message
        assert sent_commands == []

    @pytest.mark.parametrize(
        ("tool", "target", "args"),
        [
            ("nmap", "127.0.0.1", "-sV -p 22,80"),
            ("nmap", "10.0.2.0/24", "-sn -T4"),
            ("nmap", "10.0.2.20", "-sSV -p- -Pn --open --script=default,http-* --min-rate 1000"),
            ("nikto", "10.0.2.20", "-h http://10.0.2.20:3000 -Tuning 123"),
            (
                "ffuf",
                "10.0.2.20",
                "-w /usr/share/wordlists/dirb/common.txt:FUZZ -u http://10.0.2.20/FUZZ -mc 200,301",
            ),
            ("nuclei", "10.0.2.20", "-u http://10.0.2.20 -t http/technologies/ -severity high"),
            ("gobuster", "10.0.2.20", "dir -u http://10.0.2.20 -w /usr/share/wordlists/dirb/common.txt"),
            ("whatweb", "http://10.0.2.20:8080", "-a 3 --color=never"),
            ("dig", "juice.lab", "@10.0.2.20 MX +short"),
            ("searchsploit", "apache 2.4", "-t --json"),
        ],
    )
    def test_ordinary_lab_usage_still_works(
        self, sent_commands: list[str], tool: str, target: str, args: str
    ) -> None:
        result = kali_bridge.KaliBridge().run_tool(tool, target, args.split(), user_approved=True)
        assert result.status == "completed", result.message
        assert len(sent_commands) == 1

    def test_active_tools_still_need_approval_and_all_runs_are_audited(
        self, sent_commands: list[str], tmp_path: Path
    ) -> None:
        client = _make_client(tmp_path)
        for target, approved in (("127.0.0.1", False), ("127.0.0.1", True), ("8.8.8.8", True)):
            payload = {"tool_id": "nmap", "target": target, "user_approved": approved}
            assert client.post("/api/kali/run", json=payload).status_code == 200

        assert sent_commands == ["nmap 127.0.0.1"]
        events = AuditLogger(db_path=tmp_path / "logs" / "audit.db").get_events(limit=20)
        logged = [(e.status, e.target) for e in events if e.action == "kali_tool_run"]
        assert sorted(logged) == [
            ("APPROVAL_REQUIRED", "127.0.0.1"),
            ("BLOCKED", "8.8.8.8"),
            ("COMPLETED", "127.0.0.1"),
        ]


_FAILED = {"ok": False, "stdout": "", "stderr": "ssh: connection refused", "returncode": 255}
_EMPTY_OK = {"ok": True, "stdout": "", "stderr": "", "returncode": 0}


def _scan_result(target: str, **layers: dict[str, Any]) -> dict[str, Any]:
    return {
        "target": target,
        "host": "127.0.0.1",
        "profile": "fast",
        "layers": {
            "layer_1_nmap": dict(_FAILED),
            "layer_2_whatweb": dict(_FAILED),
            "layer_3_nuclei": {**_FAILED, "findings": []},
            "layer_4_zap": {"ok": False, "error": "ZAP offline", "alerts": []},
            **layers,
        },
    }


class TestFullScanDoesNotReportFalsePass:
    TARGET = "http://127.0.0.1:8000"

    def _scan(
        self, client: TestClient, monkeypatch: pytest.MonkeyPatch, result: dict[str, Any]
    ) -> Any:
        monkeypatch.setattr(kali_orchestrator, "run_4_layer_scan", lambda *_a, **_kw: result)
        return client.post("/api/lab/kali/full-scan", json={"target": result["target"]})

    def test_scan_where_nothing_ran_is_an_error_without_a_report(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        res = self._scan(_make_client(tmp_path), monkeypatch, _scan_result(self.TARGET))
        assert res.status_code == 502
        assert "connection refused" in res.json()["detail"]
        assert list(tmp_path.glob("reports/*")) == []

        events = AuditLogger(db_path=tmp_path / "logs" / "audit.db").get_events(limit=20)
        assert [e.status for e in events if e.action == "kali_full_scan"] == ["FAILED"]

    def test_partial_scan_is_incomplete_in_response_report_and_re_evaluation(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        client = _make_client(tmp_path)
        whatweb = {**_EMPTY_OK, "stdout": f"{self.TARGET} [200 OK] Uvicorn"}
        body = self._scan(
            client, monkeypatch, _scan_result(self.TARGET, layer_2_whatweb=whatweb)
        ).json()

        assert body["status"] == "PARTIAL"
        assert body["quality_gate"]["status"] == "INCOMPLETE"
        assert len(body["coverage_gaps"]) == 3

        report = (tmp_path / "reports" / body["report_filename"]).read_text(encoding="utf-8")
        assert "**INCOMPLETE**" in report and "**PASS**" not in report
        assert all(gap in report for gap in body["coverage_gaps"])

        reloaded = client.get(f"/api/policy/evaluate/{body['report_filename']}").json()
        assert reloaded["status"] == "INCOMPLETE"
        assert reloaded["coverage_gaps"] == body["coverage_gaps"]

    def test_critical_finding_survives_a_target_path_that_looks_like_test_code(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        target = f"{self.TARGET}/examples/"
        nuclei = {**_EMPTY_OK, "findings": [f"[CVE-2099-0001] [http] [critical] {target}"]}
        body = self._scan(
            _make_client(tmp_path), monkeypatch, _scan_result(target, layer_3_nuclei=nuclei)
        ).json()
        assert body["risk_distribution"]["high"] == 1
        assert body["false_positives_filtered"] == 0
        assert body["quality_gate"]["status"] == "FAIL"

    def test_unreachable_target_fails_the_layer_even_when_the_tool_exits_zero(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        down = {**_EMPTY_OK, "stdout": "Nmap done: 1 IP address (0 hosts up) scanned in 3.1 seconds"}
        monkeypatch.setattr(kali_orchestrator, "_run_kali_ssh", lambda *_a, **_kw: dict(down))
        assert kali_orchestrator.run_nmap_layer("10.0.2.20")["ok"] is False

        monkeypatch.setattr(kali_orchestrator, "_run_kali_ssh", lambda *_a, **_kw: dict(_EMPTY_OK))
        assert kali_orchestrator.run_whatweb_layer("http://10.0.2.20")["ok"] is False
        assert kali_orchestrator.run_nuclei_layer("http://10.0.2.20")["ok"] is True

    def test_gate_without_gaps_is_unchanged(self) -> None:
        gate = PolicyGate(load_env=False)
        high = [{"rule_id": "X", "severity": "high"}]
        assert gate.evaluate_findings([])["status"] == "PASS"
        assert gate.evaluate_findings([], coverage_gaps=["Nmap"])["status"] == "INCOMPLETE"
        assert gate.evaluate_findings(high, coverage_gaps=["Nmap"])["status"] == "FAIL"

    def test_source_code_findings_in_test_folders_are_still_filtered(self, tmp_path: Path) -> None:
        verifier = VerificationAgent(
            llm_client=None, audit_logger=AuditLogger(db_path=tmp_path / "a.db"), use_llm=False
        )
        finding = {"rule_id": "PY-EVAL", "severity": "high", "file": "tests/test_x.py", "line": 1}
        result = verifier.execute({"target": "src", "findings": [finding]})
        assert result.findings[0]["verified"] is False


class TestPackagingMatchesImports:
    """CI and the Docker image once broke because local imports worked only on the dev machine."""

    SOURCES = [*PROJECT_ROOT.glob("*.py"), *(PROJECT_ROOT / "src").rglob("*.py")]

    def _imported_top_level_modules(self) -> set[str]:
        modules: set[str] = set()
        for path in self.SOURCES:
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8-sig"))):
                if isinstance(node, ast.Import):
                    modules.update(alias.name.split(".")[0] for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                    modules.add(node.module.split(".")[0])
        return modules

    def test_third_party_imports_are_declared_in_requirements(self) -> None:
        def normalize(name: str) -> str:
            return re.sub(r"[-_.]+", "-", name).lower()

        declared = {
            normalize(re.split(r"[=<>!~\[; ]", line, maxsplit=1)[0])
            for line in (PROJECT_ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.startswith("#")
        }
        installed = packages_distributions()
        undeclared = {
            module
            for module in self._imported_top_level_modules() - set(sys.stdlib_module_names)
            if module in installed and not declared & {normalize(d) for d in installed[module]}
        }
        assert undeclared == set()

    def test_docker_image_contains_the_root_modules_the_app_imports(self) -> None:
        dockerfile = (PROJECT_ROOT / "Dockerfile").read_text(encoding="utf-8")
        copied = " ".join(line for line in dockerfile.splitlines() if line.startswith("COPY"))
        root_modules = {path.stem for path in PROJECT_ROOT.glob("*.py")}
        for module in root_modules & self._imported_top_level_modules():
            assert f"{module}.py" in copied, f"{module}.py is imported but not copied into the image"
