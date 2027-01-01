"""Tests for one-click headless VirtualBox Kali VM start/stop/status endpoints and UI controls."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

# Ensure project root is on sys.path when invoked via bare `pytest`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.core.audit import AuditLogger
from src.core.auth import AuthManager, hash_password
from src.web.app import create_app


class TestKaliVirtualBoxControl:
    """Verify /api/lab/kali/status, /start (headless), /stop (acpipowerbutton), RBAC & UI markers."""

    def test_status_start_headless_and_stop_acpipowerbutton_with_mocked_subprocess(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake_vbox = tmp_path / "VBoxManage.exe"
        fake_vbox.write_text("stub", encoding="utf-8")
        vm_name = "kali-linux-2025.4-virtualbox-amd64"

        monkeypatch.setenv("KALI_VM_NAME", vm_name)
        monkeypatch.setenv("VBOXMANAGE_PATH", str(fake_vbox))

        state = {"running": False, "zap_up": False}
        recorded_cmds: list[list[str]] = []

        def _fake_subprocess_run(cmd: list[str], **kwargs: Any) -> Any:
            assert kwargs.get("shell") is False
            recorded_cmds.append(list(cmd))
            if cmd[1:3] == ["list", "runningvms"]:
                out = f'"{vm_name}" {{11111111-2222-3333-4444-555555555555}}\n' if state["running"] else ""
                return SimpleNamespace(returncode=0, stdout=out, stderr="")
            if cmd[1:4] == ["startvm", vm_name, "--type"] and cmd[4] == "headless":
                state["running"] = True
                return SimpleNamespace(returncode=0, stdout="VM successfully started.", stderr="")
            if cmd[1:4] == ["controlvm", vm_name, "acpipowerbutton"]:
                state["running"] = False
                return SimpleNamespace(returncode=0, stdout="", stderr="")
            raise AssertionError(f"Unexpected VBoxManage command: {cmd}")

        def _fake_zap_get(_url: str, **kwargs: Any) -> Any:
            assert kwargs.get("timeout") == 2.0
            if state["zap_up"]:
                return SimpleNamespace(status_code=200)
            raise httpx.ConnectError("ZAP offline")

        monkeypatch.setattr(subprocess, "run", _fake_subprocess_run)
        monkeypatch.setattr(httpx, "get", _fake_zap_get)

        audit_db = tmp_path / "logs" / "audit.db"
        app = create_app(
            reports_dir=tmp_path / "reports",
            audit_db=audit_db,
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            rate_limit_enabled=False,
        )
        client = TestClient(app)

        # 1. Initially stopped & ZAP down
        st0 = client.get("/api/lab/kali/status")
        assert st0.status_code == 200
        assert st0.json()["vm_running"] is False
        assert st0.json()["zap_ready"] is False
        assert st0.json()["status_label"] == "Kapalı"

        # 2. Start headless
        start1 = client.post("/api/lab/kali/start")
        assert start1.status_code == 200
        assert start1.json()["status"] == "started"
        assert start1.json()["vm_running"] is True
        assert [str(fake_vbox), "startvm", vm_name, "--type", "headless"] in recorded_cmds

        # 3. Calling start again when running returns "Kali zaten çalışıyor"
        start2 = client.post("/api/lab/kali/start")
        assert start2.status_code == 200
        assert start2.json()["status"] == "already_running"
        assert start2.json()["message"] == "Kali zaten çalışıyor"

        # 4. Status reflects ZAP Hazır once ZAP responds 200
        state["zap_up"] = True
        st1 = client.get("/api/lab/kali/status")
        assert st1.status_code == 200
        assert st1.json()["vm_running"] is True
        assert st1.json()["zap_ready"] is True
        assert st1.json()["status_label"] == "ZAP Hazır"

        # 5. Stop sends acpipowerbutton
        stop1 = client.post("/api/lab/kali/stop")
        assert stop1.status_code == 200
        assert stop1.json()["status"] == "stopping"
        assert [str(fake_vbox), "controlvm", vm_name, "acpipowerbutton"] in recorded_cmds

        # 6. Audit logs captured both start and stop
        events = AuditLogger(db_path=audit_db).get_events(limit=10)
        actions = {e.action for e in events}
        assert {"kali_vm_start", "kali_vm_stop"}.issubset(actions)

    def test_missing_vboxmanage_returns_400_and_ui_plus_rbac(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("VBOXMANAGE_PATH", str(tmp_path / "MissingVBoxManage.exe"))
        monkeypatch.setenv("KALI_VM_NAME", "kali-linux-2025.4-virtualbox-amd64")

        auth_mgr = AuthManager(
            enabled=True,
            username="admin",
            credential_hash=hash_password("AdminPass!2027", iterations=20_000),
            users=[
                {
                    "username": "viewer_u",
                    "password_hash": hash_password("ViewerPass!2027", iterations=20_000),
                    "role": "viewer",
                }
            ],
            signing_key="kali-vm-rbac-key",
            load_env=False,
        )
        app = create_app(
            reports_dir=tmp_path / "reports",
            audit_db=tmp_path / "logs" / "audit.db",
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            auth_manager=auth_mgr,
            rate_limit_enabled=False,
        )

        # Viewer can read status (200) but cannot start/stop (403)
        viewer = TestClient(app)
        assert (
            viewer.post(
                "/api/auth/login",
                json={"username": "viewer_u", "password": "ViewerPass!2027"},
            ).status_code
            == 200
        )
        assert viewer.get("/api/lab/kali/status").status_code == 200
        assert viewer.post("/api/lab/kali/start").status_code == 403
        assert viewer.post("/api/lab/kali/stop").status_code == 403

        # Admin gets 400 with clean Turkish message when VBoxManage.exe is missing
        admin = TestClient(app)
        assert (
            admin.post(
                "/api/auth/login",
                json={"username": "admin", "password": "AdminPass!2027"},
            ).status_code
            == 200
        )
        miss_res = admin.post("/api/lab/kali/start")
        assert miss_res.status_code == 400
        assert "VBoxManage.exe bulunamadı" in miss_res.json()["detail"]

        # Dashboard index.html & /api/kali/ui contain the required Kali VM control IDs
        for html in (admin.get("/").text, admin.get("/api/kali/ui").text):
            for marker in (
                'id="kaliVmStatusBadge"',
                'id="startKaliVmBtn"',
                'id="stopKaliVmBtn"',
                "Kali Başlat (Arka Plan)",
                "Kali Kapat",
                "/api/lab/kali/status",
                "/api/lab/kali/start",
                "/api/lab/kali/stop",
            ):
                assert marker in html, f"Missing Kali VM UI marker: {marker}"
