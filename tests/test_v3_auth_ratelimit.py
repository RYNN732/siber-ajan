"""Tests for V3 Phase 1: Optional PBKDF2/HS256 Authentication & Sliding-Window Rate Limiting."""

from __future__ import annotations

import sys
import time
from pathlib import Path

from fastapi.testclient import TestClient

# Ensure project root is on sys.path when invoked via bare `pytest`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.core.audit import AuditLogger
from src.core.auth import AuthManager, SESSION_COOKIE_NAME, hash_password, verify_password
from src.web.app import SECURITY_HEADERS, create_app


class TestAuthCoreModule:
    """Unit tests for PBKDF2-HMAC-SHA256 password hashing and HS256 token signing."""

    def test_pbkdf2_hash_and_constant_time_verify(self) -> None:
        hashed = hash_password("SiberAjan!2027", iterations=20_000)
        assert hashed.startswith("pbkdf2_sha256$20000$")
        assert "SiberAjan!2027" not in hashed

        assert verify_password("SiberAjan!2027", hashed) is True
        assert verify_password("WrongPassword", hashed) is False
        assert verify_password("", hashed) is False
        assert verify_password("SiberAjan!2027", "invalid$hash") is False

    def test_hs256_token_creation_verification_tampering_and_expiry(self) -> None:
        manager = AuthManager(
            enabled=True,
            username="secadmin",
            credential_hash=hash_password("UltraSafe#99", iterations=20_000),
            signing_key="unit-test-signing-key-value",
            token_ttl_seconds=120,
            load_env=False,
        )
        assert manager.authenticate("secadmin", "UltraSafe#99") is True
        assert manager.authenticate("secadmin", "wrong") is False
        assert manager.authenticate("otheruser", "UltraSafe#99") is False

        token = manager.create_token("secadmin")
        claims = manager.verify_token(token)
        assert claims is not None
        assert claims["sub"] == "secadmin"

        # Tampered token signature must be rejected
        tampered = token[:-4] + ("AAAA" if not token.endswith("AAAA") else "BBBB")
        assert manager.verify_token(tampered) is None

        # Expired token must be rejected
        short_token = manager.create_token("secadmin", ttl_seconds=1)
        time.sleep(1.1)
        assert manager.verify_token(short_token) is None


class TestWebAuthEnforcement:
    """Integration tests for AUTH_ENABLED=true / false, cookies, Bearer tokens, and AuditLogger."""

    def _create_protected_app(
        self,
        tmp_path: Path,
        *,
        auth_enabled: bool = True,
        rate_limit_enabled: bool = True,
        rate_limit_general: int = 120,
        rate_limit_heavy: int = 20,
    ):
        reports_dir = tmp_path / "reports"
        reports_dir.mkdir(parents=True, exist_ok=True)
        audit_db = tmp_path / "logs" / "audit.db"
        auth_mgr = AuthManager(
            enabled=auth_enabled,
            username="admin",
            credential_hash=hash_password("PanelPass!2027", iterations=20_000),
            signing_key="test-auth-signing-key-123456",
            token_ttl_seconds=600,
            load_env=False,
        )
        app = create_app(
            reports_dir=reports_dir,
            audit_db=audit_db,
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            auth_manager=auth_mgr,
            rate_limit_enabled=rate_limit_enabled,
            rate_limit_general=rate_limit_general,
            rate_limit_heavy=rate_limit_heavy,
        )
        return app, AuditLogger(db_path=audit_db)

    def test_auth_enabled_blocks_unauthenticated_api_and_logs_auth_failed(
        self, tmp_path: Path
    ) -> None:
        app, audit_logger = self._create_protected_app(tmp_path, auth_enabled=True)
        client = TestClient(app)

        # Dashboard HTML contains login modal and logout button
        home = client.get("/")
        assert home.status_code == 200
        assert "Yönetim Paneli Girişi" in home.text
        assert "Çıkış Yap" in home.text

        # /api/auth/status is public and reports unauthenticated
        status_res = client.get("/api/auth/status")
        assert status_res.status_code == 200
        assert status_res.json() == {
            "auth_enabled": True,
            "authenticated": False,
            "username": None,
        }

        # Protected API routes return 401 and record AUTH_FAILED in AuditLogger
        for protected_url in ("/api/status", "/api/reports", "/api/memory", "/api/audit"):
            unauth = client.get(protected_url)
            assert unauth.status_code == 401
            assert unauth.headers.get("www-authenticate") == "Bearer"
            for header, expected_val in SECURITY_HEADERS.items():
                assert unauth.headers.get(header) == expected_val

        failed_events = audit_logger.get_events(limit=20, status="AUTH_FAILED")
        assert len(failed_events) >= 4
        assert any(ev.target == "/api/status" for ev in failed_events)

    def test_wrong_password_returns_401_and_logs_auth_failed(self, tmp_path: Path) -> None:
        app, audit_logger = self._create_protected_app(tmp_path, auth_enabled=True)
        client = TestClient(app)

        res = client.post(
            "/api/auth/login",
            json={"username": "admin", "password": "IncorrectPassword!"},
        )
        assert res.status_code == 401
        assert SESSION_COOKIE_NAME not in res.cookies

        failed_events = audit_logger.get_events(limit=10, status="AUTH_FAILED")
        assert len(failed_events) == 1
        assert failed_events[0].action == "login"

    def test_valid_login_supports_httponly_cookie_bearer_token_and_logout(
        self, tmp_path: Path
    ) -> None:
        app, _ = self._create_protected_app(tmp_path, auth_enabled=True)
        client = TestClient(app)

        login_res = client.post(
            "/api/auth/login",
            json={"username": "admin", "password": "PanelPass!2027"},
        )
        assert login_res.status_code == 200
        body = login_res.json()
        assert body["authenticated"] is True
        assert body["username"] == "admin"
        access_token = body["access_token"]
        assert isinstance(access_token, str) and access_token.count(".") == 2

        # Verify HttpOnly + SameSite=strict cookie attributes
        set_cookie_header = login_res.headers.get("set-cookie", "").lower()
        assert SESSION_COOKIE_NAME in set_cookie_header
        assert "httponly" in set_cookie_header
        assert "samesite=strict" in set_cookie_header

        # 1. Authenticated via HttpOnly session cookie (stored in client jar)
        cookie_status = client.get("/api/status")
        assert cookie_status.status_code == 200
        assert cookie_status.json()["status"] == "ok"

        auth_status = client.get("/api/auth/status")
        assert auth_status.status_code == 200
        assert auth_status.json() == {
            "auth_enabled": True,
            "authenticated": True,
            "username": "admin",
        }

        # 2. Authenticated via Authorization: Bearer <token> on a fresh client without cookies
        bearer_client = TestClient(app)
        bearer_res = bearer_client.get(
            "/api/status",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        assert bearer_res.status_code == 200
        assert bearer_res.json()["status"] == "ok"

        # 3. Logout clears cookie and subsequent unauthenticated call returns 401
        logout_res = client.post("/api/auth/logout")
        assert logout_res.status_code == 200
        after_logout = client.get("/api/status")
        assert after_logout.status_code == 401

    def test_auth_disabled_allows_direct_access(self, tmp_path: Path) -> None:
        app, _ = self._create_protected_app(tmp_path, auth_enabled=False)
        client = TestClient(app)

        auth_res = client.get("/api/auth/status")
        assert auth_res.status_code == 200
        assert auth_res.json() == {
            "auth_enabled": False,
            "authenticated": True,
            "username": None,
        }

        api_res = client.get("/api/status")
        assert api_res.status_code == 200


class TestSlidingWindowRateLimiting:
    """Verify general and strict heavy-endpoint rate limits return 429 + Retry-After."""

    def test_general_api_rate_limit_triggers_429_with_retry_after(
        self, tmp_path: Path
    ) -> None:
        reports_dir = tmp_path / "reports"
        reports_dir.mkdir(parents=True, exist_ok=True)
        audit_db = tmp_path / "logs" / "audit.db"

        app = create_app(
            reports_dir=reports_dir,
            audit_db=audit_db,
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            auth_manager=AuthManager(enabled=False, load_env=False),
            rate_limit_enabled=True,
            rate_limit_general=3,
            rate_limit_heavy=2,
            rate_limit_window_seconds=60,
        )
        client = TestClient(app)

        for _ in range(3):
            ok_res = client.get("/api/status")
            assert ok_res.status_code == 200

        blocked = client.get("/api/status")
        assert blocked.status_code == 429
        retry_after = blocked.headers.get("retry-after")
        assert retry_after is not None and retry_after.isdigit() and int(retry_after) >= 1
        for header, expected_val in SECURITY_HEADERS.items():
            assert blocked.headers.get(header) == expected_val

        rl_events = AuditLogger(db_path=audit_db).get_events(limit=5, status="RATE_LIMITED")
        assert len(rl_events) == 1
        assert rl_events[0].target == "/api/status"

    def test_heavy_endpoint_has_stricter_limit_than_general_api(
        self, tmp_path: Path
    ) -> None:
        reports_dir = tmp_path / "reports"
        reports_dir.mkdir(parents=True, exist_ok=True)

        app = create_app(
            reports_dir=reports_dir,
            audit_db=tmp_path / "logs" / "audit.db",
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
            auth_manager=AuthManager(
                enabled=True,
                username="admin",
                credential_hash=hash_password("HeavyPass!2027", iterations=20_000),
                load_env=False,
            ),
            rate_limit_enabled=True,
            rate_limit_general=50,
            rate_limit_heavy=2,
            rate_limit_window_seconds=60,
        )
        client = TestClient(app)

        # First 2 login attempts reach auth logic (401 invalid credentials)
        for _ in range(2):
            res = client.post(
                "/api/auth/login",
                json={"username": "admin", "password": "wrong"},
            )
            assert res.status_code == 401

        # 3rd login attempt hits heavy rate limit (429 + Retry-After)
        limited = client.post(
            "/api/auth/login",
            json={"username": "admin", "password": "wrong"},
        )
        assert limited.status_code == 429
        assert int(limited.headers["retry-after"]) >= 1

        # General bucket (/api/auth/status) is still unaffected
        still_ok = client.get("/api/auth/status")
        assert still_ok.status_code == 200
