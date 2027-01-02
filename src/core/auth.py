"""Optional local authentication, RBAC (admin/analyst/viewer), and X-API-Key verification.

Zero external dependencies beyond Python's standard library (`hashlib`, `hmac`, `secrets`).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from typing import Any

from dotenv import load_dotenv

SESSION_COOKIE_NAME = "siber_ajan_session"
API_KEY_HEADER_NAME = "X-API-Key"
PBKDF2_PREFIX = "pbkdf2_sha256"
DEFAULT_PBKDF2_ITERATIONS = 200_000
DEFAULT_TOKEN_TTL_SECONDS = 3600

VALID_ROLES: frozenset[str] = frozenset({"admin", "analyst", "viewer"})


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode((segment + padding).encode("ascii"))


def _parse_bool_env(raw: str | None, default: bool = False) -> bool:
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _normalize_role(raw_role: Any, default: str = "viewer") -> str:
    role = str(raw_role or default).strip().lower()
    return role if role in VALID_ROLES else default


def hash_password(
    plain_value: str,
    *,
    salt: bytes | None = None,
    iterations: int = DEFAULT_PBKDF2_ITERATIONS,
) -> str:
    """Hash a credential string using PBKDF2-HMAC-SHA256 with a random salt."""
    if not plain_value:
        raise ValueError("Credential must not be empty.")
    salt_bytes = salt if salt is not None else secrets.token_bytes(16)
    derived = hashlib.pbkdf2_hmac(
        "sha256",
        plain_value.encode("utf-8"),
        salt_bytes,
        iterations,
    )
    return f"{PBKDF2_PREFIX}${iterations}${_b64url_encode(salt_bytes)}${_b64url_encode(derived)}"


def verify_password(plain_value: str, stored_hash: str) -> bool:
    """Verify a plaintext credential against a PBKDF2-HMAC-SHA256 hash in constant time."""
    if not plain_value or not stored_hash:
        return False

    parts = stored_hash.split("$")
    if len(parts) != 4 or parts[0] != PBKDF2_PREFIX:
        return False

    _, iter_str, salt_b64, digest_b64 = parts
    if not iter_str.isdigit():
        return False

    iterations = int(iter_str)
    if iterations < 10_000:
        return False

    try:
        salt_bytes = _b64url_decode(salt_b64)
        expected_digest = _b64url_decode(digest_b64)
    except Exception:
        return False

    actual_digest = hashlib.pbkdf2_hmac(
        "sha256",
        plain_value.encode("utf-8"),
        salt_bytes,
        iterations,
    )
    return hmac.compare_digest(actual_digest, expected_digest)


def is_role_authorized(role: str, method: str, path: str) -> bool:
    """Evaluate RBAC policy matrix for admin, analyst, and viewer roles."""
    norm_role = _normalize_role(role, default="viewer")
    norm_method = method.strip().upper()
    norm_path = path.strip()

    if norm_role == "admin":
        return True

    # Public auth & health routes
    if norm_path in {"/api/health", "/api/auth/status", "/api/auth/login", "/api/auth/logout"}:
        return True

    # Viewer: read-only access to reports, diff, memory, audit, jobs, schedules, policy, suppressions, analytics, progress status
    viewer_allowed = norm_method == "GET" and (
        norm_path == "/api/status"
        or norm_path == "/api/agents"
        or norm_path == "/api/defense-tools"
        or norm_path == "/api/openrouter/free-models"
        or norm_path == "/api/groq/models"
        or norm_path == "/api/lab/kali/status"
        or norm_path == "/api/knowledge"
        or norm_path.startswith("/api/knowledge/")
        or norm_path == "/api/engagements"
        or norm_path.startswith("/api/engagements/")
        or norm_path == "/api/reports"
        or norm_path.startswith("/api/reports/")
        or norm_path == "/api/memory"
        or norm_path.startswith("/api/memory/")
        or norm_path == "/api/audit"
        or norm_path.startswith("/api/audit/")
        or norm_path == "/api/jobs"
        or norm_path.startswith("/api/jobs/")
        or norm_path.startswith("/api/analyze/status/")
        or norm_path.startswith("/api/analyze/stream/")
        or norm_path == "/api/schedules"
        or norm_path.startswith("/api/schedules/")
        or norm_path == "/api/analytics/summary"
        or norm_path == "/api/suppressions"
        or norm_path.startswith("/api/policy/evaluate/")
    )
    if viewer_allowed:
        return True

    # All authenticated roles (viewer / analyst / admin) may export formatted reports or run passive CVE enrichment
    if norm_method == "POST" and norm_path in {"/api/reports/export", "/api/cve/enrich"}:
        return True

    if norm_role == "viewer":
        return False

    # Analyst: viewer permissions + running analyses, async jobs, schedule trigger, import, and chat
    if norm_role == "analyst":
        if norm_method == "POST" and (
            norm_path
            in {
                "/api/run",
                "/api/jobs/run",
                "/api/analyze",
                "/api/analyze/start",
                "/api/reports/import",
                "/api/reports/import/start",
                "/api/attachments/parse",
                "/api/agents/orchestrate",
                "/api/defense-tools/run",
                "/api/knowledge",
                "/api/engagements",
                "/api/chat",
                "/api/chat/free",
                "/api/chat/image",
                "/api/lab/kali/start",
                "/api/lab/kali/stop",
                "/api/lab/kali/full-scan",
            }
            or (
                norm_path.startswith("/api/engagements/")
                and norm_path.endswith("/evidences")
            )
            or (
                norm_path.startswith("/api/schedules/")
                and norm_path.endswith("/trigger")
            )
        ):
            return True
        if norm_method == "PUT" and norm_path.startswith("/api/knowledge/"):
            return True
        if norm_method == "GET" and norm_path.startswith("/api/chat"):
            return True
        if norm_method == "DELETE" and (
            norm_path == "/api/chat/history"
            or norm_path.startswith("/api/knowledge/")
            or norm_path.startswith("/api/engagements/")
        ):
            return True
        return False

    return False


class AuthManager:
    """Manages optional auth, RBAC users, X-API-Key verification, and HS256 session tokens."""

    def __init__(
        self,
        *,
        enabled: bool | None = None,
        username: str | None = None,
        credential: str | None = None,
        credential_hash: str | None = None,
        users: list[dict[str, Any]] | None = None,
        api_keys: dict[str, str] | list[str] | None = None,
        signing_key: str | None = None,
        token_ttl_seconds: int | None = None,
        load_env: bool = True,
    ) -> None:
        if load_env:
            load_dotenv()

        self.enabled: bool = (
            enabled
            if enabled is not None
            else _parse_bool_env(os.getenv("AUTH_ENABLED"), default=False)
        )
        self.username: str = (
            username if username is not None else (os.getenv("AUTH_USERNAME") or "admin")
        ).strip()

        raw_ttl = os.getenv("AUTH_TOKEN_TTL_SECONDS", "").strip()
        if token_ttl_seconds is not None:
            self.token_ttl_seconds = max(60, int(token_ttl_seconds))
        elif raw_ttl.isdigit():
            self.token_ttl_seconds = max(60, int(raw_ttl))
        else:
            self.token_ttl_seconds = DEFAULT_TOKEN_TTL_SECONDS

        resolved_key = (
            signing_key if signing_key is not None else os.getenv("AUTH_SECRET_KEY", "")
        ).strip()
        self._signing_key: bytes = (
            resolved_key.encode("utf-8")
            if resolved_key
            else secrets.token_bytes(32)
        )

        # Users directory: username -> {"hash": pbkdf2_hash, "role": "admin"|"analyst"|"viewer"}
        self._users: dict[str, dict[str, str]] = {}
        self._load_default_admin(credential=credential, credential_hash=credential_hash)
        self._load_users_config(users=users, load_env=load_env)

        # Keep backward-compatible attribute pointing to primary user hash if present
        primary = self._users.get(self.username)
        self._stored_hash: str | None = primary["hash"] if primary else None

        # API keys store: list of (key_bytes, role) for constant-time X-API-Key checks
        self._api_keys: list[tuple[bytes, str]] = []
        self._load_api_keys(api_keys=api_keys, load_env=load_env)

    def _register_user(
        self,
        user_name: str,
        *,
        plain_cred: str = "",
        hashed_cred: str = "",
        role: str = "viewer",
    ) -> None:
        clean_user = user_name.strip()
        if not clean_user:
            return
        norm_role = _normalize_role(role, default="viewer")

        if hashed_cred.strip().startswith(f"{PBKDF2_PREFIX}$"):
            digest = hashed_cred.strip()
        elif plain_cred.startswith(f"{PBKDF2_PREFIX}$"):
            digest = plain_cred
        elif plain_cred:
            digest = hash_password(plain_cred)
        else:
            return

        self._users[clean_user] = {"hash": digest, "role": norm_role}

    def _load_default_admin(
        self,
        *,
        credential: str | None,
        credential_hash: str | None,
    ) -> None:
        resolved_hash = (
            credential_hash
            if credential_hash is not None
            else os.getenv("AUTH_PASSWORD_HASH", "")
        ).strip()
        resolved_cred = (
            credential
            if credential is not None
            else os.getenv("AUTH_PASSWORD", "")
        )
        self._register_user(
            self.username,
            plain_cred=resolved_cred,
            hashed_cred=resolved_hash,
            role="admin",
        )

    def _load_users_config(
        self,
        *,
        users: list[dict[str, Any]] | None,
        load_env: bool,
    ) -> None:
        source_entries: list[dict[str, Any]] = []
        if users is not None:
            source_entries = list(users)
        elif load_env:
            raw_json = os.getenv("AUTH_USERS_JSON", "").strip()
            if raw_json:
                try:
                    parsed = json.loads(raw_json)
                    if isinstance(parsed, list):
                        source_entries = [item for item in parsed if isinstance(item, dict)]
                    elif isinstance(parsed, dict):
                        for uname, cfg in parsed.items():
                            if isinstance(cfg, dict):
                                source_entries.append({"username": uname, **cfg})
                except json.JSONDecodeError:
                    pass

        for entry in source_entries:
            uname = str(entry.get("username") or "").strip()
            plain_val = str(entry.get("password") or entry.get("credential") or "")
            hash_val = str(entry.get("password_hash") or entry.get("credential_hash") or "")
            role_val = str(entry.get("role") or "viewer")
            self._register_user(
                uname,
                plain_cred=plain_val,
                hashed_cred=hash_val,
                role=role_val,
            )

    def _load_api_keys(
        self,
        *,
        api_keys: dict[str, str] | list[str] | None,
        load_env: bool,
    ) -> None:
        if api_keys is not None:
            if isinstance(api_keys, dict):
                for raw_key, role in api_keys.items():
                    if raw_key.strip():
                        self._api_keys.append(
                            (raw_key.strip().encode("utf-8"), _normalize_role(role, default="analyst"))
                        )
            elif isinstance(api_keys, list):
                for item in api_keys:
                    self._parse_api_key_token(str(item))
            return

        if not load_env:
            return

        raw_env = os.getenv("AUTH_API_KEYS", "").strip()
        if not raw_env:
            return

        if raw_env.startswith("{"):
            try:
                parsed = json.loads(raw_env)
                if isinstance(parsed, dict):
                    for k, v in parsed.items():
                        if str(k).strip():
                            self._api_keys.append(
                                (str(k).strip().encode("utf-8"), _normalize_role(v, default="analyst"))
                            )
                    return
            except json.JSONDecodeError:
                pass

        for chunk in raw_env.split(","):
            self._parse_api_key_token(chunk)

    def _parse_api_key_token(self, token: str) -> None:
        cleaned = token.strip()
        if not cleaned:
            return
        if ":" in cleaned:
            maybe_role, maybe_key = cleaned.split(":", 1)
            if maybe_role.strip().lower() in VALID_ROLES and maybe_key.strip():
                self._api_keys.append(
                    (maybe_key.strip().encode("utf-8"), maybe_role.strip().lower())
                )
                return
        # Bare API key defaults to analyst role unless role prefix is given
        self._api_keys.append((cleaned.encode("utf-8"), "analyst"))

    def get_user_role(self, username: str) -> str:
        user_rec = self._users.get(username.strip())
        return user_rec["role"] if user_rec else "viewer"

    def authenticate_user(self, candidate_user: str, candidate_cred: str) -> dict[str, str] | None:
        """Validate credentials across configured users in constant time and return user+role."""
        if not candidate_user or not candidate_cred or not self._users:
            return None

        cand_bytes = candidate_user.strip().encode("utf-8")
        matched_user: str | None = None
        matched_rec: dict[str, str] | None = None

        for uname, rec in self._users.items():
            if hmac.compare_digest(cand_bytes, uname.encode("utf-8")):
                matched_user = uname
                matched_rec = rec

        if matched_user is None or matched_rec is None:
            return None

        if not verify_password(candidate_cred, matched_rec["hash"]):
            return None

        return {"username": matched_user, "role": matched_rec["role"]}

    def authenticate(self, candidate_user: str, candidate_cred: str) -> bool:
        """Backward-compatible boolean credential validation."""
        return self.authenticate_user(candidate_user, candidate_cred) is not None

    def verify_api_key(self, candidate_key: str | None) -> dict[str, str] | None:
        """Verify an X-API-Key header using constant-time hmac.compare_digest."""
        if not candidate_key or not candidate_key.strip() or not self._api_keys:
            return None

        cand_bytes = candidate_key.strip().encode("utf-8")
        matched_role: str | None = None
        for key_bytes, role in self._api_keys:
            if hmac.compare_digest(cand_bytes, key_bytes):
                matched_role = role

        if matched_role is None:
            return None
        return {
            "username": f"api-key:{matched_role}",
            "role": matched_role,
            "auth_type": "api_key",
        }

    def create_token(
        self,
        username: str,
        *,
        role: str | None = None,
        ttl_seconds: int | None = None,
    ) -> str:
        """Issue a signed, time-limited HS256 JWT-style session token with role claim."""
        now = int(time.time())
        ttl = self.token_ttl_seconds if ttl_seconds is None else max(1, int(ttl_seconds))
        resolved_role = (
            _normalize_role(role, default="admin")
            if role is not None
            else (self._users[username]["role"] if username in self._users else "admin")
        )
        header = {"alg": "HS256", "typ": "JWT"}
        payload = {
            "sub": username,
            "role": resolved_role,
            "iat": now,
            "exp": now + ttl,
            "jti": secrets.token_hex(12),
        }
        header_b64 = _b64url_encode(
            json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")
        )
        payload_b64 = _b64url_encode(
            json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        )
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        signature = hmac.new(self._signing_key, signing_input, hashlib.sha256).digest()
        sig_b64 = _b64url_encode(signature)
        return f"{header_b64}.{payload_b64}.{sig_b64}"

    def verify_token(self, token: str) -> dict[str, Any] | None:
        """Verify token signature and expiry; return claims dict (incl. role) or None."""
        if not token or not isinstance(token, str):
            return None

        parts = token.strip().split(".")
        if len(parts) != 3:
            return None

        header_b64, payload_b64, sig_b64 = parts
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        expected_sig = hmac.new(self._signing_key, signing_input, hashlib.sha256).digest()

        try:
            provided_sig = _b64url_decode(sig_b64)
        except Exception:
            return None

        if not hmac.compare_digest(provided_sig, expected_sig):
            return None

        try:
            header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
            payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        except Exception:
            return None

        if not isinstance(header, dict) or header.get("alg") != "HS256":
            return None
        if not isinstance(payload, dict):
            return None

        exp = payload.get("exp")
        sub = payload.get("sub")
        if not isinstance(exp, int) or not isinstance(sub, str) or not sub:
            return None
        if int(time.time()) >= exp:
            return None

        payload["role"] = _normalize_role(payload.get("role"), default="admin")
        return payload

    @staticmethod
    def extract_token(
        authorization_header: str | None,
        cookie_token: str | None,
    ) -> str | None:
        """Extract session token from Authorization: Bearer header or HttpOnly session cookie."""
        if authorization_header:
            parts = authorization_header.strip().split(None, 1)
            if len(parts) == 2 and parts[0].lower() == "bearer" and parts[1].strip():
                return parts[1].strip()
        if cookie_token and cookie_token.strip():
            return cookie_token.strip()
        return None
