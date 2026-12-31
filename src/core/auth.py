"""Optional local authentication module using PBKDF2-HMAC-SHA256 and signed HS256 tokens.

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
PBKDF2_PREFIX = "pbkdf2_sha256"
DEFAULT_PBKDF2_ITERATIONS = 200_000
DEFAULT_TOKEN_TTL_SECONDS = 3600


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode((segment + padding).encode("ascii"))


def _parse_bool_env(raw: str | None, default: bool = False) -> bool:
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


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


class AuthManager:
    """Manages optional authentication, PBKDF2 credential verification, and HMAC-SHA256 tokens."""

    def __init__(
        self,
        *,
        enabled: bool | None = None,
        username: str | None = None,
        credential: str | None = None,
        credential_hash: str | None = None,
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

        # Store only a PBKDF2-HMAC-SHA256 digest in memory; never retain plaintext.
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

        if resolved_hash.startswith(f"{PBKDF2_PREFIX}$"):
            self._stored_hash: str | None = resolved_hash
        elif resolved_cred and resolved_cred.startswith(f"{PBKDF2_PREFIX}$"):
            self._stored_hash = resolved_cred
        elif resolved_cred:
            self._stored_hash = hash_password(resolved_cred)
        else:
            self._stored_hash = None

    def authenticate(self, candidate_user: str, candidate_cred: str) -> bool:
        """Validate username and credential using constant-time comparisons."""
        if not candidate_user or not candidate_cred or not self._stored_hash:
            return False

        user_ok = hmac.compare_digest(
            candidate_user.strip().encode("utf-8"),
            self.username.encode("utf-8"),
        )
        cred_ok = verify_password(candidate_cred, self._stored_hash)
        return bool(user_ok and cred_ok)

    def create_token(self, username: str, *, ttl_seconds: int | None = None) -> str:
        """Issue a signed, time-limited HS256 JWT-style session token."""
        now = int(time.time())
        ttl = self.token_ttl_seconds if ttl_seconds is None else max(1, int(ttl_seconds))
        header = {"alg": "HS256", "typ": "JWT"}
        payload = {
            "sub": username,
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
        """Verify token signature and expiry; return claims dict or None if invalid."""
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
