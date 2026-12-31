"""SSRF-protected Webhook notification engine (Discord / Slack / Generic JSON)."""

from __future__ import annotations

import ipaddress
import json
import os
import socket
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

import httpx
from dotenv import load_dotenv

from src.core.audit import AuditLogger
from src.core.security_guard import SecurityGuard

_SEVERITY_RANK: dict[str, int] = {
    "low": 1,
    "info": 1,
    "informational": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

_BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata.google.internal",
        "metadata",
    }
)

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")


class SSRFBlockedError(ValueError):
    """Raised when a webhook destination violates SSRF security guardrails."""


def _parse_bool_env(raw: str | None, default: bool = False) -> bool:
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> tuple[bool, str]:
    """Return (is_forbidden, reason) for loopback, private, link-local, metadata, or reserved IPs."""
    # Unwrap IPv4-mapped IPv6 addresses (e.g., ::ffff:127.0.0.1 or ::ffff:169.254.169.254)
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped

    if ip_obj.is_loopback:
        return True, f"Loopback adresi engellendi ({ip_obj})."
    if ip_obj.is_link_local:
        return True, f"Link-local / cloud metadata adresi engellendi ({ip_obj})."
    if ip_obj.is_private:
        return True, f"Özel ağ (RFC1918/ULA) adresi engellendi ({ip_obj})."
    if ip_obj.is_unspecified:
        return True, f"Belirsiz ağ adresi engellendi ({ip_obj})."
    if ip_obj.is_multicast or ip_obj.is_reserved:
        return True, f"Ayrılmış/multicast adres engellendi ({ip_obj})."
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _CGNAT_NET:
        return True, f"CGNAT özel adresi engellendi ({ip_obj})."
    return False, ""


def _default_dns_resolver(hostname: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr and sockaddr[0]:
            ips.append(str(sockaddr[0]))
    return ips


class WebhookNotifier:
    """Sends redacted security alerts to HTTPS webhooks with strict SSRF protection."""

    def __init__(
        self,
        *,
        enabled: bool | None = None,
        webhook_url: str | None = None,
        allowed_hosts: list[str] | set[str] | None = None,
        min_severity: str | None = None,
        timeout_seconds: float = 5.0,
        audit_logger: AuditLogger | None = None,
        security_guard: SecurityGuard | None = None,
        audit_db: str | Path = "logs/audit.db",
        dns_resolver: Callable[[str, int], list[str]] | None = None,
        http_post: Callable[..., Any] | None = None,
        load_env: bool = True,
    ) -> None:
        if load_env:
            load_dotenv()

        self.enabled: bool = (
            enabled
            if enabled is not None
            else _parse_bool_env(os.getenv("WEBHOOK_ENABLED"), default=False)
        )
        self.webhook_url: str = (
            webhook_url if webhook_url is not None else os.getenv("WEBHOOK_URL", "")
        ).strip()

        if allowed_hosts is not None:
            self.allowed_hosts: set[str] = {
                h.strip().lower() for h in allowed_hosts if h and h.strip()
            }
        else:
            raw_hosts = os.getenv("WEBHOOK_ALLOWED_HOSTS", "")
            self.allowed_hosts = {
                h.strip().lower() for h in raw_hosts.split(",") if h.strip()
            }

        resolved_sev = (
            min_severity
            if min_severity is not None
            else (os.getenv("WEBHOOK_MIN_SEVERITY") or "HIGH")
        )
        self.min_severity: str = resolved_sev.strip().upper()
        self.timeout_seconds: float = min(10.0, max(1.0, float(timeout_seconds)))
        self.audit_logger = audit_logger or AuditLogger(db_path=audit_db)
        self.security_guard = security_guard or SecurityGuard()
        self._dns_resolver = dns_resolver or _default_dns_resolver
        self._http_post = http_post or httpx.post

    def _block_ssrf(self, url: str, reason: str) -> None:
        safe_url = self.security_guard.redact_secrets(url)
        self.audit_logger.log_event(
            agent_name="webhook_notifier",
            action="ssrf_check",
            target=safe_url[:240],
            status="SSRF_BLOCKED",
            details={"reason": reason},
        )
        raise SSRFBlockedError(reason)

    def _host_in_allowlist(self, hostname: str) -> bool:
        if not self.allowed_hosts:
            return True
        host_lower = hostname.lower()
        for entry in self.allowed_hosts:
            if entry.startswith("*."):
                suffix = entry[1:]  # ".example.com"
                if host_lower.endswith(suffix) and len(host_lower) > len(suffix):
                    return True
            elif host_lower == entry:
                return True
        return False

    def validate_url(self, url: str) -> str:
        """Strictly validate webhook URL against SSRF, non-HTTPS schemes, and host allowlist."""
        candidate = (url or "").strip()
        if not candidate:
            self._block_ssrf(candidate, "Webhook URL boş olamaz.")

        if any(ch in candidate for ch in ("\r", "\n", "\x00", " ")):
            self._block_ssrf(candidate, "Webhook URL geçersiz karakter içeriyor.")

        parsed = urlparse(candidate)
        if parsed.scheme.lower() != "https":
            self._block_ssrf(
                candidate,
                f"Yalnızca 'https://' şemasına izin verilir (alınan: '{parsed.scheme}').",
            )

        if parsed.username or parsed.password:
            self._block_ssrf(candidate, "Webhook URL içinde kimlik bilgisi (userinfo) yasaktır.")

        hostname = (parsed.hostname or "").strip().lower()
        if not hostname:
            self._block_ssrf(candidate, "Webhook URL geçerli bir hostname içermiyor.")

        if hostname in _BLOCKED_HOSTNAMES or hostname.endswith(".localhost"):
            self._block_ssrf(candidate, f"Yerel veya metadata hostname engellendi: '{hostname}'.")

        if not self._host_in_allowlist(hostname):
            self._block_ssrf(
                candidate,
                f"Host '{hostname}' izinli WEBHOOK_ALLOWED_HOSTS listesinde değil.",
            )

        port = parsed.port or 443

        # Check IP literal directly or resolve hostname via DNS
        resolved_ips: list[str] = []
        try:
            ipaddress.ip_address(hostname)
            resolved_ips = [hostname]
        except ValueError:
            try:
                resolved_ips = self._dns_resolver(hostname, port)
            except OSError as exc:
                self._block_ssrf(
                    candidate,
                    f"Hostname DNS çözümü başarısız oldu ('{hostname}'): {exc}",
                )

        if not resolved_ips:
            self._block_ssrf(candidate, f"Hostname için IP adresi çözülemedi: '{hostname}'.")

        for ip_str in resolved_ips:
            try:
                ip_obj = ipaddress.ip_address(ip_str)
            except ValueError:
                self._block_ssrf(candidate, f"Geçersiz çözümlenmiş IP adresi: '{ip_str}'.")
            forbidden, reason = _is_forbidden_ip(ip_obj)
            if forbidden:
                self._block_ssrf(candidate, reason)

        return candidate

    def meets_threshold(self, risk_distribution: dict[str, Any] | None) -> bool:
        """Return True if risk_distribution meets or exceeds WEBHOOK_MIN_SEVERITY."""
        if not risk_distribution:
            return False

        min_rank = _SEVERITY_RANK.get(self.min_severity.lower(), 3)
        high_count = int(risk_distribution.get("high", 0) or 0) + int(
            risk_distribution.get("critical", 0) or 0
        )
        med_count = int(risk_distribution.get("medium", 0) or 0)
        low_count = int(risk_distribution.get("low", 0) or 0)

        if min_rank >= 3:
            return high_count > 0
        if min_rank == 2:
            return (high_count + med_count) > 0
        return (high_count + med_count + low_count) > 0

    def build_payload(
        self,
        *,
        target: str,
        summary: str,
        risk_distribution: dict[str, Any],
        report_name: str = "",
        job_id: str = "",
    ) -> dict[str, Any]:
        """Build a Discord/Slack/Generic JSON compatible alert payload with secret redaction."""
        safe_target = self.security_guard.redact_secrets(target)
        safe_summary = self.security_guard.redact_secrets(summary)
        safe_report = self.security_guard.redact_secrets(report_name)
        safe_job = self.security_guard.redact_secrets(job_id)

        high = int(risk_distribution.get("high", 0) or 0)
        med = int(risk_distribution.get("medium", 0) or 0)
        low = int(risk_distribution.get("low", 0) or 0)

        headline = (
            f"[Siber Ajan Güvenlik Uyarısı] Hedef: {safe_target} | "
            f"High: {high}, Medium: {med}, Low: {low}"
        )
        if safe_report:
            headline += f" | Rapor: {safe_report}"
        full_text = f"{headline}\n{safe_summary}"

        payload: dict[str, Any] = {
            # Discord compatibility
            "content": full_text[:1900],
            # Slack compatibility
            "text": full_text[:1900],
            # Generic structured webhook fields
            "event": "security_alert",
            "job_id": safe_job,
            "target": safe_target,
            "report_name": safe_report,
            "risk_distribution": {"high": high, "medium": med, "low": low},
            "summary": safe_summary[:1000],
        }
        # Final defense-in-depth pass over serialized JSON
        redacted_json = self.security_guard.redact_secrets(
            json.dumps(payload, ensure_ascii=False)
        )
        return json.loads(redacted_json)

    def send_alert(
        self,
        *,
        target: str,
        summary: str,
        risk_distribution: dict[str, Any],
        report_name: str = "",
        job_id: str = "",
        url_override: str | None = None,
    ) -> dict[str, Any]:
        """Validate URL against SSRF, redact payload, and send POST without redirects."""
        if not self.enabled and url_override is None:
            return {"sent": False, "reason": "disabled"}

        if not self.meets_threshold(risk_distribution):
            return {"sent": False, "reason": "below_severity_threshold"}

        target_url = self.validate_url(url_override if url_override is not None else self.webhook_url)
        payload = self.build_payload(
            target=target,
            summary=summary,
            risk_distribution=risk_distribution,
            report_name=report_name,
            job_id=job_id,
        )

        try:
            response = self._http_post(
                target_url,
                json=payload,
                timeout=self.timeout_seconds,
                follow_redirects=False,
                headers={"Content-Type": "application/json", "User-Agent": "Siber-Ajan/3.5"},
            )
            status_code = int(getattr(response, "status_code", 0))
            ok = 200 <= status_code < 300
            self.audit_logger.log_event(
                agent_name="webhook_notifier",
                action="send_webhook",
                target=self.security_guard.redact_secrets(target_url)[:240],
                status="COMPLETED" if ok else "FAILED",
                details={"status_code": status_code, "job_id": job_id, "report_name": report_name},
            )
            return {"sent": ok, "status_code": status_code, "payload": payload}
        except Exception as exc:
            self.audit_logger.log_event(
                agent_name="webhook_notifier",
                action="send_webhook",
                target=self.security_guard.redact_secrets(target_url)[:240],
                status="FAILED",
                details={"error_type": type(exc).__name__, "job_id": job_id},
            )
            return {"sent": False, "error": type(exc).__name__, "payload": payload}
