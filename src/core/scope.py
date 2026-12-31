"""Scope enforcement guard for validating allowed target IPs, CIDRs, and domains."""

from __future__ import annotations

import ipaddress
import os
import re
from typing import Iterable
from urllib.parse import urlparse

from dotenv import load_dotenv

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

_DOMAIN_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_LOOPBACK_HOSTNAMES = frozenset({"localhost", "localhost.localdomain"})


class ScopeViolationError(Exception):
    """Raised when a target is outside the explicitly authorized scope."""


def _normalize_target(raw_target: str) -> str:
    """Normalize a target string by stripping whitespace, schemes, paths, and ports."""
    if not isinstance(raw_target, str):
        raise ScopeViolationError("Target must be a non-empty string.")

    value = raw_target.strip()
    if not value:
        raise ScopeViolationError("Target cannot be empty.")

    # If a URL with scheme is supplied, extract its host component.
    if "://" in value:
        parsed = urlparse(value)
        if not parsed.hostname:
            raise ScopeViolationError(f"Could not extract host from target: '{raw_target}'")
        value = parsed.hostname
    else:
        # Strip IPv6 brackets and optional port (e.g. [::1]:8080 -> ::1).
        if value.startswith("["):
            end_bracket = value.find("]")
            if end_bracket != -1:
                value = value[1:end_bracket]
        elif value.count(":") == 1 and "/" not in value:
            host_part, port_part = value.rsplit(":", 1)
            if port_part.isdigit():
                value = host_part

    return value.strip().rstrip(".").lower()


def _is_valid_domain(value: str) -> bool:
    """Validate a domain/hostname (supports optional leading '*.' wildcard for allowlists)."""
    if not value or len(value) > 253:
        return False
    check = value[2:] if value.startswith("*.") else value
    if not check:
        return False
    labels = check.split(".")
    return all(_DOMAIN_LABEL_RE.match(label) for label in labels)


class ScopeGuard:
    """Validates targets against an authorized list of IPs, CIDRs, and domains.

    Critical rule: loopback addresses (e.g. ``127.0.0.1``, ``::1``) and
    ``localhost`` are strictly rejected unless that exact entry is explicitly
    present in ``allowed_targets``.
    """

    def __init__(self, allowed_targets: Iterable[str] | str | None = None) -> None:
        if allowed_targets is None:
            load_dotenv()
            raw_entries = os.getenv("ALLOWED_TARGETS", "")
            entries = [item.strip() for item in raw_entries.split(",") if item.strip()]
        elif isinstance(allowed_targets, str):
            entries = [item.strip() for item in allowed_targets.split(",") if item.strip()]
        else:
            entries = [str(item).strip() for item in allowed_targets if str(item).strip()]

        self.raw_entries: tuple[str, ...] = tuple(entries)
        self._allowed_ips: set[IPAddress] = set()
        self._allowed_networks: list[IPNetwork] = []
        self._allowed_domains: set[str] = set()
        self._allowed_wildcards: set[str] = set()
        self._explicit_loopback_ips: set[IPAddress] = set()
        self._explicit_loopback_hosts: set[str] = set()

        for entry in entries:
            normalized = _normalize_target(entry)
            self._register_entry(normalized)

    @classmethod
    def from_env(cls, env_var: str = "ALLOWED_TARGETS") -> ScopeGuard:
        """Create a ScopeGuard instance from an environment variable."""
        load_dotenv()
        return cls(os.getenv(env_var, ""))

    def _register_entry(self, entry: str) -> None:
        # 1. Explicit single IP address
        try:
            ip_obj = ipaddress.ip_address(entry)
            self._allowed_ips.add(ip_obj)
            if ip_obj.is_loopback:
                self._explicit_loopback_ips.add(ip_obj)
            return
        except ValueError:
            pass

        # 2. CIDR network range
        if "/" in entry:
            try:
                net_obj = ipaddress.ip_network(entry, strict=False)
                self._allowed_networks.append(net_obj)
                return
            except ValueError as exc:
                raise ValueError(f"Invalid CIDR entry in ALLOWED_TARGETS: '{entry}'") from exc

        # 3. Domain or wildcard domain
        if entry.startswith("*."):
            if not _is_valid_domain(entry):
                raise ValueError(f"Invalid wildcard domain in ALLOWED_TARGETS: '{entry}'")
            self._allowed_wildcards.add(entry[2:])
            return

        if not _is_valid_domain(entry):
            raise ValueError(f"Invalid domain entry in ALLOWED_TARGETS: '{entry}'")

        self._allowed_domains.add(entry)
        if entry in _LOOPBACK_HOSTNAMES:
            self._explicit_loopback_hosts.add(entry)

    def validate(self, target: str) -> str:
        """Validate ``target`` against the configured scope.

        Returns the normalized target string if authorized, or raises
        :class:`ScopeViolationError` otherwise.
        """
        normalized = _normalize_target(target)

        # Case A: Target is a single IP address
        try:
            ip_obj = ipaddress.ip_address(normalized)
            return self._validate_ip(ip_obj, normalized)
        except ValueError:
            pass

        # Case B: Target is a CIDR block
        if "/" in normalized:
            try:
                net_obj = ipaddress.ip_network(normalized, strict=False)
            except ValueError as exc:
                raise ScopeViolationError(f"Invalid target network format: '{target}'") from exc
            return self._validate_network(net_obj, normalized)

        # Case C: Target is a hostname / domain
        return self._validate_domain(normalized)

    def is_allowed(self, target: str) -> bool:
        """Return True if ``target`` is within scope, False otherwise."""
        try:
            self.validate(target)
            return True
        except ScopeViolationError:
            return False

    def _validate_ip(self, ip_obj: IPAddress, normalized: str) -> str:
        # Critical rule: deny loopback IPs (e.g. 127.0.0.1, ::1) unless explicitly allowed.
        if ip_obj.is_loopback:
            if ip_obj in self._explicit_loopback_ips:
                return normalized
            raise ScopeViolationError(
                f"Target '{normalized}' is a loopback address and is blocked unless explicitly allowed."
            )

        if ip_obj in self._allowed_ips:
            return normalized

        for network in self._allowed_networks:
            if ip_obj.version == network.version and ip_obj in network:
                return normalized

        raise ScopeViolationError(f"Target IP '{normalized}' is outside ALLOWED_TARGETS.")

    def _validate_network(self, net_obj: IPNetwork, normalized: str) -> str:
        if net_obj.is_loopback:
            # Only allow loopback /32 or /128 if that exact loopback IP was explicitly listed
            if net_obj.num_addresses == 1 and net_obj.network_address in self._explicit_loopback_ips:
                return normalized
            raise ScopeViolationError(
                f"Target network '{normalized}' is loopback and is blocked unless explicitly allowed."
            )

        for allowed_net in self._allowed_networks:
            if net_obj.version == allowed_net.version and net_obj.subnet_of(allowed_net):
                return normalized

        raise ScopeViolationError(f"Target network '{normalized}' is outside ALLOWED_TARGETS.")

    def _validate_domain(self, normalized: str) -> str:
        if not _is_valid_domain(normalized) or normalized.startswith("*."):
            raise ScopeViolationError(f"Invalid target domain format: '{normalized}'")

        # Critical rule: deny localhost unless explicitly allowed.
        if normalized in _LOOPBACK_HOSTNAMES or normalized.endswith(".localhost"):
            if normalized in self._explicit_loopback_hosts:
                return normalized
            raise ScopeViolationError(
                f"Target '{normalized}' is localhost and is blocked unless explicitly allowed."
            )

        if normalized in self._allowed_domains:
            return normalized

        for wildcard_base in self._allowed_wildcards:
            if normalized == wildcard_base or normalized.endswith(f".{wildcard_base}"):
                return normalized

        raise ScopeViolationError(f"Target domain '{normalized}' is outside ALLOWED_TARGETS.")
