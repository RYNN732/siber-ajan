"""Passive Software Version Extractor & NIST NVD 2.0 CVE/CVSS Enricher.

Performs read-only regex version extraction from Nmap/WhatWeb/HTTP header outputs
and passive HTTPS GET queries against the official NIST NVD 2.0 API with an
in-memory TTL cache and graceful fallback on network/rate-limit errors.
"""

from __future__ import annotations

import os
import re
import threading
import time
from typing import Any, Callable

import httpx

from src.core.security_guard import SecurityGuard

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DEFAULT_NVD_TIMEOUT_SECONDS = 10.0
DEFAULT_CACHE_TTL_SECONDS = 3600.0
MAX_EXTRACTED_VERSIONS = 5

_CACHE_LOCK = threading.Lock()
_NVD_CACHE: dict[tuple[str, str, int], tuple[float, list[dict[str, Any]]]] = {}

# Canonical display names for common banners
_PRODUCT_ALIASES: dict[str, str] = {
    "apache": "Apache",
    "apache httpd": "Apache",
    "httpd": "Apache",
    "nginx": "nginx",
    "openssh": "OpenSSH",
    "openssl": "OpenSSL",
    "php": "PHP",
    "express": "Express",
    "werkzeug": "Werkzeug",
    "django": "Django",
    "flask": "Flask",
    "tomcat": "Apache Tomcat",
    "apache tomcat": "Apache Tomcat",
    "jetty": "Jetty",
    "iis": "Microsoft IIS",
    "microsoft iis": "Microsoft IIS",
    "microsoft iis httpd": "Microsoft IIS",
    "microsoft-iis": "Microsoft IIS",
    "vsftpd": "vsftpd",
    "proftpd": "ProFTPD",
    "pure-ftpd": "Pure-FTPd",
    "samba": "Samba",
    "samba smbd": "Samba",
    "dropbear": "Dropbear",
    "dropbear sshd": "Dropbear",
    "postfix": "Postfix",
    "postfix smtpd": "Postfix",
    "exim": "Exim",
    "exim smtpd": "Exim",
    "isc bind": "ISC BIND",
    "bind": "ISC BIND",
    "mysql": "MySQL",
    "mariadb": "MariaDB",
    "postgresql": "PostgreSQL",
    "redis": "Redis",
    "mongodb": "MongoDB",
    "node.js": "Node.js",
    "nodejs": "Node.js",
    "python": "Python",
    "wordpress": "WordPress",
    "drupal": "Drupal",
    "joomla": "Joomla",
    "jquery": "jQuery",
    "bootstrap": "Bootstrap",
    "grafana": "Grafana",
    "jenkins": "Jenkins",
    "gitlab": "GitLab",
    "lighttpd": "lighttpd",
    "caddy": "Caddy",
    "haproxy": "HAProxy",
    "squid": "Squid",
    "dovecot": "Dovecot",
}

_KNOWN_PRODUCT_ALTERNATION = "|".join(
    sorted((re.escape(k) for k in _PRODUCT_ALIASES), key=len, reverse=True)
)

# Pattern 1: Slash or bracket banners (Apache/2.4.65, nginx/1.18.0, PHP/8.1.2, Apache[2.4.65])
_SLASH_OR_BRACKET_RE = re.compile(
    rf"\b(?P<product>{_KNOWN_PRODUCT_ALTERNATION})\s*(?:/|\[)\s*"
    r"(?P<version>\d+\.\d+(?:\.\d+)*(?:[a-zA-Z]\d+)?)(?:\])?",
    flags=re.IGNORECASE,
)

# Pattern 2: Space-separated Nmap / service banners (OpenSSH 10.2p1, Apache httpd 2.4.65, vsftpd 3.0.5)
_SPACE_VERSION_RE = re.compile(
    rf"\b(?P<product>{_KNOWN_PRODUCT_ALTERNATION})\s+"
    r"(?:v)?(?P<version>\d+\.\d+(?:\.\d+)*(?:p\d+|[a-zA-Z]\d+)?)\b",
    flags=re.IGNORECASE,
)


def clear_nvd_cache() -> None:
    """Clear the in-memory NVD TTL cache (primarily useful for deterministic tests)."""
    with _CACHE_LOCK:
        _NVD_CACHE.clear()


def _canonical_product(raw_product: str) -> str:
    cleaned = re.sub(r"\s+", " ", raw_product.strip())
    return _PRODUCT_ALIASES.get(cleaned.lower(), cleaned)


def extract_software_versions(
    text: str,
    *,
    max_items: int = MAX_EXTRACTED_VERSIONS,
) -> list[dict[str, str]]:
    """Extract deduplicated software product + version pairs from scan/header text.

    Handles Nmap ``-sV`` banners (``OpenSSH 10.2p1``, ``Apache httpd 2.4.65``),
    WhatWeb bracket/slash formats (``Apache[2.4.65]``, ``PHP/8.1.2``), and HTTP
    ``Server`` / ``X-Powered-By`` headers. Returns at most *max_items* entries.
    """
    if not text or not text.strip():
        return []

    cap = max(1, min(10, int(max_items)))
    matches_with_pos: list[tuple[int, str, str, str]] = []

    for pattern in (_SLASH_OR_BRACKET_RE, _SPACE_VERSION_RE):
        for match in pattern.finditer(text):
            raw_prod = match.group("product") or ""
            raw_ver = (match.group("version") or "").strip()
            if not raw_prod or not raw_ver:
                continue
            product = _canonical_product(raw_prod)
            matches_with_pos.append((match.start(), product, raw_ver, match.group(0).strip()))

    matches_with_pos.sort(key=lambda item: item[0])

    results: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for _, product, version, raw_match in matches_with_pos:
        key = (product.lower(), version.lower())
        if key in seen:
            continue
        seen.add(key)
        results.append(
            {
                "product": product,
                "version": version,
                "raw": raw_match,
            }
        )
        if len(results) >= cap:
            break
    return results


def _score_to_severity(score: float | None, raw_severity: str | None = None) -> str:
    if raw_severity:
        norm = raw_severity.strip().upper()
        if norm in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
            return norm
    if score is None:
        return "UNKNOWN"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def _extract_cvss_from_metrics(metrics: dict[str, Any]) -> tuple[float | None, str]:
    """Extract highest-priority CVSS baseScore and severity from NVD 2.0 metrics."""
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        entries = metrics.get(key)
        if not isinstance(entries, list) or not entries:
            continue
        primary = next(
            (e for e in entries if isinstance(e, dict) and str(e.get("type", "")).lower() == "primary"),
            entries[0],
        )
        if not isinstance(primary, dict):
            continue
        cvss_data = primary.get("cvssData") if isinstance(primary.get("cvssData"), dict) else {}
        raw_score = cvss_data.get("baseScore")
        score: float | None = None
        if isinstance(raw_score, (int, float)) and not isinstance(raw_score, bool):
            score = round(float(raw_score), 1)
        raw_sev = cvss_data.get("baseSeverity") or primary.get("baseSeverity")
        return score, _score_to_severity(score, str(raw_sev) if raw_sev else None)
    return None, "UNKNOWN"


def _parse_nvd_payload(
    payload: dict[str, Any],
    *,
    limit: int,
    guard: SecurityGuard,
) -> list[dict[str, Any]]:
    vulns = payload.get("vulnerabilities")
    if not isinstance(vulns, list):
        return []

    parsed: list[dict[str, Any]] = []
    for item in vulns:
        if not isinstance(item, dict):
            continue
        cve = item.get("cve")
        if not isinstance(cve, dict):
            continue
        cve_id = str(cve.get("id") or "").strip()
        if not cve_id:
            continue

        metrics = cve.get("metrics") if isinstance(cve.get("metrics"), dict) else {}
        cvss_score, severity = _extract_cvss_from_metrics(metrics)

        descriptions = cve.get("descriptions") if isinstance(cve.get("descriptions"), list) else []
        summary_text = ""
        for desc in descriptions:
            if isinstance(desc, dict) and str(desc.get("lang", "")).lower() == "en":
                summary_text = str(desc.get("value") or "").strip()
                if summary_text:
                    break
        if not summary_text and descriptions:
            first = descriptions[0]
            if isinstance(first, dict):
                summary_text = str(first.get("value") or "").strip()

        safe_summary = guard.redact_secrets(summary_text)
        if len(safe_summary) > 280:
            safe_summary = safe_summary[:277].rstrip() + "..."

        parsed.append(
            {
                "cve_id": cve_id,
                "cvss_score": cvss_score,
                "severity": severity,
                "summary": safe_summary or "NVD açıklaması bulunamadı.",
                "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            }
        )

    parsed.sort(
        key=lambda c: (c["cvss_score"] if c["cvss_score"] is not None else -1.0, c["cve_id"]),
        reverse=True,
    )
    return parsed[: max(1, int(limit))]


def _lookup_nvd_internal(
    product: str,
    version: str,
    limit: int = 3,
    *,
    timeout_seconds: float = DEFAULT_NVD_TIMEOUT_SECONDS,
    api_key: str | None = None,
    http_get: Callable[..., Any] | None = None,
    cache_ttl_seconds: float = DEFAULT_CACHE_TTL_SECONDS,
) -> tuple[list[dict[str, Any]], bool, str | None]:
    """Query NIST NVD 2.0 API passively with TTL cache.

    Returns ``(cves, from_cache, warning_message)``.
    """
    clean_prod = product.strip()
    clean_ver = version.strip()
    norm_limit = max(1, min(10, int(limit)))
    if not clean_prod or not clean_ver:
        return [], False, None

    cache_key = (clean_prod.lower(), clean_ver.lower(), norm_limit)
    now = time.monotonic()
    with _CACHE_LOCK:
        cached = _NVD_CACHE.get(cache_key)
        if cached is not None and (now - cached[0]) < cache_ttl_seconds:
            return [dict(item) for item in cached[1]], True, None

    resolved_api_key = (
        api_key if api_key is not None else os.getenv("NVD_API_KEY", "")
    ).strip()
    headers = {
        "Accept": "application/json",
        "User-Agent": "SiberAjan-PassiveCVEEnricher/3.5",
    }
    if resolved_api_key:
        headers["apiKey"] = resolved_api_key

    params = {
        "keywordSearch": f"{clean_prod} {clean_ver}",
        "resultsPerPage": norm_limit,
    }
    getter = http_get or httpx.get
    guard = SecurityGuard()

    try:
        response = getter(
            NVD_API_URL,
            params=params,
            headers=headers,
            timeout=timeout_seconds,
            follow_redirects=False,
        )
        status_code = int(getattr(response, "status_code", 0) or 0)
        if status_code == 429:
            return (
                [],
                False,
                f"{clean_prod} {clean_ver}: NVD API hız sınırı (429) aşıldı; biraz sonra tekrar deneyin veya NVD_API_KEY tanımlayın.",
            )
        if status_code < 200 or status_code >= 300:
            return (
                [],
                False,
                f"{clean_prod} {clean_ver}: NVD API HTTP {status_code} yanıtı döndürdü.",
            )
        payload = response.json()
        if not isinstance(payload, dict):
            return (
                [],
                False,
                f"{clean_prod} {clean_ver}: NVD API beklenmeyen JSON formatı döndürdü.",
            )
    except (TimeoutError, httpx.TimeoutException):
        return (
            [],
            False,
            f"{clean_prod} {clean_ver}: NVD API bağlantı/okuma zaman aşımına uğradı ({timeout_seconds:.0f} sn).",
        )
    except Exception:
        return (
            [],
            False,
            f"{clean_prod} {clean_ver}: NVD API erişimi başarısız oldu (ağ hatası).",
        )

    parsed = _parse_nvd_payload(payload, limit=norm_limit, guard=guard)
    with _CACHE_LOCK:
        _NVD_CACHE[cache_key] = (time.monotonic(), [dict(item) for item in parsed])
    return parsed, False, None


def lookup_nvd_cves(
    product: str,
    version: str,
    limit: int = 3,
    *,
    timeout_seconds: float = DEFAULT_NVD_TIMEOUT_SECONDS,
    api_key: str | None = None,
    http_get: Callable[..., Any] | None = None,
    cache_ttl_seconds: float = DEFAULT_CACHE_TTL_SECONDS,
) -> list[dict[str, Any]]:
    """Lookup top CVEs for a product/version passively from NIST NVD 2.0 API."""
    cves, _, _ = _lookup_nvd_internal(
        product=product,
        version=version,
        limit=limit,
        timeout_seconds=timeout_seconds,
        api_key=api_key,
        http_get=http_get,
        cache_ttl_seconds=cache_ttl_seconds,
    )
    return cves


def _build_markdown_summary(
    detected: list[dict[str, str]],
    cves: list[dict[str, Any]],
    warnings: list[str],
) -> str:
    lines: list[str] = ["### Pasif CVE & CVSS Zenginleştirme Özeti (NIST NVD 2.0)", ""]
    if not detected:
        lines.append("Çıktı içerisinde bilinen yazılım/sürüm imzası tespit edilemedi.")
        return "\n".join(lines)

    detected_labels = ", ".join(f"`{d['product']} {d['version']}`" for d in detected)
    lines.append(f"- **Tespit Edilen Sürümler ({len(detected)}):** {detected_labels}")
    lines.append(f"- **Eşleşen CVE Kaydı:** {len(cves)}")
    lines.append("")

    if cves:
        lines.append("| Yazılım | Sürüm | CVE ID | CVSS | Şiddet | Özet | NVD |")
        lines.append("| --- | --- | --- | --- | --- | --- | --- |")
        for item in cves:
            score_str = f"{item['cvss_score']:.1f}" if item.get("cvss_score") is not None else "N/A"
            safe_sum = str(item.get("summary") or "").replace("|", "\\|").replace("\n", " ")
            lines.append(
                f"| {item['product']} | `{item['version']}` | **{item['cve_id']}** | "
                f"{score_str} | `{item['severity']}` | {safe_sum} | [NVD]({item['nvd_url']}) |"
            )
    else:
        lines.append("NVD 2.0 sorgusunda tespit edilen sürümler için kayıtlı CVE dönmedi.")

    if warnings:
        lines.append("")
        lines.append("**Uyarılar:**")
        for warn in warnings:
            lines.append(f"- {warn}")

    return "\n".join(lines)


def enrich_output_with_cves(
    raw_output: str,
    *,
    limit_per_product: int = 3,
    timeout_seconds: float = DEFAULT_NVD_TIMEOUT_SECONDS,
    api_key: str | None = None,
    http_get: Callable[..., Any] | None = None,
    cache_ttl_seconds: float = DEFAULT_CACHE_TTL_SECONDS,
) -> dict[str, Any]:
    """Extract software versions from *raw_output* and enrich them passively via NIST NVD 2.0."""
    guard = SecurityGuard()
    safe_text = guard.redact_secrets(str(raw_output or ""))
    detected = extract_software_versions(safe_text)

    all_cves: list[dict[str, Any]] = []
    warnings: list[str] = []
    cache_hits = 0
    seen_pairs: set[tuple[str, str, str]] = set()

    for item in detected:
        prod = item["product"]
        ver = item["version"]
        found, from_cache, warn = _lookup_nvd_internal(
            product=prod,
            version=ver,
            limit=limit_per_product,
            timeout_seconds=timeout_seconds,
            api_key=api_key,
            http_get=http_get,
            cache_ttl_seconds=cache_ttl_seconds,
        )
        if from_cache:
            cache_hits += 1
        if warn:
            warnings.append(warn)
        for cve in found:
            key = (cve["cve_id"], prod.lower(), ver.lower())
            if key in seen_pairs:
                continue
            seen_pairs.add(key)
            all_cves.append(
                {
                    "product": prod,
                    "version": ver,
                    **cve,
                }
            )

    all_cves.sort(
        key=lambda c: (c["cvss_score"] if c["cvss_score"] is not None else -1.0, c["cve_id"]),
        reverse=True,
    )
    markdown_summary = _build_markdown_summary(detected, all_cves, warnings)

    return {
        "detected": detected,
        "cves": all_cves,
        "warnings": warnings,
        "cache_hits": cache_hits,
        "markdown_summary": markdown_summary,
    }
