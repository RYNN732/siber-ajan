import ipaddress
import json
import shlex
import subprocess
import time
import urllib.parse
import urllib.request
from http.client import IncompleteRead
from typing import Any, Dict, List

from src.core.scope import ScopeViolationError
from src.core.scope import validate_lab_target as validate_scoped_lab_target


SSH_HOST = "kali@127.0.0.1"
SSH_PORT = "2222"
ZAP_BASE = "http://127.0.0.1:8080"


def validate_lab_target(target: str) -> Dict[str, str]:
    """Hedefi temizler; sadece localhost'a ve ALLOWED_TARGETS içindeki yerel/lab IP'lerine izin verir."""
    try:
        scoped = validate_scoped_lab_target(target)
    except ScopeViolationError as exc:
        raise ValueError(str(exc)) from exc

    if scoped.host != "localhost":
        try:
            ipaddress.ip_address(scoped.host)
        except ValueError as exc:
            raise ValueError(
                "Yerel lab modu sadece localhost veya yerel IP (10.0.2.x, 192.168.x.x) kabul eder."
            ) from exc

    return {"url": scoped.url, "host": scoped.host}


def _run_kali_ssh(cmd: str, timeout: int = 180, retries: int = 1) -> Dict[str, Any]:
    """Şifresiz SSH üzerinden Kali'de komut çalıştırır; bağlantı koparsa otomatik tekrar dener."""
    remote_cmd = f"timeout -k 5 {timeout} {cmd} </dev/null"
    full_cmd = [
        "ssh",
        "-n",
        "-p", SSH_PORT,
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=15",
        "-o", "ServerAliveInterval=10",
        "-o", "ServerAliveCountMax=3",
        SSH_HOST,
        remote_cmd,
    ]
    last_err: Dict[str, Any] = {"ok": False, "stdout": "", "stderr": "Bilinmeyen SSH hatası.", "returncode": -1}

    for attempt in range(retries + 1):
        try:
            proc = subprocess.run(
                full_cmd,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=timeout + 20,
            )
            if proc.returncode == 124:
                return {
                    "ok": False,
                    "stdout": proc.stdout.strip(),
                    "stderr": "Komut zaman aşımına uğradı (Kali timeout).",
                    "returncode": 124,
                }
            if proc.returncode == 0 or attempt == retries:
                return {
                    "ok": proc.returncode == 0,
                    "stdout": proc.stdout.strip(),
                    "stderr": proc.stderr.strip(),
                    "returncode": proc.returncode,
                }
            last_err = {
                "ok": False,
                "stdout": proc.stdout.strip(),
                "stderr": proc.stderr.strip(),
                "returncode": proc.returncode,
            }
        except subprocess.TimeoutExpired:
            last_err = {"ok": False, "stdout": "", "stderr": "SSH bağlantısı zaman aşımına uğradı.", "returncode": -1}
        except Exception as exc:
            last_err = {"ok": False, "stdout": "", "stderr": str(exc), "returncode": -1}
        time.sleep(2)

    return last_err


def _zap_get(path: str, params: Dict[str, str] | None = None, timeout: int = 45, retries: int = 2) -> Dict[str, Any]:
    query = urllib.parse.urlencode(params or {})
    full_url = f"{ZAP_BASE}{path}?{query}" if query else f"{ZAP_BASE}{path}"
    last_exc: Exception | None = None

    for _ in range(retries + 1):
        try:
            req = urllib.request.Request(full_url, headers={"Connection": "close"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = resp.read()
                return json.loads(data.decode("utf-8"))
        except (IncompleteRead, TimeoutError, OSError) as exc:
            last_exc = exc
            time.sleep(1.5)

    raise last_exc or RuntimeError("ZAP API yanıt vermedi.")


def _mark_no_response(res: Dict[str, Any], reason: str) -> Dict[str, Any]:
    """Hedefe ulaşılamadıysa araç 0 koduyla çıksa bile katmanı başarısız sayar."""
    return {**res, "ok": False, "stderr": reason}


def run_nmap_layer(host: str, deep: bool = False) -> Dict[str, Any]:
    flags = "-sV -sC -T4" if deep else "-sV -F -T4"
    cmd = f"nmap {flags} {shlex.quote(host)}"
    res = _run_kali_ssh(cmd, timeout=240 if deep else 120)
    if res["ok"] and "(0 hosts up)" in res["stdout"]:
        res = _mark_no_response(res, "Hedef yanıt vermedi (Nmap: 0 hosts up).")
    return {"tool": "nmap", "command": cmd, **res}


def run_whatweb_layer(url: str) -> Dict[str, Any]:
    cmd = f"whatweb -a 1 --color=never --no-errors --max-redirects=2 --open-timeout=5 --read-timeout=10 {shlex.quote(url)}"
    res = _run_kali_ssh(cmd, timeout=40, retries=1)
    if res["ok"] and not res["stdout"]:
        res = _mark_no_response(res, "Hedef URL'den web yanıtı alınamadı.")
    return {"tool": "whatweb", "command": cmd, **res}


def run_nuclei_layer(url: str, deep: bool = False) -> Dict[str, Any]:
    if deep:
        cmd = f"nuclei -u {shlex.quote(url)} -severity critical,high,medium,low -duc -c 30 -rl 100 -timeout 5 -retries 1 -silent -nc"
        timeout = 600
    else:
        cmd = f"nuclei -u {shlex.quote(url)} -t http/technologies/ -t http/exposed-panels/ -duc -c 25 -rl 100 -timeout 3 -retries 1 -silent -nc"
        timeout = 120

    res = _run_kali_ssh(cmd, timeout=timeout, retries=0)
    findings = [line for line in res["stdout"].splitlines() if line.strip()]
    return {"tool": "nuclei", "command": cmd, "findings": findings, **res}


def run_zap_layer(url: str, deep: bool = False) -> Dict[str, Any]:
    try:
        spider = _zap_get("/JSON/spider/action/scan/", {"url": url, "maxChildren": "20" if deep else "5"})
        scan_id = spider.get("scan")
        for _ in range(40):
            status = int(_zap_get("/JSON/spider/view/status/", {"scanId": str(scan_id)}).get("status", "100"))
            if status >= 100:
                break
            time.sleep(2)

        for _ in range(20):
            left = int(_zap_get("/JSON/pscan/view/recordsToScan/").get("recordsToScan", "0"))
            if left == 0:
                break
            time.sleep(1)

        # IncompleteRead'i önlemek için bulguları 50'şer parça halinde çek
        raw_alerts: List[Dict[str, Any]] = []
        page_size = 50
        max_alerts = 200
        for start in range(0, max_alerts, page_size):
            resp = _zap_get(
                "/JSON/core/view/alerts/",
                {"baseurl": url, "start": str(start), "count": str(page_size)},
                timeout=45,
                retries=2,
            )
            batch = resp.get("alerts", [])
            raw_alerts.extend(batch)
            if len(batch) < page_size:
                break

        # Aynı kuraldan (pluginId) gelen tekrarları tekilleştir
        grouped: Dict[str, Dict[str, Any]] = {}
        for item in raw_alerts:
            key = str(item.get("pluginId") or item.get("alert") or "unknown")
            alert_url = item.get("url", url)
            if key not in grouped:
                grouped[key] = {**item, "affected_urls": [alert_url], "occurrence_count": 1}
            else:
                grouped[key]["occurrence_count"] += 1
                if alert_url not in grouped[key]["affected_urls"] and len(grouped[key]["affected_urls"]) < 5:
                    grouped[key]["affected_urls"].append(alert_url)

        deduped_alerts: List[Dict[str, Any]] = []
        for entry in grouped.values():
            count = entry["occurrence_count"]
            if count > 1:
                entry["description"] = f"[{count} farklı URL'de tespit edildi] {entry.get('description', '')}"
            deduped_alerts.append(entry)

        return {
            "tool": "owasp_zap",
            "ok": True,
            "raw_alert_count": len(raw_alerts),
            "alert_count": len(deduped_alerts),
            "alerts": deduped_alerts,
        }
    except Exception as exc:
        return {"tool": "owasp_zap", "ok": False, "error": str(exc), "alerts": []}


def run_4_layer_scan(target: str, profile: str = "fast") -> Dict[str, Any]:
    """4 katmanlı taramayı sırayla çalıştırıp tek bir JSON raporu döndürür."""
    info = validate_lab_target(target)
    deep = profile == "deep"

    started_at = time.strftime("%Y-%m-%d %H:%M:%S")
    layers = {
        "layer_1_nmap": run_nmap_layer(info["host"], deep=deep),
        "layer_2_whatweb": run_whatweb_layer(info["url"]),
        "layer_3_nuclei": run_nuclei_layer(info["url"], deep=deep),
        "layer_4_zap": run_zap_layer(info["url"], deep=deep),
    }

    return {
        "target": info["url"],
        "host": info["host"],
        "profile": "deep" if deep else "fast",
        "started_at": started_at,
        "finished_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "layers": layers,
    }