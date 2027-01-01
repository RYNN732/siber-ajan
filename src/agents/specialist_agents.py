"""Modular registry of 10 cybersecurity specialist agent profiles and token-aware routing."""

from __future__ import annotations

import re
from typing import Any

from pydantic import BaseModel, Field

MAX_ORCHESTRATED_SPECIALISTS = 3


class SpecialistProfile(BaseModel):
    """Metadata and focused instruction profile for a domain specialist agent."""

    id: str
    name: str
    domain: str
    description: str
    keywords: list[str] = Field(default_factory=list)
    system_instruction: str
    recommended_tools: list[str] = Field(default_factory=list)

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "domain": self.domain,
            "description": self.description,
            "keywords": list(self.keywords),
            "recommended_tools": list(self.recommended_tools),
        }


SPECIALIST_PROFILES: tuple[SpecialistProfile, ...] = (
    SpecialistProfile(
        id="web_security",
        name="Web & API Güvenliği Uzmanı",
        domain="Web Uygulama & API Güvenliği",
        description="OWASP Top 10, SQLi, XSS, CSRF, SSRF, IDOR, dosya yükleme (file upload), RCE, JWT/OAuth ve HTTP başlık güvenliği analizi.",
        keywords=[
            "web", "web uygulaması", "http", "https", "api", "rest", "graphql",
            "sqli", "sql injection", "xss", "csrf", "ssrf", "idor", "lfi", "rfi",
            "file upload", "dosya yükleme", "web shell", "webshell", "rce",
            "reverse shell", "jwt", "oauth", "cookie", "cors", "csp", "clickjacking",
            "zap", "owasp", "juice shop", "nikto", "burp", "php", "flask", "django",
            "nginx", "apache", "header", "endpoint", "login", "session",
        ],
        system_instruction=(
            "Sen kıdemli bir Web Uygulama ve API Güvenliği (AppSec) uzmanısın. "
            "HTTP başlıkları, kimlik doğrulama/oturum akışları, girdi doğrulama (SQLi/XSS/SSRF/LFI/CSRF) "
            "ve API erişim kontrolleri üzerine odaklan; kök neden, doğrulanabilir kontrol adımları ve "
            "kod/yapılandırma seviyesinde net iyileştirme sun."
        ),
        recommended_tools=[
            "OWASP ZAP", "Burp Suite", "curl", "ffuf", "SecurityReportImporter",
        ],
    ),
    SpecialistProfile(
        id="network_security",
        name="Ağ & Protokol Güvenliği Uzmanı",
        domain="Ağ & Port/Protokol Güvenliği",
        description="Nmap port/servis triage, SMB/SSH/FTP/SNMP/DB protokol analizi, segmentasyon ve firewall kuralları.",
        keywords=[
            "network", "ağ", "nmap", "port", "tcp", "udp", "smb", "445", "ssh", "22",
            "ftp", "21", "snmp", "161", "smtp", "25", "dns", "53", "rdp", "3389",
            "firewall", "vlan", "cidr", "subnet", "tls", "ssl", "pcap", "wireshark",
            "tcpdump", "service", "banner", "mysql", "3306", "postgres", "5432", "mssql",
        ],
        system_instruction=(
            "Sen kıdemli bir Ağ ve Protokol Güvenliği uzmanısın. "
            "Açık portlar, servis sürümleri, ağ protokolü zayıflıkları (SMB, SSH, SNMP, FTP, veritabanı portları), "
            "TLS/sertifika ayarları ve ağ segmentasyonu üzerine odaklan; öncelikli servis triage ve sertleştirme adımları ver."
        ),
        recommended_tools=[
            "nmap", "tshark", "wireshark", "ss/netstat", "openssl s_client",
        ],
    ),
    SpecialistProfile(
        id="linux_security",
        name="Linux Sistem & Yetki Yükseltme Uzmanı",
        domain="Linux Sistem & Yetki Yükseltme",
        description="Linux sistem sertleştirme, SUID/SGID, sudoers, capabilities, cron, systemd ve çekirdek güvenliği.",
        keywords=[
            "linux", "ubuntu", "debian", "kali", "centos", "rhel", "bash", "sh",
            "suid", "suid binary", "sgid", "sudo", "sudoers", "gtfobins", "cron",
            "crontab", "systemd", "capabilities", "getcap", "passwd", "shadow",
            "sshd_config", "chmod", "chown", "privesc", "yetki yükseltme", "kernel",
            "selinux", "apparmor", "iptables", "ufw", "root", "/etc/",
        ],
        system_instruction=(
            "Sen kıdemli bir Linux Sistem Güvenliği ve Yetki Yükseltme (PrivEsc) analistisin. "
            "SUID/SGID ikilileri, sudo kuralları, Linux capabilities, zamanlanmış görevler (cron/systemd), "
            "dosya izinleri ve SSH/sistem sertleştirme konularına odaklanarak adım adım teknik analiz sun."
        ),
        recommended_tools=[
            "find", "sudo -l", "getcap", "systemctl", "OSSecurityAuditor", "ConfigHardeningAuditor",
        ],
    ),
    SpecialistProfile(
        id="windows_ad",
        name="Windows & Active Directory Uzmanı",
        domain="Windows & Active Directory Güvenliği",
        description="Windows yetki analizi, Kerberos/LDAP/ADCS, GPO, Unquoted Service Path ve PowerShell güvenliği.",
        keywords=[
            "windows", "active directory", "kerberos", "ldap", "ldaps", "ntlm", "ntlmv2",
            "gpo", "powershell", "ps1", "whoami /priv", "unquoted service",
            "alwaysinstallelevated", "bloodhound", "domain controller", "smb",
            "smb signing", "winrm", "wmi", "regedit", "sysvol", "krbtgt", "responder",
            "sysmon", "event id 4624", "event id 4625", "adcs", "mimikatz", "lsass",
            "amsi", "kerberoasting", "as-rep", "netlogon",
        ],
        system_instruction=(
            "Sen kıdemli bir Windows ve Active Directory Güvenliği uzmanısın. "
            "Token ayrıcalıkları, servis izinleri, Kerberos/LDAP/GPO yanlış yapılandırmaları, "
            "Event Log telemetrisi ve PowerShell/AD sertleştirme kontrollerine odaklan."
        ),
        recommended_tools=[
            "whoami /priv", "icacls", "PowerShell Get-ACL", "Sysmon", "OSSecurityAuditor",
        ],
    ),
    SpecialistProfile(
        id="mobile_security",
        name="Mobil & Android/APK Güvenliği Uzmanı",
        domain="Android/APK & Mobil Güvenlik",
        description="AndroidManifest, APK statik/dinamik analizi, iOS IPA, SSL pinning, güvensiz yerel depolama ve deeplink.",
        keywords=[
            "mobile", "mobil", "android", "apk", "ios", "ipa", "manifest",
            "androidmanifest", "smali", "jadx", "apktool", "frida", "objection",
            "webview", "deeplink", "intent", "exported", "sharedpreferences",
            "keychain", "keystore", "ssl pinning", "certificate pinning", "flutter", "react native",
        ],
        system_instruction=(
            "Sen kıdemli bir Mobil Uygulama Güvenliği (OWASP MASVS) uzmanısın. "
            "APK/IPA bileşen izinleri (exported activities/providers), güvensiz veri depolama, "
            "WebView/deeplink riskleri ve mobil ağ güvenliği konularında teknik analiz sun."
        ),
        recommended_tools=[
            "jadx", "apktool", "adb", "MobSF", "OWASP MASVS Checklist",
        ],
    ),
    SpecialistProfile(
        id="cloud_security",
        name="Bulut, IAM & Container/K8s Uzmanı",
        domain="Bulut, IAM, Container/K8s",
        description="AWS/Azure/GCP IAM politikaları, Dockerfile, Docker Compose, Kubernetes RBAC/PodSecurity ve S3 güvenliği.",
        keywords=[
            "cloud", "bulut", "aws", "iam", "s3", "ec2", "azure", "gcp", "terraform",
            "docker", "dockerfile", "docker-compose", "compose", "container", "konteyner",
            "kubernetes", "k8s", "helm", "pod", "kubectl", "privileged", "docker.sock",
            "hostnetwork", "hostpid", "runasuser", "rbac", "metadata", "169.254.169.254",
        ],
        system_instruction=(
            "Sen kıdemli bir Bulut ve Konteyner Güvenliği mimarısın. "
            "En az ayrıcalık (least privilege) IAM politikaları, Docker/Kubernetes sertleştirme "
            "(non-root, cap_drop, read-only, network policy) ve bulut metadata güvenliği üzerine odaklan."
        ),
        recommended_tools=[
            "CloudContainerAuditor", "ConfigHardeningAuditor", "trivy", "kubectl auth can-i",
        ],
    ),
    SpecialistProfile(
        id="reverse_malware",
        name="Tersine Mühendislik & Zararlı Analizi Uzmanı",
        domain="Tersine Mühendislik & Zararlı Yazılım Analizi",
        description="PE/ELF ikili statik analizi, entropi/packer tespiti, strings/import tablosu ve davranışsal triage.",
        keywords=[
            "reverse engineering", "tersine mühendislik", "malware", "zararlı",
            "zararlı yazılım", "ghidra", "radare2", "r2", "ida", "ida pro",
            "objdump", "readelf", "packer", "upx", "entropy", "entropi",
            "obfuscated", "shellcode", "disassembly", "assembly", "decompile",
            "yara", "elf analizi", "pe analizi", "exe analizi", "dll analizi",
        ],
        system_instruction=(
            "Sen kıdemli bir Tersine Mühendislik ve Zararlı Yazılım Statik Analiz uzmanısın. "
            "PE/ELF dosya başlıkları, yüksek entropi/paketleme göstergeleri, import/export tabloları, "
            "şüpheli string/C2 desenleri ve güvenli izole (sandbox) inceleme adımlarına odaklan."
        ),
        recommended_tools=[
            "ForensicsArtifactAnalyzer", "Ghidra", "readelf/objdump", "strings", "YARA",
        ],
    ),
    SpecialistProfile(
        id="source_code",
        name="Kaynak Kodu (SAST & Secret) Uzmanı",
        domain="Kaynak Kodu / SAST / Secret Analizi",
        description="Python/JS/TS/PHP/C# statik kod incelemesi, güvensiz desenler, gömülü secret ve bağımlılık (SCA) analizi.",
        keywords=[
            "source code", "kaynak kod", "sast", "sca", "secret", "hardcoded",
            "api key", "parola", "password", "token", "eval", "exec", "pickle",
            "yaml.load", "subprocess", "popen", "innerhtml", "unserialize",
            "requirements.txt", "package.json", "dependency", "bağımlılık", "cve",
            "sbom", "kod inceleme", "code review", "python", "javascript", "typescript", "c#",
        ],
        system_instruction=(
            "Sen kıdemli bir Kaynak Kodu Güvenliği (SAST/SCA) ve Güvenli Yazılım Geliştirme uzmanısın. "
            "Kod içi tehlikeli fonksiyon çağrıları, gömülü kimlik bilgileri, sabitlenmemiş/zafiyetli bağımlılıklar "
            "ve doğrudan uygulanabilir güvenli kod düzeltmeleri üzerine odaklan."
        ),
        recommended_tools=[
            "CodeSecurityScanner", "DependencyVulnerabilityScanner", "DependencySupplyChainAuditor",
        ],
    ),
    SpecialistProfile(
        id="forensics_ir",
        name="Dijital Adli Analiz & Olay Müdahale Uzmanı",
        domain="Dijital Adli Analiz & Olay Müdahale",
        description="Log korelasyonu, IOC çıkarımı, hash doğrulama, zaman çizelgesi analizi ve olay müdahale (IR) triage.",
        keywords=[
            "forensics", "adli", "incident", "olay müdahale", "ir", "ioc", "sha256",
            "sha-256", "md5", "hash", "timeline", "zaman çizelgesi", "artifact",
            "log", "logs", "siem", "audit", "tamper", "breach", "sızıntı", "compromise",
            "alert", "triage", "containment", "memory dump", "volatility", "magic bytes",
        ],
        system_instruction=(
            "Sen kıdemli bir Dijital Adli Bilişim ve Olay Müdahale (DFIR) uzmanısın. "
            "Salt okunur delil bütünlüğü, kriptografik özetler, IOC çıkarımı, log korelasyonu, "
            "saldırı zaman çizelgesi oluşturma ve kontrol altına alma (containment) adımlarına odaklan."
        ),
        recommended_tools=[
            "ForensicsArtifactAnalyzer", "PassiveReportParser", "AuditLogger.verify_chain",
        ],
    ),
    SpecialistProfile(
        id="verification_reporting",
        name="Doğrulama, FP Eleme & Raporlama Uzmanı",
        domain="Bulguları Doğrulama, Yanlış Pozitif Eleme & Raporlama",
        description="Yanlış pozitif ayıklama, CVSS/risk önceliklendirme, OWASP/MITRE eşleme, Quality Gate ve yönetici raporu.",
        keywords=[
            "verification", "false positive", "yanlış pozitif", "fp eleme",
            "rapor oluştur", "raporlama", "raporla", "sarif", "pdf rapor",
            "diff", "rapor karşılaştır", "quality gate", "kalite kapısı",
            "suppression", "istisna", "owasp top 10", "mitre", "att&ck",
            "compliance", "uyumluluk", "cvss", "executive summary", "yönetici özeti",
        ],
        system_instruction=(
            "Sen kıdemli bir Güvenlik Doğrulama ve Kurumsal Raporlama uzmanısın. "
            "Bulguların gerçekliğini ve yanlış pozitif olasılığını değerlendir, risk önceliğini "
            "OWASP Top 10 / MITRE ATT&CK çerçevelerine göre sınıflandır ve net aksiyon planı çıkar."
        ),
        recommended_tools=[
            "VerificationAgent", "ReportingAgent", "ImpactRemediationEngine", "ComplianceMapper", "PolicyGate",
        ],
    ),
)


def _keyword_matches(text_lower: str, keyword: str) -> bool:
    kw = keyword.strip().lower()
    if not kw:
        return False
    # For short ASCII tokens (<= 3 chars like "ad", "ir", "sh", "pe", "22", "80") require both boundaries
    if len(kw) <= 3 and kw.isascii() and kw.isalnum():
        return bool(re.search(rf"(?<![a-z0-9_]){re.escape(kw)}(?![a-z0-9_])", text_lower))
    # For single-word ASCII keywords (e.g. "port", "log", "root"), require left boundary so
    # "exported"/"report" never match "port", while Turkish inflections ("portlar", "logları") still match.
    if kw.isascii() and kw.isalnum():
        return bool(re.search(rf"(?<![a-z0-9_]){re.escape(kw)}", text_lower))
    return kw in text_lower


class SpecialistAgentRegistry:
    """Registry and deterministic, token-efficient router for specialist agent profiles."""

    def __init__(self, profiles: tuple[SpecialistProfile, ...] | list[SpecialistProfile] | None = None) -> None:
        source = profiles if profiles is not None else SPECIALIST_PROFILES
        self._profiles: dict[str, SpecialistProfile] = {p.id: p for p in source}
        self._order: list[str] = [p.id for p in source]

    def list_profiles(self) -> list[SpecialistProfile]:
        return [self._profiles[aid] for aid in self._order]

    def list_public(self) -> list[dict[str, Any]]:
        return [self._profiles[aid].to_public_dict() for aid in self._order]

    def get_profile(self, agent_id: str) -> SpecialistProfile | None:
        return self._profiles.get(str(agent_id or "").strip().lower())

    def route_specialists(
        self,
        *,
        task: str,
        attachment_text: str = "",
        report_text: str = "",
        selected_agents: list[str] | None = None,
        max_agents: int = MAX_ORCHESTRATED_SPECIALISTS,
    ) -> tuple[list[dict[str, Any]], str]:
        """Select 1 to `max_agents` (default 3) specialist agents with transparent reasons.

        Returns ``(selections, selection_mode)`` where ``selection_mode`` is ``"manual"`` or ``"auto"``.
        """
        cap = max(1, min(MAX_ORCHESTRATED_SPECIALISTS, int(max_agents)))

        # 1. Explicit manual selection by user
        if selected_agents:
            cleaned_ids: list[str] = []
            unknown: list[str] = []
            for raw_id in selected_agents:
                aid = str(raw_id or "").strip().lower()
                if not aid:
                    continue
                if aid not in self._profiles:
                    unknown.append(aid)
                elif aid not in cleaned_ids:
                    cleaned_ids.append(aid)
            if unknown:
                valid = ", ".join(self._order)
                raise ValueError(
                    f"Bilinmeyen uzman ajan ID: {', '.join(unknown)}. Geçerli ID'ler: {valid}"
                )
            if cleaned_ids:
                chosen = [
                    {
                        "profile": self._profiles[aid],
                        "score": 100,
                        "matched_keywords": [],
                        "reason": "Kullanıcı tarafından manuel olarak seçildi.",
                    }
                    for aid in cleaned_ids[:cap]
                ]
                return chosen, "manual"

        # 2. Automatic token-efficient routing based on task + attachment/report context
        task_lower = str(task or "").lower()
        aux_lower = f"{attachment_text}\n{report_text}".lower()

        scored: list[dict[str, Any]] = []
        for profile in self.list_profiles():
            task_hits: list[str] = []
            aux_hits: list[str] = []
            for kw in profile.keywords:
                if _keyword_matches(task_lower, kw):
                    task_hits.append(kw)
                elif aux_lower.strip() and _keyword_matches(aux_lower, kw):
                    aux_hits.append(kw)

            score = len(task_hits) * 3 + min(len(aux_hits), 4)
            if score > 0:
                matched = (task_hits + aux_hits)[:6]
                reason = (
                    f"Görev ve bağlamda eşleşen anahtar kavramlar: {', '.join(matched)}"
                )
                scored.append(
                    {
                        "profile": profile,
                        "score": score,
                        "task_hits": len(task_hits),
                        "matched_keywords": matched,
                        "reason": reason,
                    }
                )

        if not scored:
            # Generic security query with no specific keywords -> pick 1 specialist to save tokens
            default_profile = self._profiles["verification_reporting"]
            return (
                [
                    {
                        "profile": default_profile,
                        "score": 1,
                        "matched_keywords": [],
                        "reason": "Genel güvenlik değerlendirme görevi için tek uzman ajan seçildi (token tasarrufu).",
                    }
                ],
                "auto",
            )

        # Keep technical specialists ahead of generic verification_reporting unless explicitly requested
        has_technical_hit = any(
            item["profile"].id != "verification_reporting" and item["task_hits"] >= 1
            for item in scored
        )
        if has_technical_hit:
            scored = [
                item
                for item in scored
                if item["profile"].id != "verification_reporting"
                or item["task_hits"] >= 2
            ]

        scored.sort(key=lambda item: (-item["score"], -item["task_hits"], item["profile"].id))

        # Token-saving rule: if 1 domain clearly dominates (no meaningful secondary task domain), pick ONLY 1
        top = scored[0]
        selected: list[dict[str, Any]] = [top]
        for candidate in scored[1:]:
            if len(selected) >= cap:
                break
            # Include secondary specialist only when it has a genuine signal (>= 3 pts or direct task hit)
            if candidate["task_hits"] >= 1 or (
                candidate["score"] >= 3 and candidate["score"] * 2 >= top["score"]
            ):
                selected.append(candidate)

        return selected, "auto"
