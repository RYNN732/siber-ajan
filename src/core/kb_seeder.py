"""Idempotent cybersecurity methodology seeder for the local KnowledgeBase."""

from __future__ import annotations

from typing import Any

from src.core.audit import AuditLogger
from src.core.memory import KnowledgeBase, MemoryEntry

SEEDER_SOURCE = "kb_seeder"

METHODOLOGY_ENTRIES: tuple[dict[str, str], ...] = (
    {
        "target": "methodology/owasp-web-top10",
        "rule_id": "METH-OWASP-IDOR",
        "content": (
            "OWASP A01 Broken Access Control / IDOR Analiz ve Doğrulama Metodolojisi: "
            "Nesne kimlikleri (ID, UUID, dosya adı) içeren tüm API uç noktalarında sunucu taraflı "
            "sahiplik (ownership) ve rol tabanlı yetkilendirme (RBAC/ABAC) kontrolünün yapıldığını doğrulayın. "
            "Yatay/dikey yetki sınırı testlerini yalnızca yetkili test hesaplarıyla yapın; çözüm olarak "
            "oturum kullanıcısı bağlamını her sorguda zorunlu kılın ve tahmin edilemez kimlikler kullanın."
        ),
    },
    {
        "target": "methodology/owasp-web-top10",
        "rule_id": "METH-OWASP-SQLI",
        "content": (
            "OWASP A03 Injection / SQLi Analiz ve Savunma Metodolojisi: "
            "Veritabanı sorgularında dize birleştirme (string concatenation / f-string) yerine "
            "parametreli sorgular (prepared statements) veya güvenli ORM bağlamaları kullanıldığını denetleyin. "
            "Hata mesajlarında SQL izi (stack trace) dönmediğini ve veritabanı kullanıcısının en az "
            "ayrıcalıkla (least privilege) çalıştığını doğrulayın."
        ),
    },
    {
        "target": "methodology/owasp-web-top10",
        "rule_id": "METH-OWASP-XSS",
        "content": (
            "OWASP A03 Cross-Site Scripting (XSS) Analiz ve Savunma Metodolojisi: "
            "Kullanıcı girdisinin HTML, öznitelik, JavaScript veya URL bağlamlarına yansıtıldığı "
            "noktalarda bağlama duyarlı kaçış (context-aware output encoding) uygulandığını kontrol edin. "
            "DOM üzerinde innerHTML yerine textContent kullanın; güçlü Content-Security-Policy (CSP) "
            "ve HttpOnly çerez bayraklarını zorunlu kılın."
        ),
    },
    {
        "target": "methodology/owasp-web-top10",
        "rule_id": "METH-OWASP-SSRF",
        "content": (
            "OWASP A10 Server-Side Request Forgery (SSRF) Analiz ve Savunma Metodolojisi: "
            "Sunucu tarafından dış URL/webhook/dosya getiren uç noktalarda hedef şema (yalnızca https), "
            "alan adı izin listesi (allowlist) ve DNS çözümleme sonrası dahili/loopback/metadata IP "
            "aralıklarının (127.0.0.0/8, 169.254.169.254, RFC1918) engellendiğini doğrulayın."
        ),
    },
    {
        "target": "methodology/owasp-web-top10",
        "rule_id": "METH-OWASP-AUTH",
        "content": (
            "OWASP A07 Identification & Authentication / Oturum Yönetimi Metodolojisi: "
            "Parola özetlemede Argon2id/bcrypt kullanımını, oturum çerezlerinde Secure/HttpOnly/SameSite "
            "bayraklarını, JWT imzası ve kısa ömürlü exp doğrulamasını, giriş uç noktalarında hız "
            "sınırlama (rate limiting) ve çok faktörlü kimlik doğrulamayı (MFA) kontrol edin."
        ),
    },
    {
        "target": "methodology/owasp-web-top10",
        "rule_id": "METH-OWASP-MISCONFIG",
        "content": (
            "OWASP A05 Security Misconfiguration Analiz ve Sertleştirme Metodolojisi: "
            "Üretim ortamlarında DEBUG modunun kapalı olduğunu, varsayılan kimlik bilgilerinin "
            "kaldırıldığını, gereksiz HTTP metodlarının/dizin listelemenin kapatıldığını ve "
            "Strict-Transport-Security, X-Content-Type-Options, X-Frame-Options başlıklarının aktif olduğunu doğrulayın."
        ),
    },
    {
        "target": "methodology/network-service-triage",
        "rule_id": "METH-NET-SERVICE-TRIAGE",
        "content": (
            "Ağ ve Servis Keşif Çıktısı (Nmap / Port / Servis Envanteri) Yorumlama Rehberi: "
            "Açık port listesini iş gereksinimleriyle karşılaştırıp gereksiz servisleri kapatın; "
            "servis sürüm banner'larından yaşam sonu (EOL) veya bilinen yamalanmamış yazılımları belirleyin; "
            "yönetim portlarını (SSH, RDP, DB) doğrudan dış erişim yerine VPN/bastion ve güvenlik duvarı "
            "segmentasyonu arkasına alın, şifresiz protokolleri TLS 1.2+/1.3 ile değiştirin."
        ),
    },
    {
        "target": "methodology/os-hardening",
        "rule_id": "METH-OS-LINUX-HARDENING",
        "content": (
            "Linux Sistem Sertleştirme ve Yetki Yükseltme Savunma Kontrol Listesi: "
            "1) sysctl: ASLR (kernel.randomize_va_space=2), ip_forward=0, ICMP redirect kapalı. "
            "2) sudoers: NOPASSWD ve aşırı geniş ALL=(ALL) ALL kurallarını kaldırın. "
            "3) Dosya & Cron: SUID/SGID ikililerini minimize edin, /tmp gibi yazılabilir dizinlerden "
            "cron çalıştırmayın. 4) SSH: PermitRootLogin no, PasswordAuthentication no. 5) auditd ve "
            "merkezi günlükleme etkinleştirin."
        ),
    },
    {
        "target": "methodology/os-hardening",
        "rule_id": "METH-OS-WINDOWS-HARDENING",
        "content": (
            "Windows Sistem Sertleştirme ve Yetki Yükseltme Savunma Kontrol Listesi: "
            "1) UAC (EnableLUA=1) ve Defender Tamper Protection açık olmalı. "
            "2) WDigest (UseLogonCredential=0) ve AutoAdminLogon=0 ile kimlik bilgisi önbelleklemesini kapatın. "
            "3) PowerShell: AllSigned/RemoteSigned politika, ScriptBlock Logging ve Constrained Language Mode uygulayın. "
            "4) Servis yollarının (ImagePath) tırnaklı ve yalnızca yönetici yazılabilir olduğunu doğrulayın; "
            "RDP erişimini NLA ve ağ segmentasyonu ile sınırlandırın."
        ),
    },
    {
        "target": "methodology/ctf-lab-workflow",
        "rule_id": "METH-LAB-WORKFLOW",
        "content": (
            "CTF ve Laboratuvar Güvenlik Değerlendirme Problem Çözme Akışı: "
            "1) Keşif & Kapsam Doğrulama: Yetkili kapsamı netleştir, pasif yapılandırma/log/kod ve servis "
            "envanterini topla. 2) Hipotez Oluşturma: Gözlenen bulguları OWASP/CWE sınıflarıyla eşleştir ve "
            "risk önceliğini belirle. 3) Güvenli Doğrulama: Yanlış pozitifleri ayıkla, zararsız kontrollerle "
            "kök nedeni kanıtla. 4) Raporlama & Savunma: Kanıt, etki, öncelikli çözüm önerisi ve doğrulama "
            "testlerini kayıt altına al."
        ),
    },
)


def seed_knowledge_base(
    knowledge_base: KnowledgeBase,
    audit_logger: AuditLogger | None = None,
) -> dict[str, Any]:
    """Idempotently seed high-trust methodology records (trust_score=1.0) into KnowledgeBase."""
    count_before = knowledge_base.count_entries()
    entry_ids: list[int] = []

    for spec in METHODOLOGY_ENTRIES:
        entry_id = knowledge_base.add_entry(
            MemoryEntry(
                category="methodology",
                target=spec["target"],
                rule_id=spec["rule_id"],
                content=spec["content"],
                source=SEEDER_SOURCE,
                trust_score=1.0,
            )
        )
        entry_ids.append(entry_id)

    count_after = knowledge_base.count_entries()
    inserted_count = max(0, count_after - count_before)
    updated_count = len(METHODOLOGY_ENTRIES) - inserted_count

    summary = {
        "entries_processed": len(METHODOLOGY_ENTRIES),
        "inserted_count": inserted_count,
        "updated_count": updated_count,
        "total_kb_entries": count_after,
        "rule_ids": [spec["rule_id"] for spec in METHODOLOGY_ENTRIES],
    }

    if audit_logger is not None:
        audit_logger.log_event(
            agent_name=SEEDER_SOURCE,
            action="kb_seed",
            target=str(knowledge_base.db_path),
            status="COMPLETED",
            details={
                "entries_processed": summary["entries_processed"],
                "inserted_count": inserted_count,
                "updated_count": updated_count,
                "total_kb_entries": count_after,
            },
        )

    return summary
