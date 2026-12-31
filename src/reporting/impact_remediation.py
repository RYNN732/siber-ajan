"""Offline defensive Threat & Impact Modeling and Code-Level Remediation Engine.

Produces conceptual threat scenarios, data/privilege impact assessments, compound risk
correlations, and secure code remediation guidance without generating offensive payloads.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from src.core.security_guard import SecurityGuard
from src.reporting.compliance_mapper import ComplianceMapper
from src.reporting.diff_engine import ReportDiffEngine, _normalize_severity

# Defensive knowledge catalog keyed by normalized vulnerability category
_CATEGORY_PLAYBOOKS: dict[str, dict[str, Any]] = {
    "sqli": {
        "title": "SQL Enjeksiyonu (Veritabanı Sorgu Manipülasyonu)",
        "threat_scenario": (
            "Giriş vektörü (HTTP parametresi veya form alanı) doğrudan dinamik SQL sorgusuna "
            "birleştirildiğinde, kötü niyetli bir aktör sorgu mantığını değiştirerek yetkisiz "
            "okuma, kimlik doğrulama atlatma veya kayıt manipülasyonu gerçekleştirebilir."
        ),
        "data_and_access_impact": {
            "readable_data": "Kullanıcı hesapları, parola özetleri, müşteri/işlem tabloları ve uygulama yapılandırması.",
            "modifiable_assets": "Veritabanı kayıtları, yetki rolleri ve bütünlük kritik iş verileri.",
            "affected_privilege_scope": "Veritabanı bağlantı kullanıcısının sahip olduğu tüm şema ve tablolar.",
            "cia_impact": {"confidentiality": "HIGH", "integrity": "HIGH", "availability": "MEDIUM"},
        },
        "remediation_plan": {
            "steps": [
                "Dinamik string birleştirme veya f-string yerine tüm sorgularda parametreli sorgu (prepared statement) kullanın.",
                "ORM katmanı kullanıyorsanız ham SQL çağrılarını kaldırın ve sıkı tip/şema doğrulaması ekleyin.",
                "Veritabanı uygulama kullanıcısını en az ayrıcalık (least privilege) ilkesiyle kısıtlayın.",
            ],
            "secure_code_example": (
                "# Güvenli parametreli sorgu örneği (Python DB-API / SQLite)\n"
                "cursor.execute(\n"
                '    "SELECT id, username FROM users WHERE email = ?",\n'
                "    (user_email,),\n"
                ")"
            ),
            "verification_checklist": [
                "Statik analizde (SAST) dinamik SQL birleştirme kuralının 0 bulgu verdiğini doğrulayın.",
                "Özel karakter içeren (tek tırnak, noktalı virgül) birim testlerin güvenli biçimde veri olarak işlendiğini test edin.",
            ],
        },
    },
    "xss": {
        "title": "Siteler Arası Betik Çalıştırma (XSS / DOM Güvenliği)",
        "threat_scenario": (
            "Doğrulanmamış veya kaçışlanmamış kullanıcı girdisi DOM ya da HTML yanıtına ham biçimde "
            "aktarıldığında, istemci tarayıcısı bağlamında istenmeyen betik yürütülmesi ve oturum "
            "bağlamının suistimal edilmesi riski doğar."
        ),
        "data_and_access_impact": {
            "readable_data": "Tarayıcı DOM içeriği, CSRF belirteçleri ve HttpOnly olmayan oturum/depolama verileri.",
            "modifiable_assets": "Kullanıcı arayüzü içeriği ve oturum sahibi adına gerçekleştirilen uygulama işlemleri.",
            "affected_privilege_scope": "Etkilenen kullanıcının (özellikle yönetici oturumlarının) web uygulama yetkileri.",
            "cia_impact": {"confidentiality": "HIGH", "integrity": "MEDIUM", "availability": "LOW"},
        },
        "remediation_plan": {
            "steps": [
                "DOM güncellemelerinde ham HTML yerleştirme yerine güvenli metin ataması (textContent) kullanın.",
                "Şablon motorlarında bağlama duyarlı otomatik kaçışlama (auto-escaping) ve sıkı Content-Security-Policy (CSP) uygulayın.",
                "Oturum çerezlerini HttpOnly, Secure ve SameSite=Strict bayraklarıyla koruyun.",
            ],
            "secure_code_example": (
                "// Güvenli DOM metin işleme örneği (JavaScript)\n"
                "const node = document.getElementById('output');\n"
                "node.textContent = userInput;"
            ),
            "verification_checklist": [
                "HTML etiketleri içeren girdilerin tarayıcıda düz metin olarak görüntülendiğini doğrulayın.",
                "CSP ve HttpOnly çerez başlıklarının tüm yanıtlarda aktif olduğunu kontrol edin.",
            ],
        },
    },
    "cmd_injection": {
        "title": "Komut / Kod Yürütme Zafiyeti",
        "threat_scenario": (
            "Dış kaynaklı girdi işletim sistemi kabuğuna veya dinamik kod yorumlayıcısına "
            "iletildiğinde, uygulama süreç bağlamında istenmeyen sistem komutlarının çalıştırılması "
            "ve sunucu kontrolünün kaybedilmesi riski oluşur."
        ),
        "data_and_access_impact": {
            "readable_data": "Uygulama kaynak kodları, ortam değişkenleri (.env), yerel yapılandırma ve gizli anahtarlar.",
            "modifiable_assets": "Uygulama dosyaları, servis yapılandırmaları ve çalışma zamanı süreçleri.",
            "affected_privilege_scope": "Uygulama servisinin çalıştığı işletim sistemi veya konteyner kullanıcısı yetkileri.",
            "cia_impact": {"confidentiality": "HIGH", "integrity": "HIGH", "availability": "HIGH"},
        },
        "remediation_plan": {
            "steps": [
                "Dinamik kod yorumlama çağrılarını kaldırın; veri ayrıştırma için ast.literal_eval veya JSON şemaları kullanın.",
                "Harici araç çağrılarında kabuk yorumlayıcısını kapatın (argüman listesi + shell kapalı) ve izinli değer listesi (allowlist) uygulayın.",
                "Uygulamayı ayrıcalıksız (non-root) ve salt okunur dosya sistemli bir konteynerde çalıştırın.",
            ],
            "secure_code_example": (
                "# Güvenli alt süreç çağrısı (kabuk kapalı + sabit argüman listesi)\n"
                "import subprocess\n"
                "result = subprocess.run(\n"
                '    ["/usr/bin/sha256sum", safe_file_path],\n'
                "    shell=False,\n"
                "    check=True,\n"
                "    capture_output=True,\n"
                "    text=True,\n"
                "    timeout=10,\n"
                ")"
            ),
            "verification_checklist": [
                "Kod tabanında kabuk tabanlı komut çalıştırma çağrısı kalmadığını SAST ile doğrulayın.",
                "İzinli liste dışındaki girdilerin 400/ValidationError ile reddedildiğini birim testle kanıtlayın.",
            ],
        },
    },
    "lfi_traversal": {
        "title": "Dizin Geçişi (Path Traversal) / Dinamik Dosya Dahil Etme",
        "threat_scenario": (
            "Dosya yolu parametresi kök dizin sınırına sabitlenmeden açıldığında, kötü niyetli bir "
            "aktör üst dizin geçişleriyle uygulama dizini dışındaki hassas yapılandırma dosyalarına "
            "erişebilir."
        ),
        "data_and_access_impact": {
            "readable_data": "Ortam değişkenleri (.env), özel anahtarlar, uygulama logları ve sistem yapılandırma dosyaları.",
            "modifiable_assets": "Yazma izni varsa dosya sistemi bütünlüğü ve yapılandırma dosyaları.",
            "affected_privilege_scope": "Uygulama sürecinin işletim sisteminde okuma iznine sahip olduğu tüm dosya yolları.",
            "cia_impact": {"confidentiality": "HIGH", "integrity": "MEDIUM", "availability": "LOW"},
        },
        "remediation_plan": {
            "steps": [
                "Yalnızca önceden tanımlı izinli dosya adlarını veya veritabanı ID eşlemesini kabul edin.",
                "Dosya yolunu kanonik hale getirip (Path.resolve) izinli temel dizin içinde kaldığını relative_to() ile doğrulayın.",
                "Ayırıcı karakterler ('/', '\\\\', '..' ve null byte) içeren dosya adlarını giriş katmanında reddedin.",
            ],
            "secure_code_example": (
                "# Güvenli dizin sınırı doğrulaması (Python pathlib)\n"
                "from pathlib import Path\n"
                "base_dir = Path('/app/reports').resolve()\n"
                "candidate = (base_dir / Path(filename).name).resolve()\n"
                "candidate.relative_to(base_dir)  # Dizin dışına çıkarsa ValueError fırlatır"
            ),
            "verification_checklist": [
                "Üst dizin karakterleri içeren test isteklerinin HTTP 400 ile engellendiğini doğrulayın.",
                "Sembolik bağ (symlink) ile temel dizin dışına çıkışın reddedildiğini kontrol edin.",
            ],
        },
    },
    "hardcoded_secret": {
        "title": "Kaynak Kodda Gömülü Gizli Bilgi / Kimlik Bilgisi Sızıntısı",
        "threat_scenario": (
            "API anahtarları, parolalar veya özel belirteçler kaynak kodda düz metin olarak "
            "tutulduğunda, depoya erişen herhangi bir aktör veya log sızıntısı bu kimlik bilgileriyle "
            "doğrudan yetkili servislere erişebilir."
        ),
        "data_and_access_impact": {
            "readable_data": "İlgili API, bulut hesabı veya veritabanındaki tüm yetkili kayıtlar ve kaynaklar.",
            "modifiable_assets": "Sızan kimlik bilgisinin yetki alanındaki servis yapılandırmaları ve veriler.",
            "affected_privilege_scope": "Anahtarın tanımlı olduğu harici API, veritabanı veya yönetici hesabı yetkileri.",
            "cia_impact": {"confidentiality": "HIGH", "integrity": "HIGH", "availability": "MEDIUM"},
        },
        "remediation_plan": {
            "steps": [
                "Sızmış anahtar, token veya parolayı derhal iptal edin (revoke) ve yeni kimlik bilgisiyle değiştirin (rotate).",
                "Gizli bilgileri kaynak koddan çıkarıp ortam değişkenlerine (.env) veya kurumsal gizli anahtar kasasına taşıyın.",
                "Git geçmişini tarayın ve CI/CD hattında otomatik secret tarama kapısı zorunlu kılın.",
            ],
            "secure_code_example": (
                "# Güvenli ortam değişkeni üzerinden kimlik bilgisi okuma\n"
                "import os\n"
                "api_credential = os.environ['SERVICE_API_KEY']  # Kodda sabit değer tutulmaz"
            ),
            "verification_checklist": [
                "Eski anahtarın geçersiz kılındığını ve yeni anahtarın yalnızca gizli ortamda tanımlı olduğunu doğrulayın.",
                ".gitignore ve .dockerignore dosyalarının .env dosyasını dışladığını kontrol edin.",
            ],
        },
    },
    "sca_dependency": {
        "title": "Zafiyetli veya Sabitlenmemiş Üçüncü Taraf Bağımlılık (SCA)",
        "threat_scenario": (
            "Bilinen CVE barındıran eski kütüphaneler veya sürüm sabitlenmemiş paketler kullanıldığında, "
            "uygulama bilinen açıklara veya tedarik zinciri üzerinden beklenmedik sürüm değişikliklerine "
            "maruz kalır."
        ),
        "data_and_access_impact": {
            "readable_data": "Etkilenen kütüphanenin işlediği oturum, ağ trafiği veya bellek içi uygulama verileri.",
            "modifiable_assets": "Bağımlılık zinciri bütünlüğü ve derleme ortamı güvenilirliği.",
            "affected_privilege_scope": "Uygulama çalışma zamanı ve CI/CD derleme hattı.",
            "cia_impact": {"confidentiality": "MEDIUM", "integrity": "HIGH", "availability": "MEDIUM"},
        },
        "remediation_plan": {
            "steps": [
                "Zafiyetli paketleri güvenlik yaması içeren en güncel kararlı sürüme yükseltin.",
                "requirements.txt ve package.json dosyalarında tüm bağımlılıkları kesin sürümlerle (==) sabitleyin.",
                "Her PR/merge işleminde çevrimdışı SCA taraması ve SBOM üretimini otomatikleştirin.",
            ],
            "secure_code_example": (
                "# requirements.txt sürüm sabitleme örneği\n"
                "fastapi==0.170.8\n"
                "PyYAML==6.0.5"
            ),
            "verification_checklist": [
                "SCA tarayıcısının 0 High/Medium CVE ve 0 sabitlenmemiş bağımlılık döndürdüğünü doğrulayın.",
                "Yükseltme sonrası tüm birim ve entegrasyon testlerinin geçtiğini teyit edin.",
            ],
        },
    },
    "ssl_crypto": {
        "title": "TLS/SSL Sertifika Doğrulama Atlatma veya Zayıf Kriptografi",
        "threat_scenario": (
            "Sertifika doğrulaması devre dışı bırakıldığında veya zayıf kriptografik algoritmalar "
            "kullanıldığında, ağ yolundaki bir aktör iletişimi dinleyebilir veya araya girerek "
            "(MitM) veri bütünlüğünü bozabilir."
        ),
        "data_and_access_impact": {
            "readable_data": "Ağ üzerinden aktarılan kimlik bilgileri, oturum anahtarları ve hassas iş verileri.",
            "modifiable_assets": "İstemci-sunucu arasındaki aktarım halindeki API yanıtları ve komutlar.",
            "affected_privilege_scope": "Ağ iletişimi katmanı ve bağlantıyı kullanan uygulama oturumları.",
            "cia_impact": {"confidentiality": "HIGH", "integrity": "HIGH", "availability": "LOW"},
        },
        "remediation_plan": {
            "steps": [
                "Tüm istemci bağlantılarında TLS sertifika ve hostname doğrulamasını zorunlu tutun.",
                "Zayıf özetleme/şifreleme yerine modern standartları (TLS 1.2+, SHA-256, PBKDF2/Argon2) kullanın.",
            ],
            "secure_code_example": (
                "# Güvenli TLS doğrulamalı HTTP istemci örneği (Python httpx)\n"
                "import httpx\n"
                "resp = httpx.get('https://api.example.org/health', verify=True, timeout=5.0)"
            ),
            "verification_checklist": [
                "Geçersiz/kendinden imzalı sertifikalı bir test uç noktasına bağlantının reddedildiğini doğrulayın.",
            ],
        },
    },
    "deserialization": {
        "title": "Güvensiz Seriden Çıkarma (Insecure Deserialization)",
        "threat_scenario": (
            "Güvenilmeyen veri akışları güvenli olmayan seriden çıkarma motorlarından geçirildiğinde, "
            "nesne oluşturma sırasında beklenmedik yan etkiler veya uygulama bütünlüğünün bozulması "
            "riski doğar."
        ),
        "data_and_access_impact": {
            "readable_data": "Uygulama belleğindeki veriler ve servis erişim alanındaki gizli dosyalar.",
            "modifiable_assets": "Uygulama nesne durumu ve çalışma zamanı güvenliği.",
            "affected_privilege_scope": "Uygulama servisinin çalıştığı işletim sistemi yetki düzeyi.",
            "cia_impact": {"confidentiality": "HIGH", "integrity": "HIGH", "availability": "HIGH"},
        },
        "remediation_plan": {
            "steps": [
                "Güvenilmeyen veriler için ikili nesne seriden çıkarma yerine şema doğrulamalı JSON kullanın.",
                "YAML ayrıştırmasında yalnızca yaml.safe_load() kullanın.",
            ],
            "secure_code_example": (
                "# Güvenli YAML ve JSON veri ayrıştırma\n"
                "import yaml\n"
                "config_data = yaml.safe_load(raw_yaml_text)"
            ),
            "verification_checklist": [
                "Güvensiz seriden çıkarma çağrılarının tamamının kaldırıldığını SAST ile doğrulayın.",
            ],
        },
    },
    "misconfig": {
        "title": "Güvenlik Yapılandırma Hatası / Aşırı Yetki",
        "threat_scenario": (
            "Hata ayıklama modunun açık bırakılması, root/ayrıcalıklı konteyner çalıştırılması, "
            "geniş CORS/IAM izinleri veya eksik güvenlik başlıkları saldırı yüzeyini genişleterek "
            "bilgi sızıntısına veya yatay/dikey yetki genişlemesine zemin hazırlar."
        ),
        "data_and_access_impact": {
            "readable_data": "Sistem yapılandırması, yığın izleri (stack trace), servis sürümleri ve erişim politikaları.",
            "modifiable_assets": "Konteyner/bulut kaynakları ve servis çalışma parametreleri.",
            "affected_privilege_scope": "Yanlış yapılandırılmış servis, konteyner veya bulut IAM rolü kapsamı.",
            "cia_impact": {"confidentiality": "MEDIUM", "integrity": "MEDIUM", "availability": "MEDIUM"},
        },
        "remediation_plan": {
            "steps": [
                "Üretim ortamında hata ayıklama (debug) modunu kapatın ve servisleri yalnızca gerekli arayüze (127.0.0.1) bağlayın.",
                "Konteyner ve bulut rollerinde en az ayrıcalık ilkesini (non-root USER, cap_drop: ALL, kısıtlı IAM/CORS) uygulayın.",
                "Güvenlik başlıklarını (X-Frame-Options, X-Content-Type-Options, Referrer-Policy) tüm yanıtlarda zorunlu kılın.",
            ],
            "secure_code_example": (
                "# Sertleştirilmiş konteyner ve uygulama örneği\n"
                "# Dockerfile: USER appuser\n"
                "# FastAPI / Flask: debug=False, host='127.0.0.1'"
            ),
            "verification_checklist": [
                "ConfigHardeningAuditor ve CloudContainerAuditor taramalarının 0 High/Medium bulgu verdiğini doğrulayın.",
            ],
        },
    },
}

_CATEGORY_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"SQLI|SQL[-_ ]?INJECT|\bCWE-89\b", re.IGNORECASE), "sqli"),
    (re.compile(r"XSS|INNERHTML|DANGEROUSLYSETINNERHTML|\bCWE-79\b", re.IGNORECASE), "xss"),
    (
        re.compile(
            r"CMD[-_ ]?INJECT|COMMAND[-_ ]?INJECT|POPEN|EXEC|EVAL|SHELL|PROCESS[-_ ]?START|NEW[-_ ]?FUNCTION|\bCWE-78\b|\bCWE-95\b",
            re.IGNORECASE,
        ),
        "cmd_injection",
    ),
    (re.compile(r"LFI|RFI|TRAVERSAL|\bCWE-22\b|\bCWE-98\b", re.IGNORECASE), "lfi_traversal"),
    (
        re.compile(
            r"SECRET|HARDCODED|API[-_ ]?KEY|PASSWORD|TOKEN|CREDENTIAL|CONN[-_ ]?STR|PRIVATE[-_ ]?KEY|\bCWE-798\b",
            re.IGNORECASE,
        ),
        "hardcoded_secret",
    ),
    (re.compile(r"SCA-|DEPS?-|VULN[-_ ]?PKG|KNOWN[-_ ]?VULNERABLE|UNPINNED|OUTDATED|CVE-|\bCWE-1104\b", re.IGNORECASE), "sca_dependency"),
    (re.compile(r"SSL|TLS|CERT|CRYPTO|\bCWE-295\b", re.IGNORECASE), "ssl_crypto"),
    (re.compile(r"PICKLE|UNSERIALIZE|YAML[-_ ]?LOAD|DESERIAL|\bCWE-502\b", re.IGNORECASE), "deserialization"),
)


class ImpactRemediationEngine:
    """Offline threat modeling, data/access impact analysis, compound risk, and remediation engine."""

    def __init__(self, security_guard: SecurityGuard | None = None) -> None:
        self.security_guard = security_guard or SecurityGuard()
        self._compliance_mapper = ComplianceMapper(security_guard=self.security_guard)

    def _redact(self, value: Any) -> str:
        if value is None:
            return ""
        return self.security_guard.redact_secrets(str(value)).strip()

    @staticmethod
    def classify_category(finding: dict[str, Any]) -> str:
        combined = " ".join(
            str(finding.get(k) or "")
            for k in ("rule_id", "cwe", "message", "description")
        )
        for pattern, category in _CATEGORY_PATTERNS:
            if pattern.search(combined):
                return category
        return "misconfig"

    def _detect_compound_risks(self, categories_present: set[str]) -> list[dict[str, Any]]:
        """Identify elevated compound risks when multiple weakness classes coexist in one project."""
        compounds: list[dict[str, Any]] = []

        if "hardcoded_secret" in categories_present and (
            "misconfig" in categories_present or "lfi_traversal" in categories_present
        ):
            compounds.append(
                {
                    "id": "COMPOUND-SECRET-EXPOSURE",
                    "severity": "high",
                    "title": "Gömülü Gizli Bilgi + Yapılandırma/Dosya Erişim Zafiyeti (Bileşik Risk)",
                    "description": (
                        "Kaynak kodda veya yapılandırmada gömülü kimlik bilgilerinin bulunması, "
                        "dosya okuma ya da aşırı yetkili servis yapılandırmasıyla birleştiğinde "
                        "doğrudan yetkili sistem erişimi ve yanal hareket (lateral movement) riskini "
                        "önemli ölçüde artırır."
                    ),
                    "priority_action": (
                        "Öncelikle sızan tüm anahtar/parolaları geçersiz kılıp değiştirin, ardından "
                        "dosya erişimi ve servis yapılandırma sınırlarını daraltın."
                    ),
                }
            )

        if "sqli" in categories_present and (
            "hardcoded_secret" in categories_present or "misconfig" in categories_present
        ):
            compounds.append(
                {
                    "id": "COMPOUND-DB-PRIVILEGE-ESCALATION",
                    "severity": "high",
                    "title": "SQL Enjeksiyonu + Zayıf Kimlik/Yapılandırma (Veri Bütünlüğü Riski)",
                    "description": (
                        "Veritabanı sorgu enjeksiyonu ile aşırı yetkili veritabanı hesabı veya "
                        "gömülü kimlik bilgileri bir araya geldiğinde, tüm uygulama verilerinin "
                        "okunması ve yetki kayıtlarının değiştirilmesi riski kritik düzeye çıkar."
                    ),
                    "priority_action": (
                        "Tüm SQL sorgularını parametreli hale getirin ve veritabanı kullanıcısının "
                        "yetkilerini yalnızca gerekli tablolara indirin."
                    ),
                }
            )

        if "lfi_traversal" in categories_present and (
            "cmd_injection" in categories_present or "deserialization" in categories_present
        ):
            compounds.append(
                {
                    "id": "COMPOUND-FILE-TO-EXECUTION",
                    "severity": "high",
                    "title": "Dosya Erişim Zafiyeti + Kod Yürütme/Seriden Çıkarma Riski",
                    "description": (
                        "Dizin geçişi veya dinamik dosya dahil etme zafiyetinin kod yürütme ya da "
                        "güvensiz seriden çıkarma ile aynı bileşende bulunması, sistem düzeyinde "
                        "bütünlük kaybı etki alanını genişletir."
                    ),
                    "priority_action": (
                        "Dosya yollarını kanonik temel dizine kilitleyin ve dinamik kod/nesne "
                        "yorumlayıcı çağrılarını tamamen kaldırın."
                    ),
                }
            )

        if "sca_dependency" in categories_present and (
            "xss" in categories_present or "sqli" in categories_present or "cmd_injection" in categories_present
        ):
            compounds.append(
                {
                    "id": "COMPOUND-SUPPLY-CHAIN-APP-EXPOSURE",
                    "severity": "medium",
                    "title": "Uygulama Zafiyeti + Zafiyetli/Sabitlenmemiş Bağımlılıklar",
                    "description": (
                        "Uygulama katmanındaki giriş doğrulama eksiklikleri, güncel olmayan "
                        "bağımlılıklarla birleştiğinde çok katmanlı savunmayı (defense-in-depth) "
                        "zayıflatır ve yama yönetimini zorlaştırır."
                    ),
                    "priority_action": (
                        "Kritik uygulama zafiyetlerini kapatırken bağımlılık sürümlerini sabitleyip "
                        "yamalı sürümlere yükseltin."
                    ),
                }
            )

        return compounds

    def analyze_findings(
        self,
        findings: list[dict[str, Any]],
        *,
        target: str = "",
    ) -> dict[str, Any]:
        """Analyze verified High and Medium findings into threat, impact, compound risk, and remediation."""
        items: list[dict[str, Any]] = []
        categories_present: set[str] = set()

        for raw in findings:
            if not isinstance(raw, dict) or raw.get("verified", True) is False:
                continue

            sev = _normalize_severity(raw.get("severity"))
            if sev not in {"high", "medium"}:
                continue

            category = self.classify_category(raw)
            categories_present.add(category)
            playbook = _CATEGORY_PLAYBOOKS.get(category, _CATEGORY_PLAYBOOKS["misconfig"])
            compliance = self._compliance_mapper.map_finding(raw)

            rule_id = self._redact(raw.get("rule_id") or "SEC-FINDING")
            location = self._redact(
                raw.get("file") or raw.get("url") or raw.get("component") or target or "-"
            ).replace("\\", "/")
            line_val = raw.get("line")
            loc_display = f"{location}:{line_val}" if line_val else location
            message = self._redact(raw.get("message") or raw.get("description") or "")

            items.append(
                {
                    "rule_id": rule_id,
                    "severity": sev,
                    "location": loc_display,
                    "category": category,
                    "title": playbook["title"],
                    "message": message,
                    "compliance": compliance,
                    "threat_scenario": self._redact(playbook["threat_scenario"]),
                    "data_and_access_impact": playbook["data_and_access_impact"],
                    "remediation_plan": playbook["remediation_plan"],
                }
            )

        # Prioritize High before Medium
        items.sort(key=lambda x: (0 if x["severity"] == "high" else 1, x["rule_id"], x["location"]))
        compound_risks = self._detect_compound_risks(categories_present)

        return {
            "target": self._redact(target),
            "analyzed_count": len(items),
            "high_count": sum(1 for i in items if i["severity"] == "high"),
            "medium_count": sum(1 for i in items if i["severity"] == "medium"),
            "compound_risks": compound_risks,
            "items": items,
        }

    def analyze_report_file(self, report_path: str | Path) -> dict[str, Any]:
        """Load verified findings from a saved .md or .json report and run impact/remediation analysis."""
        path = Path(report_path)
        diff_engine = ReportDiffEngine(security_guard=self.security_guard)
        target, findings = diff_engine.load_report_findings(path)
        result = self.analyze_findings(findings, target=target or path.name)
        result["report_name"] = self._redact(path.name)
        return result
