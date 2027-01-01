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
    "csrf": {
        "title": "Siteler Arası İstek Sahteciliği (CSRF / Anti-CSRF Eksikliği)",
        "threat_scenario": (
            "Durum değiştiren form veya API uç noktaları benzersiz bir Anti-CSRF belirteci ile "
            "korunmadığında, oturum açmış kullanıcı başka bir sitedeki zararlı bir sayfayı ziyaret "
            "ettiğinde tarayıcısı oturum çerezleriyle birlikte yetkisiz istek gönderebilir."
        ),
        "data_and_access_impact": {
            "readable_data": "Doğrudan veri okuma sınırlıdır ancak oturum bağlamında hassas aksiyonlar tetiklenebilir.",
            "modifiable_assets": "Kullanıcı hesap ayarları, şifre/e-posta değişikliği, form gönderimleri ve yetkili işlemler.",
            "affected_privilege_scope": "Oturumu açık olan kullanıcının (özellikle yönetici hesaplarının) uygulama yetkileri.",
            "cia_impact": {"confidentiality": "LOW", "integrity": "HIGH", "availability": "LOW"},
        },
        "remediation_plan": {
            "steps": [
                "Durum değiştiren tüm POST/PUT/DELETE formlarına oturum bazlı kriptografik Anti-CSRF token (Synchronizer Token Pattern) ekleyin ve sunucu tarafında doğrulayın.",
                "Oturum çerezlerinde SameSite=Strict (veya uyumluluk gerekiyorsa SameSite=Lax), HttpOnly ve Secure bayraklarını etkinleştirin.",
                "Hassas uç noktalarda Origin ve Referer başlıklarının kendi domaininizle eşleştiğini doğrulayın.",
            ],
            "secure_code_example": (
                "# Güvenli Anti-CSRF doğrulama + SameSite çerez örneği\n"
                "response.set_cookie('session_id', token, httponly=True, secure=True, samesite='Strict')\n"
                "# Form: <input type='hidden' name='csrf_token' value='{{ csrf_token }}'>\n"
                "# Sunucu: hmac.compare_digest(form_token, session['csrf_token'])"
            ),
            "verification_checklist": [
                "CSRF token olmadan veya geçersiz token ile gönderilen POST isteğinin HTTP 403 döndüğünü doğrulayın.",
                "Set-Cookie başlığında SameSite=Strict/Lax bulunduğunu kontrol edin.",
            ],
        },
    },
    "csp_header": {
        "title": "Eksik veya Zayıf Content-Security-Policy (CSP) Başlığı",
        "threat_scenario": (
            "Content-Security-Policy başlığı tanımlanmadığında veya 'unsafe-inline'/'*' içerdiğinde, "
            "tarayıcı sayfa içinde yüklenen yetkisiz betikleri, harici kaynakları veya veri enjeksiyonlarını "
            "engelleyemez ve XSS etki alanı genişler."
        ),
        "data_and_access_impact": {
            "readable_data": "Tarayıcı DOM içeriği ve istemci tarafındaki oturum/uygulama verileri.",
            "modifiable_assets": "Kullanıcı arayüzü davranışı ve istemci tarafı kaynak yükleme güvenliği.",
            "affected_privilege_scope": "Uygulamayı kullanan tüm istemci tarayıcı oturumları.",
            "cia_impact": {"confidentiality": "MEDIUM", "integrity": "MEDIUM", "availability": "LOW"},
        },
        "remediation_plan": {
            "steps": [
                "Tüm HTML yanıtlarına sıkı bir Content-Security-Policy (CSP) başlığı ekleyin.",
                "'unsafe-inline' ve 'unsafe-eval' direktiflerini kaldırıp nonce veya SHA-256 hash tabanlı betik izinleri kullanın.",
                "object-src 'none', base-uri 'self' ve frame-ancestors 'none' direktifleriyle derinlemesine savunma sağlayın.",
            ],
            "secure_code_example": (
                "# Güvenli HTTP CSP başlığı örneği (Nginx / FastAPI Middleware)\n"
                "Content-Security-Policy: default-src 'self'; script-src 'self'; "
                "style-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none';"
            ),
            "verification_checklist": [
                "HTTP yanıt başlıklarında Content-Security-Policy başlığının mevcut ve 'unsafe-inline' içermediğini doğrulayın.",
            ],
        },
    },
    "clickjacking": {
        "title": "Clickjacking Koruması Eksikliği (X-Frame-Options / frame-ancestors)",
        "threat_scenario": (
            "Sayfa harici bir site tarafından görünmez bir <iframe> içine yerleştirilebildiğinde, "
            "kullanıcı farkında olmadan uygulama içindeki kritik butonlara tıklamaya yönlendirilebilir."
        ),
        "data_and_access_impact": {
            "readable_data": "Doğrudan veri okuma yoktur; kullanıcı etkileşimi suistimal edilir.",
            "modifiable_assets": "Kullanıcı adına tetiklenen tek tıkla uygulama aksiyonları ve ayar değişiklikleri.",
            "affected_privilege_scope": "Oturum açmış istemci kullanıcısının arayüz yetkileri.",
            "cia_impact": {"confidentiality": "LOW", "integrity": "MEDIUM", "availability": "LOW"},
        },
        "remediation_plan": {
            "steps": [
                "Tüm HTTP yanıtlarına 'X-Frame-Options: DENY' (veya kendi içi gömme gerekiyorsa SAMEORIGIN) başlığı ekleyin.",
                "Modern tarayıcılar için 'Content-Security-Policy: frame-ancestors \"none\"' direktifini tanımlayın.",
            ],
            "secure_code_example": (
                "# Clickjacking savunma başlıkları\n"
                "X-Frame-Options: DENY\n"
                "Content-Security-Policy: frame-ancestors 'none'"
            ),
            "verification_checklist": [
                "Yanıt başlıklarında hem X-Frame-Options hem CSP frame-ancestors bulunduğunu kontrol edin.",
            ],
        },
    },
    "mixed_content": {
        "title": "Karma İçerik (Mixed Content — HTTPS İçinde HTTP Kaynak)",
        "threat_scenario": (
            "HTTPS ile sunulan bir sayfa şifresiz HTTP üzerinden betik, stil veya görsel yüklediğinde, "
            "ağ yolundaki bir aktör bu kaynakları değiştirerek sayfa bütünlüğünü bozabilir veya "
            "kullanıcı trafiğini izleyebilir."
        ),
        "data_and_access_impact": {
            "readable_data": "Şifresiz HTTP alt isteklerindeki başlıklar, çerezler ve referer bilgileri.",
            "modifiable_assets": "HTTP üzerinden yüklenen harici betik/stil dosyaları ve istemci görünümü.",
            "affected_privilege_scope": "İstemci tarayıcı oturumu ve aktarım katmanı güvenliği.",
            "cia_impact": {"confidentiality": "MEDIUM", "integrity": "MEDIUM", "availability": "LOW"},
        },
        "remediation_plan": {
            "steps": [
                "Sayfa içindeki tüm harici/dahili kaynak URL'lerini (script, img, link, form action) HTTPS olarak güncelleyin.",
                "Strict-Transport-Security (HSTS) ve 'Content-Security-Policy: upgrade-insecure-requests' başlıklarını etkinleştirin.",
                "HTTP (80) trafiğini kalıcı 301 yönlendirmesiyle HTTPS'e (443) zorlayın.",
            ],
            "secure_code_example": (
                "# HTTPS zorlama başlıkları\n"
                "Strict-Transport-Security: max-age=31536000; includeSubDomains\n"
                "Content-Security-Policy: upgrade-insecure-requests"
            ),
            "verification_checklist": [
                "Tarayıcı Geliştirici Araçları (Console/Network) üzerinde sıfır HTTP alt isteği kaldığını doğrulayın.",
            ],
        },
    },
    "sri_integrity": {
        "title": "Subresource Integrity (SRI) Eksikliği",
        "threat_scenario": (
            "Üçüncü taraf CDN'den yüklenen JavaScript veya CSS dosyalarında kriptografik integrity "
            "özniteliği bulunmadığında, CDN hesabının ele geçirilmesi durumunda istemcilere kötü amaçlı "
            "kod dağıtılabilir."
        ),
        "data_and_access_impact": {
            "readable_data": "Tarayıcı DOM içeriği, form girdileri ve istemci tarafı uygulama verileri.",
            "modifiable_assets": "İstemci tarafında yürütülen uygulama kodunun bütünlüğü.",
            "affected_privilege_scope": "Harici kaynağı yükleyen tüm kullanıcı tarayıcı oturumları.",
            "cia_impact": {"confidentiality": "MEDIUM", "integrity": "HIGH", "availability": "LOW"},
        },
        "remediation_plan": {
            "steps": [
                "Tüm harici <script> ve <link> etiketlerine SHA-384 integrity özniteliği ve crossorigin='anonymous' ekleyin.",
                "Mümkünse kritik kütüphaneleri üçüncü taraf CDN yerine kendi uygulamanızdan (self-hosted) sunun.",
            ],
            "secure_code_example": (
                '<!-- Güvenli SRI özniteliği örneği -->\n'
                '<script src="https://cdn.example.org/lib.min.js"\n'
                '        integrity="sha384-BASE64_SHA384_DIGEST"\n'
                '        crossorigin="anonymous"></script>'
            ),
            "verification_checklist": [
                "Harici her <script>/<link> etiketinde geçerli sha384/sha512 integrity değeri olduğunu doğrulayın.",
            ],
        },
    },
    "cookie_security": {
        "title": "Güvensiz Çerez Bayrakları (HttpOnly / Secure / SameSite Eksikliği)",
        "threat_scenario": (
            "Oturum çerezleri HttpOnly, Secure veya SameSite bayrakları olmadan gönderildiğinde, "
            "istemci betikleri veya şifresiz/siteler arası istekler aracılığıyla oturum belirtecinin "
            "ele geçirilmesi riski artar."
        ),
        "data_and_access_impact": {
            "readable_data": "Oturum kimliği (Session ID) ve kimlik doğrulama çerez değerleri.",
            "modifiable_assets": "Kullanıcı oturum bütünlüğü ve hesap erişim kontrolü.",
            "affected_privilege_scope": "Oturum çerezinin temsil ettiği kullanıcı veya yönetici hesabı.",
            "cia_impact": {"confidentiality": "MEDIUM", "integrity": "MEDIUM", "availability": "LOW"},
        },
        "remediation_plan": {
            "steps": [
                "Tüm kimlik doğrulama ve oturum çerezlerine HttpOnly, Secure ve SameSite=Strict (veya Lax) bayraklarını ekleyin.",
                "Çerez kapsamını yalnızca gerekli Path ve Domain değerleriyle sınırlandırın.",
            ],
            "secure_code_example": (
                "# Güvenli Set-Cookie örneği\n"
                "Set-Cookie: session_id=<token>; Path=/; HttpOnly; Secure; SameSite=Strict"
            ),
            "verification_checklist": [
                "Giriş yanıtındaki Set-Cookie başlığında HttpOnly, Secure ve SameSite bayraklarının bulunduğunu kontrol edin.",
            ],
        },
    },
    "cors_misconfig": {
        "title": "Aşırı Geniş CORS Yapılandırması (Access-Control-Allow-Origin)",
        "threat_scenario": (
            "CORS politikası wildcard ('*') veya doğrulanmamış Origin yansıtmasıyla tanımlandığında, "
            "harici kaynaklardaki sayfalar tarayıcı üzerinden uygulama API yanıtlarına yetkisiz erişim "
            "sağlayabilir."
        ),
        "data_and_access_impact": {
            "readable_data": "Tarayıcı üzerinden erişilen API yanıtları ve oturum korumalı JSON verileri.",
            "modifiable_assets": "API uç noktaları üzerinden yetkili veri değişiklikleri.",
            "affected_privilege_scope": "CORS politikasının uygulandığı API uç noktaları ve kullanıcı oturumları.",
            "cia_impact": {"confidentiality": "MEDIUM", "integrity": "MEDIUM", "availability": "LOW"},
        },
        "remediation_plan": {
            "steps": [
                "Access-Control-Allow-Origin değerini yalnızca açıkça izin verilen güvenilir domain listesiyle sınırlayın.",
                "Access-Control-Allow-Credentials: true kullanırken asla wildcard veya dinamik Origin yansıtması yapmayın.",
            ],
            "secure_code_example": (
                "# Güvenli CORS beyaz listesi örneği (FastAPI)\n"
                "ALLOWED_ORIGINS = ['https://app.example.org']\n"
                "app.add_middleware(CORSMiddleware, allow_origins=ALLOWED_ORIGINS, allow_methods=['GET', 'POST'])"
            ),
            "verification_checklist": [
                "İzinli olmayan bir Origin başlığı gönderildiğinde Access-Control-Allow-Origin dönmediğini doğrulayın.",
            ],
        },
    },
    "container_hardening": {
        "title": "Konteyner / Altyapı Sertleştirme Eksikliği",
        "threat_scenario": (
            "Konteynerin root kullanıcıyla, privileged modda veya host ağı/docker.sock erişimiyle "
            "çalıştırılması, uygulama düzeyindeki bir zafiyetin ana makine (host) ortamına sıçrama "
            "riskini artırır."
        ),
        "data_and_access_impact": {
            "readable_data": "Ana makine dosya sistemi, diğer konteynerlerin gizli verileri ve ortam değişkenleri.",
            "modifiable_assets": "Konteyner çalışma zamanı, Docker daemon ve ana makine kaynakları.",
            "affected_privilege_scope": "Konteyner çalışma zamanı ve ana makine (host) ayrıcalık düzeyi.",
            "cia_impact": {"confidentiality": "HIGH", "integrity": "HIGH", "availability": "HIGH"},
        },
        "remediation_plan": {
            "steps": [
                "Dockerfile içinde ayrıcalıksız sistem kullanıcısı oluşturup USER appuser ile çalıştırın.",
                "Compose/Kubernetes üzerinde privileged: false, cap_drop: [ALL], no-new-privileges:true ve read_only: true uygulayın.",
            ],
            "secure_code_example": (
                "# Sertleştirilmiş konteyner tanımı\n"
                "# Dockerfile: USER appuser\n"
                "# docker-compose.yml: security_opt: ['no-new-privileges:true'], cap_drop: ['ALL']"
            ),
            "verification_checklist": [
                "ConfigHardeningAuditor ve CloudContainerAuditor taramalarının 0 High/Medium bulgu verdiğini doğrulayın.",
            ],
        },
    },
    "misconfig": {
        "title": "Genel Güvenlik Yapılandırma Eksikliği",
        "threat_scenario": (
            "Varsayılan veya aşırı geniş güvenlik ayarları (hata ayıklama modu, eksik HTTP güvenlik "
            "başlıkları, sürüm bilgisi sızıntısı veya geniş erişim politikaları) saldırı yüzeyini "
            "genişleterek bilgi sızıntısı ve kötüye kullanım riskini artırır."
        ),
        "data_and_access_impact": {
            "readable_data": "Sunucu/uygulama sürüm bilgileri, yapılandırma detayları ve hata çıktıları.",
            "modifiable_assets": "Yanlış yapılandırılmış servis parametreleri ve uygulama davranışları.",
            "affected_privilege_scope": "Etkilenen web uygulaması, API veya servis katmanı.",
            "cia_impact": {"confidentiality": "MEDIUM", "integrity": "LOW", "availability": "LOW"},
        },
        "remediation_plan": {
            "steps": [
                "Üretim ortamında hata ayıklama (debug) modunu ve ayrıntılı hata/sürüm başlıklarını (Server, X-Powered-By) kapatın.",
                "Tüm HTTP yanıtlarına standart güvenlik başlıklarını (X-Content-Type-Options: nosniff, Referrer-Policy: no-referrer, Permissions-Policy) ekleyin.",
                "İlgili bileşenin yapılandırmasını en az ayrıcalık (least privilege) ilkesine göre gözden geçirin.",
            ],
            "secure_code_example": (
                "# Genel HTTP güvenlik başlıkları ve üretim modu örneği\n"
                "X-Content-Type-Options: nosniff\n"
                "Referrer-Policy: no-referrer\n"
                "Permissions-Policy: geolocation=(), microphone=(), camera=()"
            ),
            "verification_checklist": [
                "Güncelleme sonrası güvenlik taramasında ilgili yapılandırma uyarısının kapandığını doğrulayın.",
            ],
        },
    },
}

_CATEGORY_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"SQLI|SQL[-_ ]?INJECT|\bCWE-89\b|\bZAP-40018\b", re.IGNORECASE), "sqli"),
    (re.compile(r"XSS|INNERHTML|DANGEROUSLYSETINNERHTML|\bCWE-79\b|\bZAP-40012\b|\bZAP-40014\b", re.IGNORECASE), "xss"),
    (re.compile(r"CSRF|ANTI[-_ ]?CSRF|CROSS[-_ ]?SITE[-_ ]?REQUEST|\bCWE-352\b|\bZAP-10202\b", re.IGNORECASE), "csrf"),
    (re.compile(r"CLICKJACK|X[-_ ]?FRAME[-_ ]?OPTIONS|FRAME[-_ ]?ANCESTORS|\bCWE-1021\b|\bZAP-10020\b", re.IGNORECASE), "clickjacking"),
    (re.compile(r"SUB[-_ ]?RESOURCE[-_ ]?INTEGRITY|\bSRI\b|\bCWE-345\b|\bCWE-353\b|\bCWE-829\b|\bZAP-90003\b", re.IGNORECASE), "sri_integrity"),
    (re.compile(r"MIXED[-_ ]?CONTENT|CLEARTEXT|\bCWE-311\b|\bCWE-319\b|\bZAP-10040\b", re.IGNORECASE), "mixed_content"),
    (re.compile(r"CONTENT[-_ ]?SECURITY[-_ ]?POLICY|\bCSP\b|\bCWE-693\b|\bZAP-10038\b|\bZAP-10055\b", re.IGNORECASE), "csp_header"),
    (re.compile(r"COOKIE|HTTPONLY|SAMESITE|\bCWE-614\b|\bCWE-1004\b|\bCWE-1275\b|\bZAP-10010\b|\bZAP-10011\b|\bZAP-10054\b", re.IGNORECASE), "cookie_security"),
    (re.compile(r"\bCORS\b|ACCESS[-_ ]?CONTROL[-_ ]?ALLOW[-_ ]?ORIGIN|\bCWE-942\b", re.IGNORECASE), "cors_misconfig"),
    (
        re.compile(
            r"CMD[-_ ]?INJECT|COMMAND[-_ ]?INJECT|(?<![A-Za-z])(?:POPEN|EXEC|EVAL|SHELL)(?![A-Za-z])|PROCESS[-_ ]?START|NEW[-_ ]?FUNCTION|\bCWE-78\b|\bCWE-95\b",
            re.IGNORECASE,
        ),
        "cmd_injection",
    ),
    (re.compile(r"(?<![A-Za-z])(?:LFI|RFI)(?![A-Za-z])|TRAVERSAL|\bCWE-22\b|\bCWE-98\b", re.IGNORECASE), "lfi_traversal"),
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
    (
        re.compile(
            r"CFG-DOCKER|CLOUD-COMPOSE|CLOUD-K8S|DOCKERFILE|PRIVILEGED|DOCKER[-_ ]?SOCK|ROOT[-_ ]?USER|RUNASUSER|HOSTNETWORK|HOSTPID",
            re.IGNORECASE,
        ),
        "container_hardening",
    ),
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
            for k in ("rule_id", "cwe", "alert_name", "message", "description")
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
