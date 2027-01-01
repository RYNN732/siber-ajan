# Siber Ajan v3.5.0 — Modüler Çoklu Ajan Siber Güvenlik, DevSecOps ve Lab Platformu

Python 3.11+ tabanlı, **yerel öncelikli (local-first)**, **çoklu uzman ajan** mimarisine sahip otonom savunma güvenliği, DevSecOps denetimi, multimodal analiz ve izole lab otomasyon platformu. Çoklu dil SAST, çevrimdışı SCA/SBOM, pasif yerel DevSecOps araç çalıştırıcısı (`Semgrep`, `Gitleaks`, `Trivy`, `Bandit`, `pip-audit`), 5 aşamalı canlı SSE ilerleme takipli Nmap/OWASP ZAP rapor önceliklendirme, 10 profilli **Çoklu Uzman Ajan Orkestratörü**, kalıcı güncellenebilir **Bilgi Tabanı**, **Multimodal (Görsel/PDF/DOCX) + KaTeX** sohbeti, onay kapılı **Kali Linux SSH Köprüsü + Kalıcı SQLite Vaka Yönetimi (Engagement Manager)**, **Pasif NIST NVD 2.0 CVE & CVSS Zenginleştirici**, anlık **`AbortController` istek iptali / akıllı zaman aşımı** ve tek tıkla Pentest (`.md` / yazdırılabilir HTML), kurumsal Türkçe PDF ve SARIF 2.1.0 raporlama yeteneklerini tek bir sertleştirilmiş yerel (`127.0.0.1`) yönetim panelinde ve CLI arayüzünde birleştirir.

> **Doğrulama Durumu (v3.5.0):** `191 passed` — tüm birim, entegrasyon, RBAC, SSE/polling, multimodal, bilgi tabanı, pasif DevSecOps, Kali-to-Chat Vaka Sepeti, Kalıcı SQLite Vaka Yönetimi, Pasif NVD CVE/CVSS zenginleştirme, `AbortController`/timeout dayanıklılığı, Pentest Raporu dışa aktarma ve **0 High / 0 Medium self-audit** testleri yeşil.

---

## Temel Yetenekler ve Mimari Özet

### 1. Çoklu Uzman Ajan Orkestratörü & İzole Serbest Sohbet (`src/agents/`, `src/core/free_chat.py`)
- **10 Uzman Ajan Profili (`specialist_agents.py`):** Modüler `SpecialistAgentRegistry` üzerinden tanımlanan alan uzmanları:
  1. `web_security` — Web Uygulama & API Güvenliği (OWASP Top 10, SQLi, XSS, CSRF, SSRF, CORS, File Upload, RCE)
  2. `network_security` — Ağ & Port/Protokol Güvenliği (Nmap, SMB, SSH, SNMP, TLS, Firewall)
  3. `linux_security` — Linux Sistem & Yetki Yükseltme (SUID, sudoers, capabilities, cron, systemd)
  4. `windows_ad` — Windows & Active Directory Güvenliği (Kerberos, LDAP, NTLM, GPO, BloodHound, WinRM, SYSVOL)
  5. `mobile_security` — Android/APK & Mobil Güvenlik (OWASP MASVS, AndroidManifest, WebView, deeplink)
  6. `cloud_security` — Bulut, IAM & Container/K8s (AWS IAM, Dockerfile, Compose, Kubernetes RBAC/PodSecurity)
  7. `reverse_malware` — Tersine Mühendislik & Zararlı Yazılım Analizi (Ghidra, IDA, disassembly, packer/entropi, YARA)
  8. `source_code` — Kaynak Kodu / SAST / Secret Analizi (Python/JS/TS/PHP/C# statik analizi ve SCA)
  9. `forensics_ir` — Dijital Adli Analiz & Olay Müdahale (DFIR, IOC çıkarımı, hash doğrulama, zaman çizelgesi)
  10. `verification_reporting` — Bulguları Doğrulama, Yanlış Pozitif Eleme & Kurumsal Raporlama
- **Sıkılaştırılmış Yönlendirme & Tek Çağrıda Sentez (`orchestrator.py`):** Ana Yönetici Ajan (`POST /api/agents/orchestrate`, `GET /api/agents`), görev ve ek içeriğini kelime-sınırı duyarlı puanlamayla analiz ederek yalnızca ilgili **1–3 uzmanı** seçer (tek alanlı sorguda yalnızca 1 uzman — maksimum token tasarrufu; web-only sorgular `windows_ad` uzmanını, `reverse shell` / `SUID binary` ifadeleri ise `reverse_malware` uzmanını yanlışlıkla tetiklemez). 429 hız sınırından kaçınmak için tüm seçili uzmanların talimatlarını tek bir yapılandırılmış `strong`-tier çağrısında birleştirir ve hata/limit durumunda `FALLBACK_MODELS` + Gemini yedek zincirine otomatik geçer.
- **Bağımsız Serbest Sohbet (`POST /api/chat/free`, `GET /api/chat/free/models`):** RAG, `ScopeGuard`, rapor bağlamı ve `<knowledge_base_context>` enjeksiyonundan tamamen izole çok turlu (`free_*` oturum öneki) genel sohbet sekmesi; `FREE_CHAT_MODEL` varsayılanı, canlı `/v1/models` seçici, özel model ID girişi ve açılır/kapanır özel sistem promptu sunar.
- **Çok Turlu CTF & Lab Uzman Sohbeti (`advisor_agent.py`):** `ChatHistoryStore` (`logs/chat_history.db`) ile oturum bazlı konuşma geçmişi, `<untrusted_report_data>` içine izole edilmiş rapor bağlamı ve tek tık **"Yeni Sohbet"** sıfırlaması sağlar.
- **İstek İptal Etme (`AbortController`) & Akıllı Zaman Aşımı (`src/core/llm_client.py`, `src/web/app.py`, `index.html`):** Hem Uzman Sohbet (`#cancelChatBtn`) hem Serbest Sohbet (`#cancelFreeChatBtn`) sekmelerinde istek sürerken anlık iptal butonu, 120 sn frontend üst zaman aşımı ve UI kilitlenmesini önleyen `finally` temizliği bulunur. Backend tarafında OpenAI/Gemini istemcileri için açık `openai.Timeout` (`connect=10s`, `read=90s`, `max_retries=0`) ve zaman aşımında kontrollü `504 Gateway Timeout` + `AuditLogger` (`TIMEOUT`) kaydı uygulanır.

### 2. Multimodal Analiz (Görsel / PDF / DOCX) & KaTeX (`src/core/attachments.py`, `src/core/llm_client.py`)
- **Güvenli Ek Ayrıştırıcı (`POST /api/attachments/parse`):** Görsel (`png, jpg, jpeg, webp`), belge (`pdf` — `pypdf` + güvenli fallback; `docx` — `zipfile` + güvenli XML) ve kod/log/veri dosyalarını (`txt, md, log, json, xml, csv, yaml, py, js, ts, html, sql, sh, ps1` vb.) destekler. Dosya başına `10 MB` sınır, path traversal reddi, görsel magic-byte doğrulaması, XML/XXE bomb ve DOCX ZIP-bomb koruması uygular.
- **Gemini / Vision Yönlendirmesi:** İsteğe bağlı `GEMINI_API_KEY` ve `GEMINI_VISION_MODEL` tanımlıysa görsel ekli mesajlar otomatik olarak Vision destekli Gemini uç noktasına yönlendirilir (404/hata durumunda yerleşik Vision yedeklerine otomatik geçiş yapar ve gerçek kullanılan model adını rozette gösterir).
- **Arayüz & KaTeX:** Hem **Uzman Sohbet** hem **Serbest Sohbet** sekmelerinde sürükle-bırak ek alanı, küçük görsel önizleme rozetleri ve satır içi (`$...$`, `\(...\)`) / blok (`$$...$$`, `\[...\]`) matematik ifadelerini kod bloklarındaki Bash/PowerShell `$` değişkenlerine dokunmadan işleyen **KaTeX** desteği (çevrimdışı güvenli metin fallback'iyle) bulunur.

### 3. Pasif DevSecOps Entegrasyonu (`src/tools/defense_tools.py`, `src/tools/defense_runner.py`)
- Yalnızca yerel, salt-okunur ve pasif kod/bağımlılık/secret denetimi yapan 5 endüstri standardı DevSecOps aracını yönetir:
  - **`semgrep`** (Çoklu dil SAST)
  - **`gitleaks`** (Gizli anahtar / token sızıntı taraması)
  - **`trivy`** (Bağımlılık CVE, IaC/Dockerfile ve secret denetimi)
  - **`bandit`** (Python AST güvenlik analizi)
  - **`pip_audit`** (Python `requirements.txt` OSV/CVE denetimi)
- `detect_installed_tools()` yalnızca `shutil.which` ile salt-okunur kurulum durumunu raporlar (otomatik kurulum yapmaz). `DefenseToolRunner` (`GET /api/defense-tools`, `POST /api/defense-tools/run`), hedef yolu proje kök diziniyle sınırlar (path traversal ve kabuk metakarakteri engeli), sabit argüman listesi + `shell=False` kullanır, çıktıyı `SecurityGuard.redact_secrets()` ile temizler ve kurulu olmayan araçlar için örnek manuel komut döner.

### 4. Onay Kapılı Kali Linux SSH Köprüsü, Kalıcı Vaka Yönetimi & Pasif CVE Zenginleştirici (`kali_bridge.py`, `kali_router.py`, `src/core/engagement_manager.py`, `src/core/cve_enricher.py`)
- Yerel lab ortamındaki Kali Linux makinesine `paramiko` üzerinden bağlanan onay kapılı SSH köprüsü ve özel **Kali Lab** arayüzü (`/api/kali/ui` — ana panel üst menüsünden tek tıkla açılır).
- **Güvenlik Korumaları:** Yalnızca `ALLOWED_TARGETS` içindeki yetkili lab hedeflerine izin verir (kapsam dışı IP/domain kesinlikle reddedilir), komut enjeksiyonu karakterlerini engeller, aktif komutlar için açık kullanıcı onay kapısı uygular ve terminal çıktılarındaki ANSI kaçış dizilerini temizleyerek okunabilir biçimde sunar.
- **Kali Lab → Uzman Sohbet Tek Tık Aktarım & Vaka Sepeti (Evidence Basket):** Tekil bir tarama çıktısını doğrudan **"Uzman Sohbete Gönder"** ile aktarabilir veya birden fazla Kali Lab tarama çıktısını birleştirip düzenli başlıklarla (`--- [1] tool | target | command ---`) ve gerçek hedef bilgisiyle tek tıkla **Uzman Sohbet**'e (`/?tab=chat&from=kali`) gönderebilirsiniz. Serbest Sohbet sekmesi bu akıştan tamamen izoledir.
- **Kalıcı Vaka Yönetimi (SQLite Engagement Manager):** `logs/engagements.db` üzerinde tamamen parametreli SQL sorguları, `ON DELETE CASCADE` yabancı anahtar bütünlüğü ve `SecurityGuard.redact_secrets()` maskelemesiyle `engagements` ve `engagement_evidences` tablolarını yönetir. RBAC korumalı `/api/engagements` REST API'si (`GET/POST/DELETE /api/engagements`, `POST/DELETE /api/engagements/{id}/evidences`), Kali Lab `#engagementSelect` / **"+ Yeni Vaka"** entegrasyonu ve `localStorage` destekli oturum-hedef eşleşmesi sayesinde sunucu yeniden başlasa bile gerçek hedef korunur (vaka seçili değilse geçici `sessionStorage` sepeti geriye dönük uyumlu çalışır).
- **Pasif CVE & CVSS Zenginleştirici (NIST NVD 2.0 API):** `extract_software_versions()` ile `nmap`, `whatweb` ve HTTP başlığı çıktılarından yazılım/sürüm çiftlerini (ör. `OpenSSH 10.2p1`, `Apache/2.4.65`, `nginx/1.18.0`, `PHP/8.1.2`) güvenli regex ile ayıklar; `POST /api/cve/enrich` üzerinden resmi NIST NVD 2.0 API'sine yalnızca pasif HTTPS GET (`timeout=10s`, isteğe bağlı `NVD_API_KEY`, 1 saatlik bellek içi TTL önbellek) sorgusu yaparak gerçek CVE ID, CVSS puanı, şiddet seviyesi (`CRITICAL`/`HIGH`/`MEDIUM`/`LOW`) ve Markdown özet üretir. Kali Lab'da `#enrichCveBtn` ve `#cveResultCard` üzerinden görüntülenip tek tıkla Vaka Sepeti'ne eklenebilir.

### 5. Kalıcı & Güncellenebilir Bilgi Tabanı (`src/core/knowledge_manager.py`, `knowledge_base/`)
- `knowledge_base/` dizini altında kategorize edilmiş (`owasp`, `linux_privesc`, `windows_ad`, `network`, `custom_notes`) JSON/Markdown bilgi kartları ile yerleşik metodoloji dokümanlarını yönetir (`GET /api/knowledge`, `POST /api/knowledge`, `PUT /api/knowledge/{item_id}`, `DELETE /api/knowledge/{item_id}`).
- Eklenen/güncellenen tüm içerikler kaydedilmeden önce `SecurityGuard.redact_secrets()` filtresinden geçirilir; kategori ve kart kimliklerinde path traversal engellenir ve yerleşik metodoloji dosyaları silmeye karşı korunur.
- **Orkestratör Bağlam Enjeksiyonu:** `OrchestratorAgent.orchestrate_task`, kullanıcının görevine en ilgili bilgi tabanı kayıtlarını (`search_knowledge(query, top_k=3)`) otomatik olarak `<knowledge_base_context>` bloğu içinde bağlama ekler (eşleşme yoksa sıfır ek token tüketir; Serbest Sohbet tamamen izole kalır).

### 6. Çoklu Dil SAST, Çevrimdışı SCA, 5 Aşamalı Canlı İlerleme & Kurumsal Raporlama
- **Dahili SAST & Çevrimdışı SCA (`src/tools/`):** Python, JS/TS, PHP ve C# statik kod analizi (`code_scanner.py`), çevrimdışı `requirements.txt`/`package.json` CVE taraması (`dependency_scanner.py`), SBOM üretimi, Bulut/K8s/Docker/OS sertleştirme ve salt-okunur adli analiz (hash, magic bytes, Shannon entropi, IOC).
- **5 Aşamalı Canlı İlerleme Takibi (SSE + Polling):** Nmap XML ve OWASP ZAP JSON rapor analizleri (`POST /api/analyze/start`, `GET /api/analyze/stream/{job_id}`, `GET /api/analyze/status/{job_id}`) boyunca 5 aşamayı yüzde (`%`), canlı saniye sayacı ve **Quality Gate (`PASS`/`FAIL`)** rozetiyle yayınlar; senkron `POST /api/analyze` ve `POST /api/reports/import` tam uyumludur.
- **Kurumsal PDF, SARIF 2.1.0, Diff, OWASP/MITRE & Granüler CWE Şablonları (`src/reporting/`):** Türkçe font destekli PDF (`fpdf2`), GitHub Code Scanning uyumlu SARIF 2.1.0, iki rapor arası `fixed`/`new`/`persistent` Diff analizi, OWASP Top 10 (2021) + MITRE ATT&CK uyumluluk haritası, zamanlanmış taramalar, SSRF korumalı Webhook bildirimleri ve kural/CWE bazlı granüler web çözüm şablonları (CSRF, CSP, Clickjacking, Mixed Content, SRI, Cookie, CORS).
- **Tek Tıkla Pentest Raporu Dışa Aktarma (`POST /api/reports/export`):** Uzman Sohbet analiz yanıtlarını `SecurityGuard.redact_secrets()` maskelemesi, sıkı XSS kaçışlaması, `AuditLogger` kaydı, merkezi dinamik `APP_VERSION` (`v3.5.0`) damgası ve oturum-bağlı gerçek hedef normalizasyonu (`chat-...` oturum kimlikleri yerine gerçek hedef IP/URL veya `Belirtilmedi`) ile temiz Markdown (`.md`) veya `@media print` destekli yazdırılabilir HTML/PDF raporu olarak tek tıkla dışa aktarır (RBAC: `viewer` / `analyst` / `admin`).

---

## Güvenlik & Denetim Katmanı (Defense-in-Depth)

| Kalkan | Uygulama |
| --- | --- |
| **Yerel Dinleme & DNS Rebinding Koruması** | Web paneli yalnızca `127.0.0.1` üzerinde dinler; sahte `Host` başlıkları `403` ile reddedilir. Zorunlu güvenlik başlıkları (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`) ve stack-trace sızdırmayan hata sınırları uygulanır. |
| **RBAC & Kimlik Doğrulama (`AUTH_ENABLED`)** | Opsiyonel PBKDF2-HMAC-SHA256 parola doğrulaması (`hmac.compare_digest`), süreli HS256 oturum token'ı (`HttpOnly; SameSite=Strict` cookie veya `Bearer`), CI/CD için `X-API-Key` ve 3 kademeli RBAC (`viewer` / `analyst` / `admin`; yetkisiz erişimde `403` + `AUTH_FORBIDDEN`). |
| **Kriptografik Hash-Zincirli `AuditLogger`** | SQLite (`logs/audit.db`) üzerindeki her kayıt bir önceki kaydın SHA-256 `entry_hash` değerine (`prev_hash`, ilk kayıt `GENESIS`) bağlanır; `GET /api/audit/verify` tek satırlık değişikliği dahi yakalar. |
| **Kapsam Kilidi (`ALLOWED_TARGETS`)** | `ScopeGuard`, `SecurityGuard` ve Kali SSH köprüsü yalnızca `.env` içinde izin verilen lab IP/CIDR/domain hedeflerine izin verir; kapsam dışı hedefleri `BLOCKED` olarak kaydedip reddeder. |
| **Prompt Injection & Secret İzolasyonu** | Harici raporlar, loglar ve uzman sohbet ekleri `<untrusted_report_data>` bloklarıyla izole edilir; API anahtarları, token'lar ve parolalar log, bilgi tabanı, rapor ve PDF çıktılarında otomatik olarak `***REDACTED***` şeklinde maskelenir. |
| **XXE, ZIP-Bomb, Path Traversal & `shell=False`** | XML `DOCTYPE`/`ENTITY` engeli, DOCX ZIP-bomb oran/boyut sınırı, `_safe_resolve_report()` / kök dizin kontrolü, `shell=False` sabit argüman yürütme ve IP bazlı kayan pencere hız sınırı (`RATE_LIMIT_ENABLED`) uygulanır. |

---

## Kurulum ve Hızlı Başlangıç

### Gereksinimler
- Python **3.11+**
- (İsteğe bağlı) OmniRoute / OpenRouter veya Google Gemini API anahtarı
- (İsteğe bağlı — Kali Lab SSH Köprüsü için) `paramiko` paketi ve yerel VirtualBox/lab Kali Linux SSH erişimi

### 1. Kurulum (Windows PowerShell)

```powershell
# 1. Sanal ortam oluşturun
python -m venv .venv

# 2. Sabitlenmiş temel bağımlılıkları kurun
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

# 3. (İsteğe bağlı) Kali Linux SSH Köprüsü (/api/kali/ui) için paramiko kurun
.\.venv\Scripts\python.exe -m pip install paramiko

# 4. Ortam şablonunu kopyalayıp kendi yerel değerlerinizle düzenleyin
Copy-Item .env.example .env
```

`.env` dosyası `.gitignore` ile takip dışındadır; hiçbir gerçek anahtar veya parola depoya eklenmez. Temel değişkenler (`.env.example` şablonunda yer alır):

```dotenv
# LLM & Katmanlı Yönlendirme
OMNIROUTE_BASE_URL=http://localhost:20128/v1
OMNIROUTE_API_KEY=your_api_key_here
DEFAULT_MODEL=auto
FAST_MODEL=auto
STRONG_MODEL=auto
FREE_CHAT_MODEL=openrouter/nvidia/nemotron-3-ultra-550b-a55b:free
FALLBACK_MODELS=
LLM_TIMEOUT_SECONDS=90

# İsteğe Bağlı NIST NVD 2.0 API Anahtarı (pasif CVE/CVSS hız limiti artırımı için)
NVD_API_KEY=

# İsteğe Bağlı Doğrudan Gemini Vision Bağlantısı
GEMINI_API_KEY=
GEMINI_VISION_MODEL=gemini-2.5-flash

# Yetkili Lab Kapsamı
ALLOWED_TARGETS=127.0.0.1,localhost,10.0.0.0/8,192.168.0.0/16

# İsteğe Bağlı Kali Linux Lab SSH Köprüsü (yalnızca kendi lab VM bilgileriniz)
KALI_SSH_HOST=127.0.0.1
KALI_SSH_PORT=2222
KALI_SSH_USER=kali
KALI_SSH_KEY_PATH=/path/to/id_ed25519
```

### 2. Yerel Yönetim Paneli ve Kali Lab'ı Başlatma

```powershell
.\.venv\Scripts\python.exe src\main.py --web --port 8000
```

- **Ana Yönetim Paneli:** `http://127.0.0.1:8000`
  - **Yeni Analiz Başlat:** Tek tık Full Audit (SAST + Config + Bulut + Bağımlılık), PDF/SARIF/JSON dışa aktarım ve asenkron arka plan görevleri.
  - **Kod & Bağımlılık Denetimi:** Kurulu pasif DevSecOps araçlarını (`semgrep`, `gitleaks`, `trivy`, `bandit`, `pip_audit`) salt-okunur yerel dizinde çalıştırma.
  - **Rapor Yükle (Nmap / ZAP):** 5 aşamalı canlı SSE/polling ilerleme çubuğu, geçen süre sayacı ve Quality Gate (`PASS`/`FAIL`) değerlendirmesi.
  - **Uzman Sohbet (CTF & Lab):** Otomatik/manuel 10 uzmanlı Çoklu Ajan Orkestratörü, rapor bağlamı, Kali Lab tekli/Vaka Sepeti aktarımı, tek tıkla **Rapor İndir (.md)** / **Yazdır / PDF**, sürükle-bırak görsel/PDF/DOCX ekleri ve KaTeX matematik gösterimi.
  - **Serbest Sohbet:** RAG ve bilgi tabanından tamamen izole genel çok turlu sohbet, model seçici, özel model ID ve multimodal ekler.
  - **Bilgi Tabanı:** Kategorize not/bulgu ekleme, arama, silme ve orkestratöre otomatik bağlam aktarımı.
  - **Raporlar / Trend & Zamanlama / Hafıza Arama / Denetim Kayıtları:** Diff karşılaştırma, OWASP/MITRE grafikleri, istisna yönetimi ve hash-zinciri bütünlük doğrulaması.
- **Kali Lab Arayüzü:** `http://127.0.0.1:8000/api/kali/ui` (ana panel üst menüsündeki **Kali Lab** bağlantısından tek tıkla açılır).

### 3. CLI Kullanım Örnekleri

```powershell
# Kapsamlı Tek Tık Denetim (Full Audit + JSON, SARIF 2.1.0 & CI Quality Gate)
.\.venv\Scripts\python.exe src\main.py --full-audit .\src --export-json --export-sarif --fail-on HIGH

# Çoklu Ajan SAST / Yapılandırma / Bulut / OS / Bağımlılık / Adli Analiz
.\.venv\Scripts\python.exe src\main.py --scan-code .\src --multi-agent
.\.venv\Scripts\python.exe src\main.py --audit-config .\Dockerfile --multi-agent
.\.venv\Scripts\python.exe src\main.py --audit-cloud .\infra --multi-agent
.\.venv\Scripts\python.exe src\main.py --audit-os .\configs --multi-agent
.\.venv\Scripts\python.exe src\main.py --audit-deps .\requirements.txt --multi-agent
.\.venv\Scripts\python.exe src\main.py --forensics .\sample.bin --multi-agent

# Bilgi Tabanını Besleme, Arama ve CLI Danışman Sorgusu
.\.venv\Scripts\python.exe src\main.py --seed-kb
.\.venv\Scripts\python.exe src\main.py --memory-search "SQL Injection"
.\.venv\Scripts\python.exe src\main.py --ask "OWASP CORS ve CSP sertleştirme kontrolleri nelerdir?"
```

### 4. Docker ile Çalıştırma (Sertleştirilmiş Konteyner)

```powershell
Copy-Item .env.example .env
docker compose up -d --build
Invoke-RestMethod http://127.0.0.1:8000/api/health
```

- Çok aşamalı `python:3.11-slim`, non-root `appuser` (UID `10001`), Türkçe PDF için `fonts-dejavu-core`, `cap_drop: ["ALL"]`, `no-new-privileges:true`, `127.0.0.1:8000:8000` loopback bağlama ve 30 sn `HEALTHCHECK`.

### 5. Testleri Çalıştırma

```powershell
.\.venv\Scripts\pytest.exe tests -v
```

Güncel doğrulama durumu: **`191 passed`** (self-audit dahil **0 High / 0 Medium** bulgu).

---

## Sürüm Notları — v3.5.0

- **Pasif CVE & CVSS Zenginleştirici — NIST NVD 2.0 API (v3.5 — Faz 9):** `src/core/cve_enricher.py` (`extract_software_versions`, `lookup_nvd_cves`, `enrich_output_with_cves`), 1 saatlik bellek içi TTL önbellek, isteğe bağlı `NVD_API_KEY`, ağ hatası/timeout durumunda çökmeden uyarı dönüşü, RBAC korumalı `POST /api/cve/enrich` (`viewer`/`analyst`/`admin`) ve Kali Lab `#enrichCveBtn` / `#cveResultCard` / **"CVE Özetini Vaka Sepetine Ekle"** entegrasyonu eklendi.
- **Kalıcı Vaka Yönetimi — SQLite Engagement Manager (v3.5 — Faz 8):** `src/core/engagement_manager.py` (`logs/engagements.db` üzerinde parametreli SQL, `ON DELETE CASCADE` ve `SecurityGuard.redact_secrets()` ile `engagements` + `engagement_evidences` tabloları), RBAC korumalı `/api/engagements` REST API'si, Kali Lab `#engagementSelect` / **"+ Yeni Vaka"** entegrasyonu ve sunucu yeniden başlasa bile korunan gerçek hedef eşleşmesi eklendi.
- **İstek İptal Etme (`AbortController`), Akıllı Zaman Aşımı & Dinamik Rapor Sürümü (v3.5 — Faz 7):** Uzman Sohbet (`#cancelChatBtn`) ve Serbest Sohbet (`#cancelFreeChatBtn`) için anlık `AbortController` iptali + 120 sn frontend zaman aşımı, `OmniRouteClient` için açık `openai.Timeout` (`connect=10s`, `read=90s`, `max_retries=0`), backend `504 Gateway Timeout` + `AuditLogger` (`TIMEOUT`) yönetimi ve `APP_VERSION = "3.5.0"` dinamik rapor/health sürümü eklendi.
- **Vaka Sepeti & Kali Lab → Uzman Sohbet Aktarım + Pentest Raporu Dışa Aktarma (v3.3–v3.4 — Faz 5–6):** Tekli ve çoklu çıktı birleştirici Vaka Sepeti, hedef normalizasyonu ve `POST /api/reports/export` (`.md` / yazdırılabilir HTML) tamamlandı.
- **Çoklu Uzman Ajan Orkestratörü, Multimodal Ekler, Pasif DevSecOps & Kalıcı Bilgi Tabanı (v3.2 — Faz 1–4):** 10 uzman profilli orkestratör, izole Serbest Sohbet, multimodal ekler + Gemini Vision + KaTeX, pasif DevSecOps araçları, onay kapılı Kali SSH köprüsü ve kategorize Bilgi Tabanı tamamlandı.
- **Canlı Lab Doğrulaması & Test Paketi:** OWASP Juice Shop üzerinde canlı lab doğrulaması tamamlandı; **191/191 pytest testi yeşil** (`0 High / 0 Medium` self-audit).

---

## Proje Dizin Yapısı

```text
siber-ajan/
├── .github/workflows/ci.yml     # En az yetkili GitHub Actions CI/CD güvenlik ve Docker doğrulama hattı
├── .env.example                 # Ortam değişkeni şablonu (gerçek anahtar/parola içermez)
├── .gitignore                   # .env, .venv/, logs/, reports/, *.db hariç tutulur
├── .dockerignore                # .env, .venv/, .git/, logs/, reports/, *.db, tests/ imajdan dışlanır
├── Dockerfile                   # Çok aşamalı, non-root (appuser), DejaVu fontlu ve HEALTHCHECK'li imaj
├── docker-compose.yml           # 127.0.0.1:8000, cap_drop: ALL, no-new-privileges, kalıcı volume'lar
├── requirements.txt             # Sabitlenmiş Python 3.11 bağımlılık sürümleri
├── kali_bridge.py               # Onay kapılı, kapsam kontrollü Kali Linux SSH köprüsü
├── kali_router.py               # /api/kali/* uç noktaları ve /api/kali/ui Kali Lab arayüzü
├── knowledge_base/              # Yerleşik metodoloji (.md) ve kategorize kalıcı bilgi kartları
├── src/
│   ├── main.py                  # CLI giriş noktası ve --web (127.0.0.1) başlatıcı
│   ├── core/                    # ScopeGuard, SecurityGuard, Auth/RBAC, AuditLogger, EngagementManager, CveEnricher (NVD 2.0), KnowledgeBase, KnowledgeManager, Attachments, FreeChat, OmniRouteClient (openai.Timeout + Gemini Vision), ProgressTracker, JobManager, Scheduler, PolicyGate, WebhookNotifier
│   ├── tools/                   # SAST, Offline SCA, SBOM, Config, Cloud, OS, Forensics, Nmap/ZAP Importer, Pasif DevSecOps Registry & Runner
│   ├── agents/                  # SpecialistAgentRegistry (10 profil), Master Orchestrator, Advisor, Verification, Reporting ve uzman ajanlar
│   ├── reporting/               # PDF (fpdf2), SARIF 2.1.0, Diff Engine, Analytics, OWASP/MITRE Compliance, Granüler Impact & Remediation
│   └── web/                     # Sertleştirilmiş FastAPI uygulaması (SSE/Polling, RBAC, Engagements, CVE Enrich) ve koyu tema tek sayfa panel
└── tests/                       # 191 pytest testi (birim, entegrasyon, multimodal, orkestratör, KB, DevSecOps, Kali-to-Chat Vaka Sepeti, Engagement Manager, Pasif NVD CVE, Abort/Timeout, rapor dışa aktarma, güvenlik sertleştirme ve self-audit)
```
