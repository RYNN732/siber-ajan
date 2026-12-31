# Siber Ajan v2.0 — Modüler Otonom Siber Güvenlik ve Denetim Platformu

Python 3.11+ tabanlı, **yerel öncelikli (local-first)**, çoklu ajan mimarisine sahip savunma ve güvenlik değerlendirme platformu. Kaynak kodu statik analizi (SAST), çevrimdışı bağımlılık/tedarik zinciri denetimi (SCA & SBOM), yapılandırma/bulut/işletim sistemi sertleştirme, dijital adli analiz, Nmap/OWASP ZAP pasif rapor önceliklendirme, RAG destekli uzman danışman ve kurumsal Türkçe PDF raporlama yeteneklerini tek bir yerel yönetim panelinde ve CLI arayüzünde birleştirir.

---

## Mimari Özet

### 1. Çoklu Ajan Orkestrasyonu (`src/agents/`)
- **`OrchestratorAgent`:** Gelen göreve göre yalnızca ilgili uzman ajanları seçer, geçmiş hedef bulgularını hafızadan (`KnowledgeBase`) bağlama enjekte eder ve **`Uzman Ajan(lar)` -> `VerificationAgent` -> `ReportingAgent`** zincirini uçtan uca yürütür.
- **Uzman Ajanlar:**
  - `SourceCodeAnalysisAgent` — Çoklu dil SAST taraması.
  - `DefensiveAnalysisAgent` — Yapılandırma (`Dockerfile`, `sshd_config`, `.env`), Bulut/Container (AWS IAM, Docker Compose, Kubernetes), Pasif Rapor (SARIF/JSON/Log) ve çevrimdışı SCA taraması.
  - `OSSecurityAgent` — Linux & Windows işletim sistemi sertleştirme denetimi.
  - `DependencySupplyChainAgent` — Manifest denetimi ve CycloneDX benzeri yerel SBOM üretimi.
  - `DigitalForensicsAgent` — Salt okunur hash (MD5/SHA-1/SHA-256), magic-byte uzantı uyuşmazlığı, Shannon entropi ve IOC çıkarımı.
  - `SecurityAdvisorAgent` — Yerel RAG destekli teknik danışmanlık ve oturum geçmişi (`ChatHistoryStore`).
- **`VerificationAgent` (`FAST_MODEL`):** Yanlış pozitifleri (test dosyaları, şablon değerler, yorum satırları) ayıklar; doğrulanan bulguları `trust_score=0.9` ile bilgi tabanına kaydeder.
- **`ReportingAgent` (`STRONG_MODEL`):** Yönetici özeti, risk dağılımı, geçmiş bulgularla karşılaştırma ve somut çözüm önerileri içeren Türkçe Markdown + isteğe bağlı JSON raporları üretir.

### 2. Yerel Hafıza & RAG Bilgi Tabanı (`src/core/memory.py`, `knowledge_base/`)
- SQLite + FTS5 tabanlı kalıcı bilgi tabanı (`logs/memory.db`) güven skoru (`min_trust`) filtrelemesi ve bulgu tekilleştirme (deduplication) sağlar.
- `knowledge_base/` dizinindeki metodoloji dokümanları (Web keşfi, Linux/Windows yetki yükseltme, ağ servis triage, SAST/bulut/adli analiz kontrol listeleri) idempotent olarak bilgi tabanına işlenir (`--seed-kb` veya Web Panel).

### 3. Çoklu Dil SAST & Çevrimdışı SCA Motoru (`src/tools/`)
- **SAST (`code_scanner.py`):** Python (AST tabanlı `eval`/`exec`, `shell=True`, `os.popen`, dinamik SQLi, `pickle.loads`, `yaml.load`, Flask `debug=True`), JavaScript/TypeScript (`eval`, `new Function`, DOM XSS, `child_process.exec`, güvensiz CORS), PHP (SQLi, komut enjeksiyonu, `unserialize`, LFI/RFI) ve C# (`SqlCommand` birleştirme, `Process.Start`, SSL doğrulama atlatma, gömülü connection string) + genel secret/API key tespiti. Hem klasör hem tek dosya taramasını destekler.
- **Çevrimdışı SCA (`dependency_scanner.py`):** Dış ağa çıkmadan `requirements.txt` ve `package.json` dosyalarındaki sabitlenmemiş sürümleri ve bilinen yüksek riskli eski kütüphane sürümlerini CVE/CWE referanslarıyla raporlar.

### 4. Nmap XML & OWASP ZAP JSON Rapor İçe Aktarıcı (`src/tools/report_importer.py`)
- Dış araçlardan alınan `.xml` (Nmap) ve `.json` (OWASP ZAP) çıktılarını güvenli şekilde ayrıştırır, açık port/servis/NSE bulgularını ve CWE eşlemeli ZAP uyarılarını tekilleştirerek `VerificationAgent` + `SecurityAdvisorAgent` akışına besler.

### 5. Kurumsal PDF & SARIF 2.1.0 Rapor Üreticileri (`src/reporting/`)
- **Kurumsal PDF (`pdf_exporter.py`):** Saf Python (`fpdf2`) tabanlı PDF motoru, sistem TrueType fontlarını (Windows Arial/Segoe UI, Linux DejaVuSans; Türkçe karakter desteği: `ğ, ü, ş, ı, İ, ö, ç`) kullanarak kapak başlığı, tarih/hedef özeti, High/Medium/Low risk dağılım kartları ve bulgu tabloları üretir.
- **SARIF 2.1.0 (`sarif_exporter.py`):** Doğrulanmış SAST, SCA, Config, Cloud ve Nmap/ZAP bulgularını resmi **SARIF 2.1.0** (`application/sarif+json`) şemasına (`$schema`, `version: "2.1.0"`, `runs[].tool.driver.rules`, `results[].level [error|warning|note]`, `locations`) dönüştürür. Tüm alanlar dışa aktarımdan önce `SecurityGuard.redact_secrets()` filtresinden geçirilir; GitHub Code Scanning ve SIEM araçlarıyla doğrudan uyumludur.
- **Rapor Karşılaştırma, Trend & Uyumluluk Eşleme (`diff_engine.py`, `analytics.py`, `compliance_mapper.py`):** İki `.md` veya `.json` raporu parmak iziyle karşılaştırarak **Kapatılan (`fixed`)**, **Yeni (`new`)** ve **Devam Eden (`persistent`)** bulguları ile `risk_delta` özetini çıkarır (`GET /api/reports/diff`). Çevrimdışı `ComplianceMapper`, bulguları resmi **OWASP Top 10 (2021)** kategorilerine ve **MITRE ATT&CK** tekniklerine (`T1190`, `T1059`, `T1552`, `T1083`, `T1195` vb.) eşleyerek `SecurityAnalytics` (`GET /api/analytics/summary`), PDF raporları ve Web Panel **Trend & Zamanlama** sekmesine entegre eder.
- **Tehdit Senaryosu, Veri/Yetki Etki Analizi & Kod Seviyesi Düzeltme (`impact_remediation.py`):** Tamamen çevrimdışı ve savunma odaklı `ImpactRemediationEngine`, doğrulanmış High ve Medium bulgular için kavramsal tehdit senaryosu (`threat_scenario`), erişilebilir/değiştirilebilir veri ve yetki alanı analizi (`data_and_access_impact`), bileşik risk korelasyonu (`compound_risks`) ve güvenli kod örneği içeren düzeltme planı (`remediation_plan`) üretir. Markdown/PDF raporlara, `GET /api/reports/{report_name}/impact` ucuna ve Web Panel **Raporlar** sekmesindeki *"Etki & Düzeltme Analizi"* kartlarına entegredir.

### 6. Asenkron Görev Kuyruğu, Zamanlanmış Taramalar & SSRF Korumalı Webhook'lar (`src/core/`)
- **Asenkron Görev Kuyruğu (`job_manager.py`):** SQLite (`logs/jobs.db`) + `ThreadPoolExecutor(max_workers=2)` ile analiz görevlerini arka planda (`queued` -> `running` -> `completed`/`failed`) yürütür (`POST /api/jobs/run`, `GET /api/jobs`, `GET /api/jobs/{job_id}`).
- **Zamanlanmış Otonom Tarama Motoru (`scheduler.py`):** Harici bağımlılık olmadan (`threading.Event` + `logs/schedules.db`, `SCHEDULER_ENABLED` varsayılan `false`) periyodik taramaları (en az 5 dk aralık) `JobManager` üzerinden yürütür (`GET/POST /api/schedules`, `DELETE /api/schedules/{id}`, `POST /api/schedules/{id}/trigger`). Yeni taramayı önceki raporla `ReportDiffEngine` üzerinden otomatik karşılaştırıp yeni High/Critical regresyon varsa `WebhookNotifier`'a *"Regression / Yeni Kritik Bulgu"* bildirimi gönderir.
- **Güvenlik Kalite Kapısı & İstisna Yönetimi (`policy.py`):** `PolicyGate`, `.env` üzerindeki `POLICY_MAX_HIGH` (varsayılan `0`), `POLICY_MAX_MEDIUM` (`5`) ve `POLICY_MAX_LOW` (`-1` / sınırsız) eşiklerine göre raporları `PASS`/`FAIL` olarak değerlendirir (`GET /api/policy/evaluate/{report_name}`, CLI `--fail-on HIGH|MEDIUM|LOW` -> ihlalde çıkış kodu `2`). `SuppressionStore` (`logs/suppressions.db`), admin onaylı ve süreli (`expires_at`) risk kabul istisnalarını yönetir (`GET/POST/DELETE /api/suppressions`); süresi dolan istisnalar otomatik devre dışı kalır ve susturulan bulgular denetim izi için ayrı sayaçta korunur.
- **Webhook Bildirim Motoru (`notifier.py`):** `WEBHOOK_ENABLED=true` ve `WEBHOOK_MIN_SEVERITY` (varsayılan `HIGH`) üstü bulgu varsa Discord/Slack/Generic JSON uyumlu bildirim gönderir; yalnızca `https://`, izinli `WEBHOOK_ALLOWED_HOSTS`, `follow_redirects=False`, 5 sn timeout, `SecurityGuard.redact_secrets()` maskelemesi ve DNS çözümleme sonrası loopback/RFC1918/metadata IP engeli (`SSRF_BLOCKED`) uygular.

### 7. GitHub Actions CI/CD Güvenlik Hattı (`.github/workflows/ci.yml`)
- `main` dalına yapılan `push` ve `pull_request` işlemlerinde en az yetki ilkesiyle (`permissions: { contents: read }`) otomatik olarak çalışır:
  1. Python 3.11 + sabitlenmiş `requirements.txt` kurulumu ve tam `pytest tests -v` doğrulaması.
  2. Kendi **Self-Audit** kapısı (`src/` SAST + `requirements.txt` SCA + `Dockerfile` + `docker-compose.yml` üzerinde 0 High/Medium bulgu şartı).
  3. Sertleştirilmiş `Dockerfile` derleme doğrulaması (`docker build --no-cache`).

---

## Güvenlik Kalkanları (Defense-in-Depth)

| Kalkan | Uygulama |
| --- | --- |
| **Kapsam Kilidi (`ALLOWED_TARGETS`)** | `ScopeGuard` ve `SecurityGuard`, yalnızca `.env` içinde izin verilen IP/CIDR/domain hedeflerini kabul eder; kapsam dışı tüm hedefleri engeller ve `AuditLogger`'a `BLOCKED` olarak yazar. |
| **Indirect Prompt Injection İzolasyonu** | Dışarıdan yüklenen raporlar, loglar ve araç çıktıları LLM'e iletilmeden önce `<untrusted_report_data>...</untrusted_report_data>` bloklarıyla sarılır; içindeki gömülü kapanış etiketleri nötralize edilir. |
| **Otomatik Secret Maskeleme** | API anahtarları (`sk-...`, `AKIA...`, `ghp_...`), Bearer/JWT token'lar, parolalar ve `.env` değerleri loglara, LLM'e ve PDF çıktısına gitmeden önce `***REDACTED***` olarak maskelenir. |
| **XXE & Boyut Koruması** | XML ayrıştırıcı `<!DOCTYPE`, `<!ENTITY` ve `SYSTEM`/`PUBLIC` varlık tanımlarını reddeder; yükleme ve HTTP istek gövdesi boyut sınırlarını (10 MB / 12 MB) uygular. |
| **Path Traversal Koruması** | `/api/reports/{filename}`, `/download` ve `/pdf` uç noktaları `_safe_resolve_report()` ile yalnızca `reports/` dizini içindeki geçerli dosyalara erişime izin verir. |
| **Web Paneli Öz-Güvenlik Sertleştirmesi** | Sunucu yalnızca `127.0.0.1` üzerinde dinler. Host Header doğrulaması (DNS Rebinding koruması, sahte Host -> `403`), zorunlu güvenlik başlıkları (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`) ve stack trace / yerel yol sızdırmayan hata yönetimi uygulanır. |
| **Kimlik Doğrulama, RBAC & `X-API-Key` (`AUTH_ENABLED`)** | Opsiyonel PBKDF2-HMAC-SHA256 parola doğrulaması (`hmac.compare_digest`), süreli HS256 token (`HttpOnly; SameSite=Strict` cookie veya `Bearer`), CI/CD için `X-API-Key` (`AUTH_API_KEYS`) ve 3 kademeli RBAC (`viewer` / `analyst` / `admin`; yetkisiz erişimde `403` + `AUTH_FORBIDDEN`, kimliksiz erişimde `401` + `AUTH_FAILED`). |
| **Hız Sınırı (`RATE_LIMIT_ENABLED`)** | IP bazlı bellek içi kayan pencere (sliding window) hız sınırı: genel API için dakikada 120, ağır uç noktalar (`/api/run`, `/api/jobs/run`, `/api/analyze`, `/api/reports/import`, `/api/auth/login`, `/api/chat`) için dakikada 20 istek; aşımda `429 Too Many Requests` + `Retry-After`. |
| **SSRF Korumalı Webhook (`WEBHOOK_ENABLED`)** | Yalnızca `https://` şeması, `WEBHOOK_ALLOWED_HOSTS` domain beyaz listesi, DNS çözümü sonrası loopback / RFC1918 / link-local / cloud metadata (`169.254.169.254`) engeli (`SSRF_BLOCKED`), redirect kapalı (`follow_redirects=False`), 5 sn timeout ve otomatik secret maskeleme. |
| **Kriptografik Hash-Zincirli Denetim İzi (`AuditLogger`)** | Her denetim kaydı bir önceki kaydın SHA-256 `entry_hash` değerine (`prev_hash`, ilk kayıt `GENESIS`) kriptografik olarak bağlanır. `verify_chain()` ve `GET /api/audit/verify` uç noktası SQLite üzerindeki tek bir satır değişikliğinde dahi manipülasyonu (`valid: false`, `broken_at_id`) anında yakalar. |

---

## Kurulum

### Gereksinimler
- Python **3.11+**
- (İsteğe bağlı) OmniRoute veya OpenAI-uyumlu yerel/uzak LLM sunucusu

### Adım Adım Kurulum (Windows PowerShell)

```powershell
# 1. Sanal ortam oluşturun
python -m venv .venv

# 2. Sabitlenmiş bağımlılıkları kurun
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

# 3. Ortam yapılandırma dosyasını oluşturun
Copy-Item .env.example .env
# .env dosyasını açıp OMNIROUTE_BASE_URL, OMNIROUTE_API_KEY, ALLOWED_TARGETS
# ve isteğe bağlı AUTH_* / RATE_LIMIT_* ayarlarını düzenleyin.
```

#### Opsiyonel Kimlik Doğrulama, RBAC, API Anahtarı ve Hız Sınırı Ayarları (`.env`)
- `AUTH_ENABLED=true` yapıldığında `/api/health`, `/api/auth/login`, `/api/auth/status` ve `/api/auth/logout` dışındaki tüm `/api/*` uç noktaları kimlik doğrulaması ve rol yetkisi kontrolünden geçer.
- **RBAC Yetki Matrisi (`AUTH_USERS_JSON` veya `AUTH_API_KEYS`):**
  - `viewer`: Salt okunur erişim (`GET /api/reports*`, `/api/reports/diff`, `/api/policy/evaluate/*`, `/api/suppressions`, `/api/analytics/summary`, `/api/schedules`, `/api/jobs*`, `/api/memory*`, `/api/audit*`, `/api/status`, `/api/health`).
  - `analyst`: `viewer` yetkileri + analiz başlatma (`POST /api/run`, `POST /api/jobs/run`), zamanlama tetikleme (`POST /api/schedules/{id}/trigger`), rapor yükleme (`POST /api/reports/import`) ve uzman sohbet (`POST /api/chat`).
  - `admin`: Tüm yetkiler (istisna ekleme/silme `POST/DELETE /api/suppressions*`, zamanlama ekleme/silme `POST/DELETE /api/schedules*` ve bilgi tabanı besleme `POST /api/memory/seed` dahil).
- **CI/CD için `X-API-Key`:** `AUTH_API_KEYS=viewer:anahtar1,analyst:anahtar2` tanımlanarak otomasyon/CI script'leri sabit zamanlı doğrulamayla `X-API-Key` başlığı üzerinden API'ye erişebilir.
- `RATE_LIMIT_ENABLED`, `RATE_LIMIT_GENERAL_PER_MIN` (varsayılan: `120`) ve `RATE_LIMIT_HEAVY_PER_MIN` (varsayılan: `20`) ile hız sınırı ortam bazlı ayarlanabilir.

---

## Çalıştırma

### 1. Yerel Yönetim Paneli (`127.0.0.1:8000`)

```powershell
.\.venv\Scripts\python.exe src\main.py --web --port 8000
```

Tarayıcıdan `http://127.0.0.1:8000` adresini açın. Panel üzerinden:
- **Yeni Analiz Başlat:** Full Audit (Tek Tık Kapsamlı Denetim), SAST, Yapılandırma, Bulut/K8s, İşletim Sistemi, Bağımlılık/SBOM veya Adli Analiz başlatabilir, sonuçları **PDF İndir** ile kurumsal PDF olarak alabilirsiniz.
- **Rapor Yükle (Nmap / ZAP):** `.xml` veya `.json` tarama çıktısını yükleyip risk öncelikli değerlendirme ve PDF raporu üretebilirsiniz.
- **Uzman Danışman:** Yerel RAG bilgi tabanı destekli teknik sohbet yürütebilirsiniz.
- **Raporlar / Hafıza Arama / Denetim Kayıtları:** Tüm geçmiş raporları inceleyebilir, PDF/MD/JSON indirebilir ve SQLite audit loglarını izleyebilirsiniz.

### 2. CLI Kullanım Örnekleri

```powershell
# Kapsamlı Tek Tık Denetim (Full Audit + JSON, SARIF 2.1.0 & CI Quality Gate --fail-on)
.\.venv\Scripts\python.exe src\main.py --full-audit .\src --export-json --export-sarif --fail-on HIGH

# Çoklu Ajan Kaynak Kodu SAST Taraması
.\.venv\Scripts\python.exe src\main.py --scan-code .\src --multi-agent

# Yapılandırma / Bulut / OS / Bağımlılık / Adli Analiz
.\.venv\Scripts\python.exe src\main.py --audit-config .\Dockerfile --multi-agent
.\.venv\Scripts\python.exe src\main.py --audit-cloud .\infra --multi-agent
.\.venv\Scripts\python.exe src\main.py --audit-os .\configs --multi-agent
.\.venv\Scripts\python.exe src\main.py --audit-deps .\requirements.txt --multi-agent
.\.venv\Scripts\python.exe src\main.py --forensics .\sample.bin --multi-agent

# Bilgi Tabanını Metodolojilerle Besleme ve Arama
.\.venv\Scripts\python.exe src\main.py --seed-kb
.\.venv\Scripts\python.exe src\main.py --memory-search "SQL Injection"

# Uzman Danışman CLI Sorgusu
.\.venv\Scripts\python.exe src\main.py --ask "Nmap 445/tcp SMB açık port triage adımları nelerdir?"
```

### 3. Docker ile Çalıştırma (Sertleştirilmiş Konteyner)

Proje, çok aşamalı `python:3.11-slim` tabanlı, root olmayan (`appuser`) ve Türkçe PDF için `fonts-dejavu-core` içeren sertleştirilmiş konteyner tanımıyla gelir:

```powershell
# 1. .env dosyasının hazır olduğundan emin olun (asla imaj içine kopyalanmaz, env_file ile enjekte edilir)
Copy-Item .env.example .env

# 2. Konteyneri derleyin ve yalnızca 127.0.0.1:8000 üzerinde başlatın
docker compose up -d --build

# 3. Sağlık kontrolünü doğrulayın (AUTH_ENABLED=true olsa dahi /api/health 200 döner)
Invoke-RestMethod http://127.0.0.1:8000/api/health
```

**Konteyner Güvenlik Sertleştirmeleri:**
- **Non-Root Çalışma:** Konteyner `appuser` (UID `10001`) ile çalışır; yalnızca `/app/logs` ve `/app/reports` dizinleri yazılabilirdir.
- **Kısıtlı Çalışma Zamanı:** `security_opt: ["no-new-privileges:true"]`, `cap_drop: ["ALL"]`, `read_only: true` ve `127.0.0.1:8000:8000` loopback port eşlemesi uygulanır.
- **Gizli Veri İzolasyonu:** `.dockerignore` dosyası `.env`, `.venv/`, `.git/`, `logs/`, `reports/`, `*.db`, `__pycache__/` ve `tests/` dizinlerini imaj bağlamından dışlar.
- **Otomatik Sağlık Kontrolü:** `HEALTHCHECK` talimatı her 30 saniyede bir `/api/health` uç noktasını kontrol eder.

### 4. Testleri Çalıştırma

```powershell
.\.venv\Scripts\pytest.exe tests -v
```

---

## Proje Dizin Yapısı

```text
siber-ajan/
├── .github/workflows/ci.yml     # En az yetkili GitHub Actions CI/CD güvenlik ve Docker doğrulama hattı
├── .env.example                 # Ortam değişkeni şablonu (gerçek anahtar içermez)
├── .gitignore                   # .env, .venv/, logs/, reports/, *.db hariç tutulur
├── .dockerignore                # .env, .venv/, .git/, logs/, reports/, *.db, tests/ imajdan dışlanır
├── Dockerfile                   # Çok aşamalı, non-root (appuser), DejaVu fontlu ve HEALTHCHECK'li imaj
├── docker-compose.yml           # 127.0.0.1:8000, cap_drop: ALL, no-new-privileges, kalıcı volume'lar
├── requirements.txt             # Sabitlenmiş Python bağımlılık sürümleri
├── knowledge_base/              # RAG metodoloji ve triage dokümanları (.md)
├── src/
│   ├── main.py                  # CLI giriş noktası ve --web başlatıcı
│   ├── core/                    # ScopeGuard, SecurityGuard, AuditLogger, KnowledgeBase, OmniRouteClient
│   ├── tools/                   # SAST, Offline SCA, SBOM, Config, Cloud, OS, Forensics, Nmap/ZAP Importer
│   ├── agents/                  # Orchestrator, Verification, Reporting, Advisor ve uzman ajanlar
│   ├── reporting/               # Kurumsal Türkçe PDF rapor üretici (fpdf2)
│   └── web/                     # Sertleştirilmiş FastAPI uygulaması ve koyu tema tek sayfa panel
└── tests/                       # Birim, entegrasyon ve güvenlik sertleştirme pytest paketi
```
