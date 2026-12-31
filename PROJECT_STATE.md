# PROJECT_STATE.md

## Mevcut Durum

- **Aşama 3 (MVP Çekirdeği):** Tamamlandı ve doğrulandı (`ScopeGuard`, `AuditLogger`, `OmniRouteClient`, temel CLI).
- **Aşama 4 (Modüler Araç Mimarisi & Kaynak Kodu Güvenliği Modülü):** Tamamlandı ve doğrulandı (`ToolResult`, `BaseTool`, `ToolRegistry`, `CodeSecurityScanner`, `--scan-code`).
- **Aşama 5 (Çoklu Ajan Sistemi):** Tamamlandı ve doğrulandı (`BaseAgent`, `AgentResult`, `SourceCodeAnalysisAgent`, `VerificationAgent`, `ReportingAgent`, `OrchestratorAgent`, `--multi-agent`).
- **Aşama 6 (Pasif Rapor & Yapılandırma Denetimi):** Tamamlandı ve doğrulandı (`PassiveReportParser`, `ConfigHardeningAuditor`, `DefensiveAnalysisAgent`, `--analyze-report`, `--audit-config`).
- **Aşama 7 (Yerel Hafıza ve Kontrollü Bilgi Tabanı):** Tamamlandı ve doğrulandı (`MemoryEntry`, `KnowledgeBase` SQLite+FTS5, `historical_context` karşılaştırması, `--memory-search`).
- **Aşama 8 (Yerel Yönetim Paneli / Dashboard):** Tamamlandı ve doğrulandı (FastAPI + `127.0.0.1` yerel arayüz, path traversal korumalı rapor görüntüleme, `--web`).
- **Aşama 9 (Katmanlı Model Yönlendirme ve Token Takibi):** Tamamlandı ve doğrulandı (`FAST_MODEL`/`STRONG_MODEL`, `tier="fast"|"strong"`, `last_usage`, SQLite token loglama, `/api/status` model & token göstergesi).
- **Aşama 10 (Bulut ve Container Güvenliği Denetim Modülü):** Tamamlandı ve doğrulandı (`CloudContainerAuditor` — AWS IAM JSON, Docker Compose, Kubernetes YAML; `--audit-cloud` ve Web `audit-cloud` modu).
- **Aşama 11 (Dijital Adli Analiz & IOC Çıkarımı):** Tamamlandı ve doğrulandı (`ForensicsArtifactAnalyzer` — MD5/SHA-1/SHA-256, magic bytes uyuşmazlığı, Shannon entropi, IOC çıkarımı; `DigitalForensicsAgent`, `--forensics` ve Web `forensics` modu).
- **Aşama 12 (Linux & Windows Savunma / Sistem Sertleştirme Denetimi):** Tamamlandı ve doğrulandı (`OSSecurityAuditor` — Linux `sysctl.conf`/`sudoers`/`cron` & Windows PowerShell/Registry/Secpol; `OSSecurityAgent`, `--audit-os` ve Web `audit-os` modu).

## Klasör Yapısı

```text
siber-ajan/
├── .env.example                 # OmniRoute (DEFAULT/FAST/STRONG_MODEL) ve kapsam (ALLOWED_TARGETS) şablonu
├── BACKLOG.md                   # Kalan geliştirme aşamaları listesi
├── PROJECT_STATE.md             # Proje durum ve mimari özeti
├── requirements.txt             # Python 3.11 bağımlılıkları (openai, pydantic, dotenv, pytest, fastapi, uvicorn, httpx, PyYAML)
├── src/
│   ├── __init__.py
│   ├── main.py                  # CLI (--target/--task, --scan-code, --analyze-report, --audit-config, --audit-cloud, --forensics, --audit-os, --multi-agent, --memory-search, --web)
│   ├── core/
│   │   ├── __init__.py
│   │   ├── audit.py             # SQLite tabanlı UTC AuditLogger + get_total_tokens_logged() (logs/audit.db)
│   │   ├── llm_client.py        # Katmanlı OmniRouteClient (tier=fast|strong, last_usage, AuditLogger kaydı)
│   │   ├── memory.py            # SQLite + FTS5 tabanlı KnowledgeBase & MemoryEntry (logs/memory.db)
│   │   └── scope.py             # ScopeGuard (IP/CIDR/domain + localhost engeli)
│   ├── tools/
│   │   ├── __init__.py
│   │   ├── base.py              # ToolResult, BaseTool (ABC), ToolRegistry
│   │   ├── code_scanner.py      # Statik kaynak kodu güvenliği tarayıcısı (SAST)
│   │   ├── report_parser.py     # Pasif SARIF / JSON / log ayrıştırıcı (PassiveReportParser)
│   │   ├── config_auditor.py    # Salt okunur yapılandırma sertleştirme denetçisi (ConfigHardeningAuditor)
│   │   ├── cloud_auditor.py     # Salt okunur Bulut & Container denetçisi (AWS IAM / Compose / K8s)
│   │   ├── forensics_analyzer.py# Salt okunur Dijital Adli Analiz & IOC çıkarıcı (ForensicsArtifactAnalyzer)
│   │   └── os_hardening_auditor.py # Salt okunur Linux & Windows OS / PowerShell sertleştirme denetçisi (OSSecurityAuditor)
│   ├── agents/
│   │   ├── __init__.py
│   │   ├── base.py              # AgentResult, BaseAgent (ABC)
│   │   ├── code_agent.py        # SourceCodeAnalysisAgent (SAST uzman ajanı)
│   │   ├── analysis_agent.py    # DefensiveAnalysisAgent (pasif rapor, yapılandırma ve bulut/container uzman ajanı)
│   │   ├── forensics_agent.py   # DigitalForensicsAgent (adli dosya inceleme & IOC uzman ajanı)
│   │   ├── os_agent.py          # OSSecurityAgent (Linux & Windows OS sertleştirme uzman ajanı)
│   │   ├── verification_agent.py# VerificationAgent (tier="fast", yanlış pozitif eleme & KnowledgeBase kaydı)
│   │   ├── reporting_agent.py   # ReportingAgent (tier="strong", Türkçe Markdown rapor + Geçmiş Bulgularla Karşılaştırma)
│   │   └── orchestrator.py      # OrchestratorAgent (hafıza sorgusu + uzman seçimi + toplam token özeti)
│   └── web/
│       ├── __init__.py
│       ├── app.py               # Yalnızca 127.0.0.1 yerel FastAPI uygulaması (6 araç, scan-code/audit-config/analyze-report/audit-cloud/forensics/audit-os)
│       └── static/
│           └── index.html       # Koyu tema (dark mode) tek sayfa Türkçe yönetim paneli
├── tests/
│   ├── test_core.py             # Çekirdek ve CLI kapsam/denetim testleri
│   ├── test_tools.py            # ToolRegistry, CodeSecurityScanner ve --scan-code testleri
│   ├── test_agents.py           # Çoklu ajan zinciri, VerificationAgent ve --multi-agent testleri
│   ├── test_defensive.py        # PassiveReportParser, ConfigHardeningAuditor ve savunma akışı testleri
│   ├── test_memory.py           # KnowledgeBase FTS5/deduplication, geçmiş karşılaştırma ve --memory-search testleri
│   ├── test_web.py              # FastAPI TestClient, path traversal engeli ve --web localhost testi
│   ├── test_routing.py          # Katmanlı model yönlendirme, token kullanımı/loglama ve /api/status testleri
│   ├── test_cloud.py            # CloudContainerAuditor (IAM/Compose/K8s), Orchestrator, CLI --audit-cloud ve Web testleri
│   ├── test_forensics.py        # ForensicsArtifactAnalyzer (hash/magic/entropi/IOC), DigitalForensicsAgent, CLI --forensics ve Web testleri
│   └── test_os_audit.py         # OSSecurityAuditor (Linux/Windows), OSSecurityAgent, CLI --audit-os ve Web testleri
├── logs/                        # Çalışma zamanı SQLite veritabanları (audit.db, memory.db)
└── reports/                     # Üretilen Markdown/JSON güvenlik raporları
```

## Kullanılabilir CLI Komutları

```powershell
# 1) Yetkili kapsam içinde başlangıç keşif/değerlendirme planı (Aşama 3)
.\.venv\Scripts\python.exe src\main.py --target 10.0.2.15 --task "Initial security assessment plan"

# 2) Statik kaynak kodu taraması (Aşama 4 & 5)
.\.venv\Scripts\python.exe src\main.py --scan-code src --multi-agent

# 3) Pasif güvenlik raporu (SARIF / JSON) veya log dosyası analizi (Aşama 6)
.\.venv\Scripts\python.exe src\main.py --analyze-report path\to\scan.sarif --multi-agent

# 4) Yapılandırma sertleştirme (hardening) denetimi (Aşama 6)
.\.venv\Scripts\python.exe src\main.py --audit-config . --multi-agent

# 5) Bulut ve Container güvenliği denetimi — AWS IAM / Docker Compose / K8s (Aşama 10)
.\.venv\Scripts\python.exe src\main.py --audit-cloud path\to\infra --multi-agent

# 6) Dijital adli dosya incelemesi ve IOC çıkarımı — salt okunur (Aşama 11)
.\.venv\Scripts\python.exe src\main.py --forensics path\to\artifact.bin --multi-agent

# 7) Linux & Windows işletim sistemi / PowerShell sertleştirme denetimi (Aşama 12)
.\.venv\Scripts\python.exe src\main.py --audit-os path\to\os_exports --multi-agent

# 8) Yerel bilgi tabanında geçmiş doğrulanmış bulgu/çözüm arama (Aşama 7)
.\.venv\Scripts\python.exe src\main.py --memory-search "OS-LINUX-SUDOERS"

# 9) Yerel Yönetim Panelini başlatma (yalnızca 127.0.0.1 üzerinde, Aşama 8-12)
.\.venv\Scripts\python.exe src\main.py --web --port 8000
```

## Mimari Kurallar

1. **ScopeGuard Zorunluluğu:** Tüm hedef tabanlı işlemler `ALLOWED_TARGETS` listesine göre doğrulanır; `127.0.0.1`, `::1` ve `localhost` açıkça izin verilmedikçe reddedilir.
2. **AuditLogger İzlenebilirliği:** Her kapsam kontrolü, araç taraması, LLM çağrısı (model + token kullanımı), hafıza sorgusu, panel başlatma ve çoklu ajan aşaması UTC ISO-8601 zaman damgasıyla `logs/audit.db` veritabanına kaydedilir.
3. **Katmanlı OmniRoute Yönlendirmesi:** `VerificationAgent` hızlı doğrulama için `tier="fast"` (`FAST_MODEL`), `ReportingAgent` derin teknik raporlama için `tier="strong"` (`STRONG_MODEL`) kullanır; her ikisi de tanımsızsa `DEFAULT_MODEL` değerine düşer ve tüm token kullanımı `AuditLogger` + panel üzerinden izlenir.
4. **Modüler Araç Sözleşmesi:** Tüm güvenlik denetim araçları (`CodeSecurityScanner`, `PassiveReportParser`, `ConfigHardeningAuditor`, `CloudContainerAuditor`, `ForensicsArtifactAnalyzer`, `OSSecurityAuditor`) `BaseTool` arayüzünü uygular, salt okunur çalışır, standart `ToolResult` döner ve `ToolRegistry` üzerinden yönetilir.
5. **Kontrollü Hafıza ve Çoklu Ajan Akışı:** `OrchestratorAgent` başlangıçta `KnowledgeBase.get_target_history` ile geçmiş bağlamı (`historical_context`) yükler; yalnızca ilgili uzman ajanı (`SourceCodeAnalysisAgent`, `DefensiveAnalysisAgent`, `DigitalForensicsAgent`, `OSSecurityAgent`) çalıştırır; `VerificationAgent` sadece doğrulanmış bulguları `trust_score=0.9` ile bilgi tabanına kaydeder; `ReportingAgent` geçmiş bulgular varsa **"Geçmiş Bulgularla Karşılaştırma"** bölümünü ekler.
6. **Yerel Panel Güvenliği:** Yönetim paneli yalnızca `127.0.0.1` arayüzünde dinler ve `/api/reports/{filename}` uç noktası sıkı path traversal koruması uygular.

## Sıradaki Adımlar (BACKLOG.md)

- **Aşama 13:** Bağımlılık ve Tedarik Zinciri (Dependency / Supply-Chain) Denetimi + SBOM JSON özeti (`--audit-deps`).
- **Aşama 14:** Kapsamlı Tek Tık Denetim (`full-audit`) & JSON/dosya indirme desteği (`--export-json`, `/api/reports/{filename}/download`).
- **Aşama 15 (Opsiyonel):** Mobil Güvenlik — `AndroidManifest.xml` statik denetimi (`--audit-android`).
