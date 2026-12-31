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
- **Aşama 13 (Bağımlılık ve Tedarik Zinciri Denetimi + SBOM):** Tamamlandı ve doğrulandı (`DependencySupplyChainAuditor` — `requirements.txt`/`package.json`/`pyproject.toml`, sabitlenmemiş sürüm, riskli paket/install betiği, SimpleSBOM JSON; `--audit-deps` ve Web `audit-deps` modu).
- **Aşama 14 (Kapsamlı Tek Tık Denetim & Rapor Dışa Aktarma):** Tamamlandı ve doğrulandı (`OrchestratorAgent` `full-audit` akışı: Kod + Config + Bulut + Bağımlılık tek seferde birleşik rapor; `ReportingAgent` `--export-json` yapısal JSON dışa aktarımı; Web panelinde `full-audit` modu ve `GET /api/reports/{filename}/download` tek tık indirme).
- **Aşama 15 (Uzman Sohbet & CTF/Lab Danışmanı):** Tamamlandı ve doğrulandı (`SecurityAdvisorAgent` RAG + `tier="strong"`, `ChatHistoryStore` SQLite `logs/chat_history.db`, `--ask`, `POST /api/chat`, `GET /api/chat/history` ve panelde **"Uzman Sohbet (CTF & Lab)"** sekmesi).
- **Aşama 16 (Bilgi Tabanı Metodoloji Besleme):** Tamamlandı ve doğrulandı (`kb_seeder.py` — idempotent `trust_score=1.0`, `category="methodology"` OWASP Top 10, Nmap/Servis yorumlama, Linux/Windows sertleştirme ve CTF/Lab akışı; CLI `--seed-kb` ve Web `POST /api/memory/seed`).

## Klasör Yapısı

```text
siber-ajan/
├── .env.example                 # OmniRoute (DEFAULT/FAST/STRONG_MODEL) ve kapsam (ALLOWED_TARGETS) şablonu
├── BACKLOG.md                   # Geliştirme aşamaları takip listesi
├── PROJECT_STATE.md             # Proje durum ve mimari özeti
├── requirements.txt             # Python 3.11 bağımlılıkları (openai, pydantic, dotenv, pytest, fastapi, uvicorn, httpx, PyYAML)
├── src/
│   ├── __init__.py
│   ├── main.py                  # CLI (--target/--task, --full-audit, --export-json, --scan-code, --analyze-report, --audit-config, --audit-cloud, --forensics, --audit-os, --audit-deps, --multi-agent, --memory-search, --seed-kb, --ask, --web)
│   ├── core/
│   │   ├── __init__.py
│   │   ├── audit.py             # SQLite tabanlı UTC AuditLogger + get_total_tokens_logged()
│   │   ├── chat_history.py      # SQLite tabanlı ChatHistoryStore (logs/chat_history.db)
│   │   ├── kb_seeder.py         # Idempotent siber güvenlik metodoloji besleyici (trust_score=1.0)
│   │   ├── llm_client.py        # Katmanlı OmniRouteClient (tier=fast|strong, last_usage, AuditLogger kaydı)
│   │   ├── memory.py            # SQLite + FTS5 tabanlı KnowledgeBase & MemoryEntry (category="methodology" destekli)
│   │   └── scope.py             # ScopeGuard (IP/CIDR/domain + localhost engeli)
│   ├── tools/
│   │   ├── __init__.py
│   │   ├── base.py              # ToolResult, BaseTool (ABC), ToolRegistry
│   │   ├── code_scanner.py      # Statik kaynak kodu güvenliği tarayıcısı (SAST)
│   │   ├── report_parser.py     # Pasif SARIF / JSON / log ayrıştırıcı (PassiveReportParser)
│   │   ├── config_auditor.py    # Salt okunur yapılandırma sertleştirme denetçisi (ConfigHardeningAuditor)
│   │   ├── cloud_auditor.py     # Salt okunur Bulut & Container denetçisi (AWS IAM / Compose / K8s)
│   │   ├── forensics_analyzer.py# Salt okunur Dijital Adli Analiz & IOC çıkarıcı (ForensicsArtifactAnalyzer)
│   │   ├── os_hardening_auditor.py # Salt okunur Linux & Windows OS / PowerShell sertleştirme denetçisi
│   │   └── dependency_auditor.py# Salt okunur Bağımlılık & Tedarik Zinciri denetçisi + SimpleSBOM
│   ├── agents/
│   │   ├── __init__.py
│   │   ├── base.py              # AgentResult, BaseAgent (ABC)
│   │   ├── advisor_agent.py     # SecurityAdvisorAgent (RAG + tier="strong" uzman sohbet & CTF/Lab danışmanı)
│   │   ├── code_agent.py        # SourceCodeAnalysisAgent (SAST uzman ajanı)
│   │   ├── analysis_agent.py    # DefensiveAnalysisAgent (pasif rapor, config, bulut ve bağımlılık/SBOM uzman ajanı)
│   │   ├── forensics_agent.py   # DigitalForensicsAgent (adli dosya inceleme & IOC uzman ajanı)
│   │   ├── os_agent.py          # OSSecurityAgent (Linux & Windows OS sertleştirme uzman ajanı)
│   │   ├── verification_agent.py# VerificationAgent (tier="fast", yanlış pozitif eleme & KnowledgeBase kaydı)
│   │   ├── reporting_agent.py   # ReportingAgent (tier="strong", Türkçe Markdown + --export-json + Geçmiş Karşılaştırma)
│   │   └── orchestrator.py      # OrchestratorAgent (hafıza sorgusu + uzman seçimi + full-audit + toplam token özeti)
│   └── web/
│       ├── __init__.py
│       ├── app.py               # Yalnızca 127.0.0.1 yerel FastAPI uygulaması (7 araç, full-audit, /download, /api/chat, /api/memory/seed)
│       └── static/
│           └── index.html       # Koyu tema (dark mode) tek sayfa Türkçe yönetim paneli + Uzman Sohbet + Seed KB + İndir
├── tests/
│   ├── test_core.py
│   ├── test_tools.py
│   ├── test_agents.py
│   ├── test_defensive.py
│   ├── test_memory.py
│   ├── test_web.py
│   ├── test_routing.py
│   ├── test_cloud.py
│   ├── test_forensics.py
│   ├── test_os_audit.py
│   ├── test_deps.py
│   ├── test_full_audit.py
│   ├── test_advisor.py
│   └── test_kb_seeder.py        # Idempotent metodoloji besleme, RAG entegrasyonu, --seed-kb ve /api/memory/seed testleri
├── logs/                        # Çalışma zamanı SQLite veritabanları (audit.db, memory.db, chat_history.db)
└── reports/                     # Üretilen Markdown/JSON güvenlik raporları
```

## Kullanılabilir CLI Komutları

```powershell
# Bilgi Tabanını Yüksek Güvenilirlikli Metodolojilerle Besleme (Aşama 16)
.\.venv\Scripts\python.exe src\main.py --seed-kb

# Uzman Sohbet & CTF/Lab Danışmanı (Aşama 15)
.\.venv\Scripts\python.exe src\main.py --ask "OWASP IDOR ve SSRF risklerini nasıl doğrularım?"

# Kapsamlı Tek Tık Denetim (Kod + Config + Bulut + Bağımlılık) + JSON Dışa Aktarım (Aşama 14)
.\.venv\Scripts\python.exe src\main.py --full-audit . --export-json

# Tekil Uzman Modları
.\.venv\Scripts\python.exe src\main.py --target 10.0.2.15 --task "Initial security assessment plan"
.\.venv\Scripts\python.exe src\main.py --scan-code src --multi-agent
.\.venv\Scripts\python.exe src\main.py --analyze-report path\to\scan.sarif --multi-agent
.\.venv\Scripts\python.exe src\main.py --audit-config . --multi-agent
.\.venv\Scripts\python.exe src\main.py --audit-cloud path\to\infra --multi-agent
.\.venv\Scripts\python.exe src\main.py --forensics path\to\artifact.bin --multi-agent
.\.venv\Scripts\python.exe src\main.py --audit-os path\to\os_exports --multi-agent
.\.venv\Scripts\python.exe src\main.py --audit-deps . --multi-agent
.\.venv\Scripts\python.exe src\main.py --memory-search "OWASP"

# Yerel Yönetim Paneli (yalnızca 127.0.0.1 üzerinde)
.\.venv\Scripts\python.exe src\main.py --web --port 8000
```

## Sıradaki Adım (Opsiyonel)

- **Aşama 15 (Opsiyonel):** Mobil Güvenlik — `AndroidManifest.xml` statik denetimi (`--audit-android`), yalnızca kullanıcı açıkça isterse.
