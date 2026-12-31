# PROJECT_STATE.md

## Mevcut Durum

- **Aşama 3 (MVP Çekirdeği):** Tamamlandı ve doğrulandı (`ScopeGuard`, `AuditLogger`, `OmniRouteClient`, temel CLI).
- **Aşama 4 (Modüler Araç Mimarisi & Kaynak Kodu Güvenliği Modülü):** Tamamlandı ve doğrulandı (`ToolResult`, `BaseTool`, `ToolRegistry`, `CodeSecurityScanner`, `--scan-code`).
- **Aşama 5 (Çoklu Ajan Sistemi):** Tamamlandı ve doğrulandı (`BaseAgent`, `AgentResult`, `SourceCodeAnalysisAgent`, `VerificationAgent`, `ReportingAgent`, `OrchestratorAgent`, `--multi-agent`).
- **Aşama 6 (Pasif Rapor & Yapılandırma Denetimi):** Tamamlandı ve doğrulandı (`PassiveReportParser`, `ConfigHardeningAuditor`, `DefensiveAnalysisAgent`, `--analyze-report`, `--audit-config`).
- **Aşama 7 (Yerel Hafıza ve Kontrollü Bilgi Tabanı):** Tamamlandı ve doğrulandı (`MemoryEntry`, `KnowledgeBase` SQLite+FTS5, `historical_context` karşılaştırması, `--memory-search`).
- **Aşama 8 (Yerel Yönetim Paneli / Dashboard):** Tamamlandı ve doğrulandı (FastAPI + `127.0.0.1` yerel arayüz, path traversal korumalı rapor görüntüleme, `--web`).

## Klasör Yapısı

```text
siber-ajan/
├── .env.example                 # OmniRoute ve kapsam (ALLOWED_TARGETS) şablonu
├── PROJECT_STATE.md             # Proje durum ve mimari özeti
├── requirements.txt             # Python 3.11 bağımlılıkları (openai, pydantic, dotenv, pytest, fastapi, uvicorn, httpx)
├── src/
│   ├── __init__.py
│   ├── main.py                  # CLI (--target/--task, --scan-code, --analyze-report, --audit-config, --multi-agent, --memory-search, --web)
│   ├── core/
│   │   ├── __init__.py
│   │   ├── audit.py             # SQLite tabanlı UTC AuditLogger (logs/audit.db)
│   │   ├── llm_client.py        # OmniRoute OpenAI-uyumlu istemci
│   │   ├── memory.py            # SQLite + FTS5 tabanlı KnowledgeBase & MemoryEntry (logs/memory.db)
│   │   └── scope.py             # ScopeGuard (IP/CIDR/domain + localhost engeli)
│   ├── tools/
│   │   ├── __init__.py
│   │   ├── base.py              # ToolResult, BaseTool (ABC), ToolRegistry
│   │   ├── code_scanner.py      # Statik kaynak kodu güvenliği tarayıcısı (SAST)
│   │   ├── report_parser.py     # Pasif SARIF / JSON / log ayrıştırıcı (PassiveReportParser)
│   │   └── config_auditor.py    # Salt okunur yapılandırma sertleştirme denetçisi (ConfigHardeningAuditor)
│   ├── agents/
│   │   ├── __init__.py
│   │   ├── base.py              # AgentResult, BaseAgent (ABC)
│   │   ├── code_agent.py        # SourceCodeAnalysisAgent (SAST uzman ajanı)
│   │   ├── analysis_agent.py    # DefensiveAnalysisAgent (pasif rapor & yapılandırma uzman ajanı)
│   │   ├── verification_agent.py# VerificationAgent (yanlış pozitif eleme & KnowledgeBase kaydı)
│   │   ├── reporting_agent.py   # ReportingAgent (Türkçe Markdown rapor + Geçmiş Bulgularla Karşılaştırma)
│   │   └── orchestrator.py      # OrchestratorAgent (hafıza sorgusu + uzman seçimi + çoklu ajan orkestrasyonu)
│   └── web/
│       ├── __init__.py
│       ├── app.py               # Yalnızca 127.0.0.1 yerel FastAPI uygulaması (/api/status, /api/run, /api/reports, /api/memory, /api/audit)
│       └── static/
│           └── index.html       # Koyu tema (dark mode) tek sayfa Türkçe yönetim paneli
├── tests/
│   ├── test_core.py             # Çekirdek ve CLI kapsam/denetim testleri
│   ├── test_tools.py            # ToolRegistry, CodeSecurityScanner ve --scan-code testleri
│   ├── test_agents.py           # Çoklu ajan zinciri, VerificationAgent ve --multi-agent testleri
│   ├── test_defensive.py        # PassiveReportParser, ConfigHardeningAuditor ve savunma akışı testleri
│   ├── test_memory.py           # KnowledgeBase FTS5/deduplication, geçmiş karşılaştırma ve --memory-search testleri
│   └── test_web.py              # FastAPI TestClient, path traversal engeli ve --web localhost testi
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

# 5) Yerel bilgi tabanında geçmiş doğrulanmış bulgu/çözüm arama (Aşama 7)
.\.venv\Scripts\python.exe src\main.py --memory-search "PY-EVAL"

# 6) Yerel Yönetim Panelini başlatma (yalnızca 127.0.0.1 üzerinde, Aşama 8)
.\.venv\Scripts\python.exe src\main.py --web --port 8000
```

## Mimari Kurallar

1. **ScopeGuard Zorunluluğu:** Tüm hedef tabanlı işlemler `ALLOWED_TARGETS` listesine göre doğrulanır; `127.0.0.1`, `::1` ve `localhost` açıkça izin verilmedikçe reddedilir.
2. **AuditLogger İzlenebilirliği:** Her kapsam kontrolü, araç taraması, hafıza sorgusu, panel başlatma ve çoklu ajan aşaması UTC ISO-8601 zaman damgasıyla `logs/audit.db` veritabanına kaydedilir (`BLOCKED`, `STARTED`, `COMPLETED`, `FAILED`, `SKIPPED`).
3. **OmniRoute Soyutlaması:** Tüm LLM çağrıları `OmniRouteClient` üzerinden merkezi olarak yönetilir; model ve uç nokta `.env` ile yapılandırılır.
4. **Modüler Araç Sözleşmesi:** Yeni güvenlik araçları `BaseTool` arayüzünü uygular, standart `ToolResult` döner ve `ToolRegistry` üzerinden yönetilir.
5. **Kontrollü Hafıza ve Çoklu Ajan Akışı:** `OrchestratorAgent` başlangıçta `KnowledgeBase.get_target_history` ile geçmiş bağlamı (`historical_context`) yükler; `VerificationAgent` sadece doğrulanmış bulguları `trust_score=0.9` ile bilgi tabanına kaydeder; `ReportingAgent` geçmiş bulgular varsa **"Geçmiş Bulgularla Karşılaştırma"** bölümünü ekler.
6. **Yerel Panel Güvenliği:** Yönetim paneli yalnızca `127.0.0.1` arayüzünde dinler ve `/api/reports/{filename}` uç noktası sıkı path traversal koruması uygular.

## Sıradaki Adımlar

- SARIF dışa aktarım desteği ve CI/CD entegrasyonu için eşik tabanlı (`--fail-on high`) çıkış kodu desteği.
- Çevrimdışı bağımlılık/SBOM (lockfile) güvenlik inceleme aracı eklenmesi.
- Panel üzerinde rapor indirme ve geçmiş taramalar arası görsel fark (delta) karşılaştırması.
