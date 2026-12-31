# PROJECT_STATE.md

## Mevcut Durum

- **Aşama 3 (MVP Çekirdeği):** Tamamlandı ve doğrulandı (`ScopeGuard`, `AuditLogger`, `OmniRouteClient`, temel CLI).
- **Aşama 4 (Modüler Araç Mimarisi & Kaynak Kodu Güvenliği Modülü):** Tamamlandı ve doğrulandı (`ToolResult`, `BaseTool`, `ToolRegistry`, `CodeSecurityScanner`, `--scan-code`).
- **Aşama 5 (Çoklu Ajan Sistemi):** Tamamlandı ve doğrulandı (`BaseAgent`, `AgentResult`, `SourceCodeAnalysisAgent`, `VerificationAgent`, `ReportingAgent`, `OrchestratorAgent`, `--multi-agent`).
- **Aşama 6 (Pasif Rapor & Yapılandırma Denetimi):** Tamamlandı ve doğrulandı (`PassiveReportParser`, `ConfigHardeningAuditor`, `DefensiveAnalysisAgent`, `--analyze-report`, `--audit-config`).

## Klasör Yapısı

```text
siber-ajan/
├── .env.example                 # OmniRoute ve kapsam (ALLOWED_TARGETS) şablonu
├── PROJECT_STATE.md             # Proje durum ve mimari özeti
├── requirements.txt             # Python 3.11 bağımlılıkları
├── src/
│   ├── __init__.py
│   ├── main.py                  # CLI (--target/--task, --scan-code, --analyze-report, --audit-config, --multi-agent)
│   ├── core/
│   │   ├── __init__.py
│   │   ├── audit.py             # SQLite tabanlı UTC AuditLogger
│   │   ├── llm_client.py        # OmniRoute OpenAI-uyumlu istemci
│   │   └── scope.py             # ScopeGuard (IP/CIDR/domain + localhost engeli)
│   ├── tools/
│   │   ├── __init__.py
│   │   ├── base.py              # ToolResult, BaseTool (ABC), ToolRegistry
│   │   ├── code_scanner.py      # Statik kaynak kodu güvenliği tarayıcısı (SAST)
│   │   ├── report_parser.py     # Pasif SARIF / JSON / log ayrıştırıcı (PassiveReportParser)
│   │   └── config_auditor.py    # Salt okunur yapılandırma sertleştirme denetçisi (ConfigHardeningAuditor)
│   └── agents/
│       ├── __init__.py
│       ├── base.py              # AgentResult, BaseAgent (ABC)
│       ├── code_agent.py        # SourceCodeAnalysisAgent (SAST uzman ajanı)
│       ├── analysis_agent.py    # DefensiveAnalysisAgent (pasif rapor & yapılandırma uzman ajanı)
│       ├── verification_agent.py# VerificationAgent (yanlış pozitif eleme & doğrulama)
│       ├── reporting_agent.py   # ReportingAgent (Türkçe Markdown güvenlik raporu)
│       └── orchestrator.py      # OrchestratorAgent (uzman seçimi + çoklu ajan orkestrasyonu)
├── tests/
│   ├── test_core.py             # Çekirdek ve CLI kapsam/denetim testleri
│   ├── test_tools.py            # ToolRegistry, CodeSecurityScanner ve --scan-code testleri
│   ├── test_agents.py           # Çoklu ajan zinciri, VerificationAgent ve --multi-agent testleri
│   └── test_defensive.py        # PassiveReportParser, ConfigHardeningAuditor ve savunma akışı testleri
├── logs/                        # Çalışma zamanı SQLite denetim kayıtları (audit.db)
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
```

## Mimari Kurallar

1. **ScopeGuard Zorunluluğu:** Tüm hedef tabanlı işlemler `ALLOWED_TARGETS` listesine göre doğrulanır; `127.0.0.1`, `::1` ve `localhost` açıkça izin verilmedikçe reddedilir.
2. **AuditLogger İzlenebilirliği:** Her kapsam kontrolü, araç taraması ve çoklu ajan aşaması UTC ISO-8601 zaman damgasıyla `logs/audit.db` veritabanına kaydedilir (`BLOCKED`, `STARTED`, `COMPLETED`, `FAILED`, `SKIPPED`).
3. **OmniRoute Soyutlaması:** Tüm LLM çağrıları `OmniRouteClient` üzerinden merkezi olarak yönetilir; model ve uç nokta `.env` ile yapılandırılır.
4. **Modüler Araç Sözleşmesi:** Yeni güvenlik araçları `BaseTool` arayüzünü uygular, standart `ToolResult` döner ve `ToolRegistry` üzerinden yönetilir.
5. **Çoklu Ajan Akışı:** `OrchestratorAgent` göreve uygun uzman ajanları seçer (`SourceCodeAnalysisAgent`, `DefensiveAnalysisAgent`; gereksiz ajan çalıştırmaz) ve `Uzman Ajan(lar)` → `VerificationAgent` → `ReportingAgent` sırasıyla süreci yürütür.

## Sıradaki Adımlar

- Geçmiş raporlar arasında fark (delta) karşılaştırması ve SARIF dışa aktarım desteği.
- Bağımlılık güvenlik açığı (offline SBOM / lockfile) denetleyici aracı eklenmesi.
- CI/CD entegrasyonu için eşik tabanlı (ör. `--fail-on high`) çıkış kodu desteği.
