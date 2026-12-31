# PROJECT_STATE.md

## Mevcut Durum

- **Aşama 3 (MVP Çekirdeği):** Tamamlandı ve doğrulandı (`ScopeGuard`, `AuditLogger`, `OmniRouteClient`, temel CLI).
- **Aşama 4 (Modüler Araç Mimarisi & Kaynak Kodu Güvenliği Modülü):** Tamamlandı ve doğrulandı (`ToolResult`, `BaseTool`, `ToolRegistry`, `CodeSecurityScanner`, `--scan-code`).
- **Aşama 5 (Çoklu Ajan Sistemi):** Tamamlandı ve doğrulandı (`BaseAgent`, `AgentResult`, `SourceCodeAnalysisAgent`, `VerificationAgent`, `ReportingAgent`, `OrchestratorAgent`, `--multi-agent`).

## Klasör Yapısı

```text
siber-ajan/
├── .env.example                 # OmniRoute ve kapsam (ALLOWED_TARGETS) şablonu
├── PROJECT_STATE.md             # Proje durum ve mimari özeti
├── requirements.txt             # Python 3.11 bağımlılıkları
├── src/
│   ├── __init__.py
│   ├── main.py                  # CLI giriş noktası (--target/--task, --scan-code, --multi-agent)
│   ├── core/
│   │   ├── __init__.py
│   │   ├── audit.py             # SQLite tabanlı UTC AuditLogger
│   │   ├── llm_client.py        # OmniRoute OpenAI-uyumlu istemci
│   │   └── scope.py             # ScopeGuard (IP/CIDR/domain + localhost engeli)
│   ├── tools/
│   │   ├── __init__.py
│   │   ├── base.py              # ToolResult, BaseTool (ABC), ToolRegistry
│   │   └── code_scanner.py      # Statik kaynak kodu güvenliği tarayıcısı (SAST)
│   └── agents/
│       ├── __init__.py
│       ├── base.py              # AgentResult, BaseAgent (ABC)
│       ├── code_agent.py        # SourceCodeAnalysisAgent (SAST uzman ajanı)
│       ├── verification_agent.py# VerificationAgent (yanlış pozitif eleme & doğrulama)
│       ├── reporting_agent.py   # ReportingAgent (Türkçe Markdown güvenlik raporu)
│       └── orchestrator.py      # OrchestratorAgent (uzman seçimi + çoklu ajan orkestrasyonu)
├── tests/
│   ├── test_core.py             # Çekirdek ve CLI kapsam/denetim testleri
│   ├── test_tools.py            # ToolRegistry, CodeSecurityScanner ve --scan-code testleri
│   └── test_agents.py           # Çoklu ajan zinciri, VerificationAgent ve --multi-agent testleri
├── logs/                        # Çalışma zamanı SQLite denetim kayıtları (audit.db)
└── reports/                     # Üretilen Markdown/JSON güvenlik raporları
```

## Mimari Kurallar

1. **ScopeGuard Zorunluluğu:** Tüm ağ/hedef tabanlı işlemler `ALLOWED_TARGETS` listesine göre doğrulanır; `127.0.0.1`, `::1` ve `localhost` açıkça izin verilmedikçe reddedilir.
2. **AuditLogger İzlenebilirliği:** Her kapsam kontrolü, araç taraması ve çoklu ajan aşaması UTC ISO-8601 zaman damgasıyla `logs/audit.db` veritabanına kaydedilir (`BLOCKED`, `STARTED`, `COMPLETED`, `FAILED`, `SKIPPED`).
3. **OmniRoute Soyutlaması:** Tüm LLM çağrıları `OmniRouteClient` üzerinden merkezi olarak yönetilir; model ve uç nokta `.env` ile yapılandırılır.
4. **Modüler Araç Sözleşmesi:** Yeni güvenlik araçları `BaseTool` arayüzünü uygular, standart `ToolResult` döner ve `ToolRegistry` üzerinden yönetilir.
5. **Çoklu Ajan Akışı:** `OrchestratorAgent` göreve uygun uzman ajanları seçer (gereksiz ajan çalıştırmaz) ve `Uzman Ajan(lar)` → `VerificationAgent` → `ReportingAgent` sırasıyla süreci yürütür.

## Sıradaki Adımlar

- Ek savunma/analiz uzman ajanlarının (ör. bağımlılık/konfigürasyon denetimi, log korelasyonu) `BaseAgent` + `BaseTool` sözleşmeleriyle orkestratöre bağlanması.
- JSON/SARIF dışa aktarım desteği ve geçmiş taramalar arası bulgu karşılaştırma (delta raporlama) yeteneği.
- İsteğe bağlı canlı OmniRoute entegrasyon duman testi (smoke test) ve yapılandırma doğrulama komutu.
