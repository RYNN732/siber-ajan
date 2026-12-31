# PROJECT_STATE.md

## Mevcut Durum

- **Aşama 3 (MVP Çekirdeği):** Tamamlandı ve doğrulandı (10/10 birim testi geçti).
- **Aşama 4 (Modüler Araç Mimarisi & Kaynak Kodu Güvenliği Modülü):** Aktif.

## Klasör Yapısı

```text
siber-ajan/
├── .env.example              # OmniRoute ve kapsam (ALLOWED_TARGETS) şablonu
├── PROJECT_STATE.md          # Proje durum ve mimari özeti
├── requirements.txt          # Python 3.11 bağımlılıkları
├── src/
│   ├── __init__.py
│   ├── main.py               # CLI giriş noktası (--target/--task ve --scan-code)
│   ├── core/
│   │   ├── __init__.py
│   │   ├── audit.py          # SQLite tabanlı UTC AuditLogger
│   │   ├── llm_client.py     # OmniRoute OpenAI-uyumlu istemci
│   │   └── scope.py          # ScopeGuard (IP/CIDR/domain + localhost engeli)
│   └── tools/
│       ├── __init__.py
│       ├── base.py           # ToolResult, BaseTool (ABC), ToolRegistry
│       └── code_scanner.py   # Statik kaynak kodu güvenliği tarayıcısı (SAST)
├── tests/
│   ├── test_core.py          # Çekirdek ve CLI kapsam/denetim testleri
│   └── test_tools.py         # ToolRegistry, CodeSecurityScanner ve CLI tarama testleri
├── logs/                     # Çalışma zamanı SQLite denetim kayıtları (audit.db)
└── reports/                  # Üretilen Markdown/JSON güvenlik raporları
```

## Mimari Kurallar

1. **ScopeGuard Zorunluluğu:** Tüm ağ/hedef tabanlı işlemler `ALLOWED_TARGETS` listesine göre doğrulanır; `127.0.0.1`, `::1` ve `localhost` açıkça izin verilmedikçe reddedilir.
2. **AuditLogger İzlenebilirliği:** Her kapsam kontrolü, keşif planı ve araç taraması UTC ISO-8601 zaman damgasıyla `logs/audit.db` veritabanına kaydedilir (`BLOCKED`, `STARTED`, `COMPLETED`, `FAILED`).
3. **OmniRoute Soyutlaması:** Tüm LLM çağrıları `OmniRouteClient` üzerinden merkezi olarak yönetilir; model ve uç nokta `.env` ile yapılandırılır.
4. **Modüler Araç Sözleşmesi:** Yeni güvenlik araçları `BaseTool` arayüzünü uygular, standart `ToolResult` döner ve `ToolRegistry` üzerinden yönetilir.

## Sıradaki Adımlar

- Aşama 4 doğrulamasının ardından ek savunma/analiz araçlarının (ör. bağımlılık/konfigürasyon denetimi, log analizi) `BaseTool` sözleşmesiyle `ToolRegistry`'e eklenmesi.
- Rapor şablonlarının ve bulgu korelasyonunun (çoklu araç çıktısı birleştirme) geliştirilmesi.
- Otonom görev planlayıcı / orkestratör katmanının `ToolRegistry` ile entegre edilmesi.
