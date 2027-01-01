# PROJECT_STATE.md

## Mevcut Sürüm ve Genel Durum

- **Aktif Sürüm:** **Siber Ajan v3.4.0**
- **Test Durumu:** **`180 / 180 passed`** (`pytest tests -v`, self-audit dahil **0 High / 0 Medium** bulgu)
- **Canlı Lab Doğrulaması:** **OWASP Juice Shop** hedefi üzerinde canlı lab senaryoları (web/API analizi, orkestratör uzman yönlendirmesi, Kali Lab köprüsü ve bilgi tabanı entegrasyonu) başarıyla doğrulandı.
- **Yayın / Güvenlik Durumu:** Yerel-öncelikli (`127.0.0.1:8000`), RBAC (`viewer`/`analyst`/`admin`), kriptografik hash-zincirli `AuditLogger`, hız sınırı, DNS Rebinding koruması ve otomatik secret maskeleme aktif.

---

## Tamamlanan Fazlar (v3.2 – v3.4 Yol Haritası)

### v1 & v2 Temeli (Tamamlandı)
- **V1 (Aşama 3–16):** `ScopeGuard`, `AuditLogger`, `OmniRouteClient`, `ToolRegistry`, SAST (`CodeSecurityScanner`), `PassiveReportParser`, `ConfigHardeningAuditor`, `CloudContainerAuditor`, `ForensicsArtifactAnalyzer`, `OSSecurityAuditor`, `DependencySupplyChainAuditor` (SBOM), `OrchestratorAgent` (`full-audit`), `KnowledgeBase` (SQLite+FTS5 + `kb_seeder`), `SecurityAdvisorAgent`, `ChatHistoryStore`, FastAPI yerel yönetim paneli (`--web`).
- **V2 (Faz 1–4):** `SecurityGuard` (Prompt Injection `<untrusted_report_data>`, `redact_secrets`, XXE/boyut kontrolü), Nmap XML / OWASP ZAP JSON `SecurityReportImporter`, çoklu dil SAST (Python/JS/TS/PHP/C#) + çevrimdışı SCA, kurumsal Türkçe PDF üretici (`fpdf2`), Web Panel güvenlik başlıkları ve Host Header (DNS Rebinding) sertleştirmesi.

### V3 Kurumsal & Otonom Katman (Tamamlandı)
- **V3 Faz 1–9:** PBKDF2/HS256 Auth + 3 kademeli RBAC + `X-API-Key` + Sliding-Window Rate Limiting, sertleştirilmiş non-root `Dockerfile` + `docker-compose.yml` + `/api/health`, SARIF 2.1.0 + GitHub Actions CI/CD, `ReportDiffEngine`, SSRF korumalı `WebhookNotifier` + `JobManager`, `ScanScheduler` + `SecurityAnalytics`, `PolicyGate` + `SuppressionStore` (`--fail-on`), OWASP Top 10 (2021) / MITRE ATT&CK `ComplianceMapper` + hash-zincirli `AuditLogger`, çevrimdışı `ImpactRemediationEngine` (granüler CWE/web çözüm şablonları).
- **v3.1:** Çok turlu `SecurityAdvisorAgent` oturum kalıcılığı + rapor bağlamı enjeksiyonu, `FALLBACK_MODELS` yedek model zinciri, 5 aşamalı canlı SSE + polling ilerleme takibi (`AnalysisProgressTracker`).

### v3.2 Faz 1–4 (Tamamlandı ve Doğrulandı)
- **Faz 1 — Serbest Sohbet, Multimodal Ekler, Gemini Vision & KaTeX:**
  - RAG/ScopeGuard'dan tamamen izole çok turlu **Serbest Sohbet** (`src/core/free_chat.py`, `POST /api/chat/free`, `GET /api/chat/free/models`, `FREE_CHAT_MODEL` + özel model ID + otomatik fallback).
  - Multimodal dosya/görsel ayrıştırıcı (`src/core/attachments.py`, `POST /api/attachments/parse` — PNG/JPG/WEBP, PDF `pypdf`, DOCX `zipfile`+XML, kod/log; 10 MB, magic-byte, XXE ve ZIP-bomb koruması).
  - Opsiyonel `GEMINI_API_KEY` / `GEMINI_VISION_MODEL` yönlendirmesi + 404 Vision failover ve kod bloklarını koruyan **KaTeX** matematik gösterimi.
- **Faz 2 — Çoklu Uzman Ajan Mimarisi (10 Profil + Ana Yönetici Orkestratör):**
  - `src/agents/specialist_agents.py` (10 uzman profili: `web_security`, `network_security`, `linux_security`, `windows_ad`, `mobile_security`, `cloud_security`, `reverse_malware`, `source_code`, `forensics_ir`, `verification_reporting`).
  - `OrchestratorAgent.orchestrate_task()` tek çağrıda birleşik strong-tier sentez + `FALLBACK_MODELS`/Gemini yedek zinciri, `GET /api/agents`, `POST /api/agents/orchestrate` ve Uzman Sohbet sekmesinde otomatik/manuel uzman seçici + rozetler.
  - Sıkılaştırılmış kelime-sınırı anahtar kelime puanlaması (`reverse shell`/`SUID binary` -> `web_security`+`linux_security`; web-only OWASP Juice Shop / CORS / Nikto / `/api/Users` sorguları `windows_ad` tetiklemez).
- **Faz 3 — Pasif DevSecOps Araçları & Onay Kapılı Kali Lab Köprüsü:**
  - `src/tools/defense_tools.py` & `src/tools/defense_runner.py` (`semgrep`, `gitleaks`, `trivy`, `bandit`, `pip_audit` — `shutil.which` salt-okunur tespit, proje kökü izolasyonu, `shell=False`, `redact_secrets`, `GET /api/defense-tools`, `POST /api/defense-tools/run`, **"Kod & Bağımlılık Denetimi"** sekmesi).
  - `kali_bridge.py`, `kali_router.py` ve `/api/kali/ui` (**Kali Lab** üst menü bağlantısı): onay kapılı, `ALLOWED_TARGETS` kapsam kontrollü, komut enjeksiyonu filtreli ve ANSI temizlemeli Kali Linux SSH köprüsü.
- **Faz 4 — Kalıcı & Güncellenebilir Bilgi Tabanı + Canlı Lab Doğrulaması:**
  - `src/core/knowledge_manager.py`: `knowledge_base/` altında kategorize JSON/Markdown kart yönetimi (`owasp`, `linux_privesc`, `windows_ad`, `network`, `custom_notes`), `SecurityGuard.redact_secrets()`, path traversal engeli, `GET/POST/PUT/DELETE /api/knowledge`, **"Bilgi Tabanı"** sekmesi.
  - Orkestratöre otomatik `<knowledge_base_context>` enjeksiyonu (`top_k=3`, yalnızca eşleşme varsa; Serbest Sohbet tamamen izole).
  - **OWASP Juice Shop** üzerinde canlı lab doğrulaması tamamlandı.

### v3.3 – v3.4 Faz 5 & Faz 6 (Tamamlandı ve Doğrulandı)
- **Faz 5 — Kali Lab → Uzman Sohbet Tek Tık Aktarım & Tek Tıkla Pentest Raporu Dışa Aktarma (v3.3):**
  - `kali_router.py` (`/api/kali/ui`) üzerinde geçerli tarama çıktısı varken aktifleşen **"Uzman Sohbete Gönder"** butonu ve `sessionStorage` (`siber_ajan_kali_transfer`) → `/?tab=chat&from=kali` tek tık aktarımı eklendi.
  - `POST /api/reports/export` (RBAC: `viewer`/`analyst`/`admin`) ile `SecurityGuard.redact_secrets()`, XSS kaçışlaması, `AuditLogger` kaydı ve `@media print` destekli temiz Markdown (`.md`) / yazdırılabilir HTML/PDF dışa aktarımı (`Rapor İndir (.md)`, `Yazdır / PDF`) eklendi; Serbest Sohbet tamamen izole korundu.
- **Faz 6 — Vaka Sepeti (Evidence Basket) & Rapor Hedef Alanı Normalizasyonu (v3.4):**
  - `kali_router.py` (`/api/kali/ui`) üzerinde birden fazla tarama çıktısını `sessionStorage` (`siber_ajan_evidence_basket`) içinde biriktiren **Vaka Sepeti** paneli (`#addToBasketBtn`, `#clearBasketBtn`, `#sendBasketToChatBtn`) eklendi; tüm sepet düzenli başlıklarla (`--- [1] tool | target | command ---`) birleştirilip gerçek hedef bilgisiyle tek tıkla Uzman Sohbet'e aktarılıyor.
  - `src/web/static/index.html` üzerinde Kali Lab'dan gelen gerçek `target` değeri aktif Uzman Sohbet oturumuyla (`siber_ajan_chat_targets`) ilişkilendirildi ve `src/web/app.py` (`POST /api/reports/export`) içinde `chat-...` oturum kimlikleri / `default` / boş değerler `Belirtilmedi` olarak normalize edildi.
  - Tam test paketi **`180 / 180 passed`** (`tests/test_phase5_workflow.py` + `tests/test_phase6_evidence_basket.py` dahil, **0 High / 0 Medium** self-audit) ile doğrulandı.

---

## Güncel Dizin Özeti

```text
siber-ajan/
├── .github/workflows/ci.yml     # En az yetkili GitHub Actions CI/CD güvenlik hattı
├── .env.example                 # Ortam şablonu (gerçek anahtar/parola içermez)
├── Dockerfile & docker-compose.yml
├── requirements.txt             # Sabitlenmiş Python 3.11 bağımlılıkları
├── kali_bridge.py & kali_router.py  # Onay kapılı Kali Linux SSH köprüsü & /api/kali/ui
├── knowledge_base/              # Yerleşik metodolojiler (.md) + kategorize kullanıcı kartları
├── src/
│   ├── main.py                  # CLI + --web (127.0.0.1:8000)
│   ├── core/                    # audit, auth, attachments, chat_history, free_chat, job_manager, kb_seeder, knowledge_manager, llm_client, memory, notifier, policy, progress_tracker, scheduler, scope, security_guard
│   ├── tools/                   # code_scanner, dependency_scanner, dependency_auditor, config_auditor, cloud_auditor, os_hardening_auditor, forensics_analyzer, report_parser, report_importer, defense_tools, defense_runner
│   ├── agents/                  # orchestrator, specialist_agents (10 profil), advisor_agent, verification_agent, reporting_agent, code_agent, analysis_agent, forensics_agent, os_agent
│   ├── reporting/               # pdf_exporter, sarif_exporter, diff_engine, analytics, compliance_mapper, impact_remediation
│   └── web/                     # app.py (FastAPI) & static/index.html (koyu tema tek sayfa panel + KaTeX)
└── tests/                       # 180 pytest testi (tamamı yeşil)
```

---

## Doğrulama Komutları

```powershell
# Tam test paketi (180 passed)
.\.venv\Scripts\pytest.exe tests -v

# Yerel Yönetim Paneli (http://127.0.0.1:8000 ve /api/kali/ui)
.\.venv\Scripts\python.exe src\main.py --web --port 8000
```
