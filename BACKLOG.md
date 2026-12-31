# Siber Ajan — Kalan Geliştirme Backlog'u

Kurallar:
- Mevcut Windows, VirtualBox ve OmniRoute ayarlarına dokunma.
- Her aşamada BaseTool / BaseAgent / OrchestratorAgent / AuditLogger mimarisini koru.
- Her aşama sonunda .\.venv\Scripts\pytest.exe -v çalıştır, tüm testlerin geçtiğini doğrula, PROJECT_STATE.md dosyasını güncelle ve git commit at.

## Aşama 12 – Linux & Windows Savunma / Sistem Günlüğü Analizi [TAMAMLANDI]
- src/tools/os_hardening_auditor.py (BaseTool):
  - Salt okunur olarak Linux sistem yapılandırmaları (/etc/sysctl.conf, sudoers, cron dosyaları) ve Windows güvenlik dışa aktarımları (PowerShell script analizi: Invoke-Expression, -EncodedCommand, Bypass, güvensiz kayıt defteri/servis ayarları) üzerinde sertleştirme denetimi yap.
- src/agents/os_agent.py (OSSecurityAgent): OSSecurityAuditor aracını çalıştırıp AgentResult döndür.
- OrchestratorAgent, src/main.py (--audit-os <yol>), src/web/app.py ve index.html (udit-os modu) entegrasyonunu yap.
- 	ests/test_os_audit.py ile birim ve uçtan uca testleri yaz.

## Aşama 13 – Bağımlılık ve Tedarik Zinciri (Dependency / Supply-Chain) Denetimi [TAMAMLANDI]
- src/tools/dependency_auditor.py (BaseTool):
  - equirements.txt, package.json, pyproject.toml dosyalarını salt okunur incele; sabitlenmemiş sürümleri, bilinen güvensiz/eski kalıpları ve riskli kurulum betiklerini (postinstall vb.) tespit et.
  - Basit bir SBOM (Software Bill of Materials) JSON özeti üret.
- OrchestratorAgent, src/main.py (--audit-deps <yol>), src/web/app.py ve index.html (udit-deps modu) entegrasyonunu yap.
- 	ests/test_deps.py ile doğrula.

## Aşama 14 – Kapsamlı Tek Tık Denetim (Full Audit) & Rapor Dışa Aktarma [TAMAMLANDI]
- OrchestratorAgent içine tek bir proje klasörü verildiğinde uygun tüm savunma araçlarını (Kod + Config + Bulut + Bağımlılık) tek seferde çalıştırıp birleşik rapor üreten ull-audit akışı ekle.
- ReportingAgent içine Markdown'a ek olarak --export-json ve web panelinden tek tıkla rapor indirme (GET /api/reports/{filename}/download) özelliği ekle.
- 	ests/test_full_audit.py ile doğrula.

## Aşama 15 – Mobil Güvenlik (Opsiyonel / En Son)
- Yalnızca kullanıcı açıkça isterse: AndroidManifest.xml statik izin, debuggable="true", llowBackup="true" ve exported="true" bileşen denetimi (--audit-android).

## Aşama 15 – Siber Güvenlik Uzman Sohbet & CTF/Lab Danışmanı (Advisor Agent) [TAMAMLANDI]
- src/agents/advisor_agent.py (SecurityAdvisorAgent):
  - BaseAgent sınıfından türesin, 	ier="strong" modelini kullansın.
  - Kullanıcının sorusunu veya yapıştırdığı araç çıktısını (ör. Nmap, Gobuster, OWASP ZAP, HTTP başlıkları, loglar) alıp önce KnowledgeBase.search() ile ilgili geçmiş bulguları ve metodolojileri (RAG bağlamı) çeksin.
  - Derin, yapılandırılmış, adım adım teknik analiz, olası zafiyet hipotezleri, doğrulama adımları ve savunma/çözüm önerileri üretsin.
  - Sohbet geçmişini (logs/chat_history.db veya AuditLogger) kaydetsin.
- src/web/app.py & src/web/static/index.html:
  - POST /api/chat (soru + opsiyonel yapıştırılmış araç çıktısı + oturum ID) ve GET /api/chat/history uç noktalarını ekle.
  - Web paneline **"Uzman Sohbet (CTF & Lab)"** sekmesi ekle; kullanıcı doğrudan mesaj yazabilsin, araç çıktısı yapıştırabilsin ve önceki konuşmaları görebilsin.
- src/main.py: --ask "<soru>" CLI parametresi ekle.
- 	ests/test_advisor.py ile birim ve Web API testlerini yaz.

## Aşama 16 – Bilgi Tabanı Metodoloji Besleme (Cybersecurity Knowledge Seeder) [TAMAMLANDI]
- src/core/kb_seeder.py:
  - KnowledgeBase içine yüksek güvenilirlikli (	rust_score=1.0, category="methodology") yapılandırılmış siber güvenlik bilgi paketleri yükleyen modül yaz:
    - OWASP Web Top 10 analiz ve doğrulama metodolojisi (IDOR, SQLi, XSS, SSRF, Auth/Session, Misconfiguration).
    - Ağ & Servis keşif çıktısı yorumlama rehberi (Nmap/port/servis analizi).
    - Linux & Windows sistem sertleştirme ve yetki yükseltme kontrol listeleri.
    - CTF / Laboratuvar problem çözme akışı (keşif -> hipotez -> doğrulama -> raporlama).
  - Tekrar çalıştırıldığında aynı kayıtları çoğaltmasın (idempotent / deduplication).
- src/main.py (--seed-kb) ve src/web/app.py (POST /api/memory/seed) entegrasyonu ekle.
- 	ests/test_kb_seeder.py ile doğrula.
