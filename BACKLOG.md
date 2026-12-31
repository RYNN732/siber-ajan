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
