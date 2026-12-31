"""Tests for V2 Phase 3: Corporate PDF Report Exporter & Secure PDF Download Endpoint."""

from __future__ import annotations

import sys
from pathlib import Path

from fastapi.testclient import TestClient

# Ensure project root is on sys.path when invoked via bare `pytest`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.core.security_guard import SecurityGuard
from src.reporting.pdf_exporter import PdfReportExporter
from src.web.app import create_app

SAMPLE_TURKISH_MARKDOWN_REPORT = """# Çoklu Ajan Güvenlik Değerlendirme Raporu

- **Oluşturulma Zamanı (UTC):** 2027-01-01T01:00:00+00:00
- **Hedef:** `app/ödeme_servisi.py`
- **Görev:** Kapsamlı Güvenlik Değerlendirmesi — Türkçe Karakter Testi (ğ, ü, ş, ı, İ, ö, ç, Ğ, Ü, Ş, Ö, Ç)
- **Çalıştırılan Ajanlar:** source_code_analysis_agent, verification_agent, reporting_agent

---

## 1. Yönetici Özeti

Uygulama üzerinde gerçekleştirilen kapsamlı güvenlik değerlendirmesinde yüksek öncelikli bulgular tespit edilmiştir.
Sızmış anahtar testi: sk-secret1234567890abcdef1234 ve Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.gizlitoken.

## 2. Risk Dağılımı ve Doğrulama Özeti

| Kategori | Adet |
| --- | ---: |
| High (Yüksek) | 2 |
| Medium (Orta) | 1 |
| Low (Düşük) | 0 |
| **Toplam Doğrulanmış Bulgu** | **3** |
| Elenen Yanlış Pozitif | 0 |

## 3. Doğrulanmış Bulgular Tablosu

| Önem | Kural ID | Dosya:Satır | Güven | Açıklama | Doğrulama Notu |
| --- | --- | --- | --- | --- | --- |
| HIGH | `PY-SQL-INJECTION` | `app/ödeme_servisi.py:14` | high | Dinamik f-string SQL sorgusu tespit edildi. | Üretim kodunda doğrulandı. |
| HIGH | `SECRET-HARDCODED-CREDENTIAL` | `app/ödeme_servisi.py:6` | high | Gömülü parola: db_password="TopSecretPassword99!" | Üretim kodunda doğrulandı. |
| MEDIUM | `PY-BIND-ALL-INTERFACES` | `app/ödeme_servisi.py:25` | medium | Tüm ağ arayüzlerine (0.0.0.0) bağlanma. | Orta risk doğrulandı. |

## 5. Somut Çözüm Önerileri

1. **`PY-SQL-INJECTION` (`app/ödeme_servisi.py:14`):** Parametreli sorgular (prepared statements) kullanın.
2. **`SECRET-HARDCODED-CREDENTIAL` (`app/ödeme_servisi.py:6`):** Gizli bilgileri ortam değişkenlerine taşıyın.
"""


class TestPdfReportExporter:
    """Unit tests for Turkish PDF rendering and pre-export secret redaction."""

    def test_generates_valid_pdf_with_turkish_characters_and_redacts_secrets(self) -> None:
        exporter = PdfReportExporter(security_guard=SecurityGuard(env_file=None))

        pdf_bytes = exporter.export_markdown_to_pdf_bytes(
            SAMPLE_TURKISH_MARKDOWN_REPORT,
            report_name="full_audit_report_demo.md",
        )

        # Valid PDF magic header and substantial size
        assert isinstance(pdf_bytes, bytes)
        assert pdf_bytes.startswith(b"%PDF-")
        assert len(pdf_bytes) > 1000

        # Confirm secrets were redacted BEFORE PDF rendering
        assert "sk-secret1234567890abcdef1234" not in exporter.last_redacted_text
        assert "eyJhbGciOiJIUzI1NiJ9.gizlitoken" not in exporter.last_redacted_text
        assert "TopSecretPassword99!" not in exporter.last_redacted_text
        assert "***REDACTED***" in exporter.last_redacted_text

        # Confirm Turkish characters remained intact in the redacted text
        for ch in ("ğ", "ü", "ş", "ı", "İ", "ö", "ç", "Ğ", "Ü", "Ş", "Ö", "Ç"):
            assert ch in exporter.last_redacted_text


class TestWebPdfExportEndpoint:
    """Tests for GET /api/reports/{report_name}/pdf, path traversal blocking, and UI buttons."""

    def test_pdf_download_endpoint_and_path_traversal_protection(self, tmp_path: Path) -> None:
        reports_dir = tmp_path / "reports"
        reports_dir.mkdir(parents=True)

        md_report = reports_dir / "kurumsal_rapor.md"
        md_report.write_text(SAMPLE_TURKISH_MARKDOWN_REPORT, encoding="utf-8")

        json_report = reports_dir / "kurumsal_rapor.json"
        json_report.write_text('{"status": "ok"}', encoding="utf-8")

        # Sensitive file outside reports/ directory
        outside_env = tmp_path / ".env"
        outside_env.write_text("OMNIROUTE_API_KEY=do_not_expose_this_key\n", encoding="utf-8")

        web_app = create_app(
            reports_dir=reports_dir,
            audit_db=tmp_path / "logs" / "audit.db",
            memory_db=tmp_path / "logs" / "memory.db",
            chat_db=tmp_path / "logs" / "chat_history.db",
        )
        client = TestClient(web_app)

        # Dashboard HTML contains PDF İndir button
        home = client.get("/")
        assert home.status_code == 200
        assert "PDF İndir" in home.text

        # 1. Legitimate .md report exports valid PDF with attachment header
        res = client.get("/api/reports/kurumsal_rapor.md/pdf")
        assert res.status_code == 200
        assert res.headers["content-type"].startswith("application/pdf")
        assert "attachment" in res.headers.get("content-disposition", "").lower()
        assert "kurumsal_rapor.pdf" in res.headers.get("content-disposition", "")
        assert res.content.startswith(b"%PDF-")
        assert len(res.content) > 1000

        # 2. Non-.md report rejected with HTTP 400
        non_md = client.get("/api/reports/kurumsal_rapor.json/pdf")
        assert non_md.status_code == 400

        # 3. Missing .md report returns 404
        missing = client.get("/api/reports/yok_boyle_rapor.md/pdf")
        assert missing.status_code == 404

        # 4. Path traversal attempts strictly rejected with HTTP 400
        for traversal_url in (
            "/api/reports/..%2F.env/pdf",
            "/api/reports/..%5C.env/pdf",
            "/api/reports/..%2F..%2F.env/pdf",
            "/api/reports/subdir/kurumsal_rapor.md/pdf",
            "/api/reports/..kurumsal_rapor.md/pdf",
        ):
            tr_res = client.get(traversal_url)
            assert tr_res.status_code in (400, 403)
            assert b"do_not_expose_this_key" not in tr_res.content
