"""Pure-Python corporate PDF security report exporter with Turkish TTF support and secret redaction."""

from __future__ import annotations

import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fpdf import FPDF
from fpdf.enums import TableCellFillMode
from fpdf.fonts import FontFace

from src.core.security_guard import SecurityGuard
from src.reporting.compliance_mapper import ComplianceMapper
from src.reporting.impact_remediation import ImpactRemediationEngine
from src.reporting.sarif_exporter import SarifReportExporter

_FONT_CANDIDATES: tuple[tuple[str, str], ...] = (
    # Windows system fonts (full Turkish Unicode support: ğ, ü, ş, ı, İ, ö, ç)
    (r"C:\Windows\Fonts\segoeui.ttf", r"C:\Windows\Fonts\segoeuib.ttf"),
    (r"C:\Windows\Fonts\arial.ttf", r"C:\Windows\Fonts\arialbd.ttf"),
    (r"C:\Windows\Fonts\calibri.ttf", r"C:\Windows\Fonts\calibrib.ttf"),
    (r"C:\Windows\Fonts\tahoma.ttf", r"C:\Windows\Fonts\tahomabd.ttf"),
    # Linux / cross-platform fallbacks (Debian/Ubuntu fonts-dejavu-core, Alpine/RHEL)
    ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"),
    ("/usr/share/fonts/dejavu/DejaVuSans.ttf", "/usr/share/fonts/dejavu/DejaVuSans-Bold.ttf"),
    ("/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf", "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf"),
)

_TR_FALLBACK_TRANS = str.maketrans(
    {
        "ğ": "g",
        "Ğ": "G",
        "ü": "u",
        "Ü": "U",
        "ş": "s",
        "Ş": "S",
        "ı": "i",
        "İ": "I",
        "ö": "o",
        "Ö": "O",
        "ç": "c",
        "Ç": "C",
        "—": "-",
        "–": "-",
        "•": "*",
        "→": "->",
        "“": '"',
        "”": '"',
        "’": "'",
        "‘": "'",
    }
)

_MD_BOLD_RE = re.compile(r"\*\*(.+?)\*\*")
_MD_CODE_RE = re.compile(r"`([^`]+)`")
_MD_LINK_RE = re.compile(r"\[([^\]]+)\]\([^)]+\)")
_TABLE_SEP_RE = re.compile(r"^\s*\|?(?:\s*:?-+:?\s*\|)+\s*:?-+:?\s*\|?\s*$")


def _find_ttf_pair(
    candidates: tuple[tuple[str, str], ...] | list[tuple[str, str]] | None = None,
) -> tuple[str | None, str | None]:
    """Locate an installed TrueType font supporting Turkish glyphs (Windows & Linux)."""
    if candidates is not None:
        search_list = list(candidates)
    else:
        search_list = []
        if os.name == "nt":
            windir = os.environ.get("WINDIR", r"C:\Windows")
            search_list.extend(
                [
                    (
                        str(Path(windir) / "Fonts" / "arial.ttf"),
                        str(Path(windir) / "Fonts" / "arialbd.ttf"),
                    ),
                    (
                        str(Path(windir) / "Fonts" / "segoeui.ttf"),
                        str(Path(windir) / "Fonts" / "segoeuib.ttf"),
                    ),
                ]
            )
        search_list.extend(_FONT_CANDIDATES)

    for regular, bold in search_list:
        if Path(regular).is_file():
            bold_path = bold if Path(bold).is_file() else regular
            return regular, bold_path
    return None, None


def _clean_inline_markdown(text: str) -> str:
    cleaned = _MD_LINK_RE.sub(r"\1", text)
    cleaned = _MD_BOLD_RE.sub(r"\1", cleaned)
    cleaned = _MD_CODE_RE.sub(r"\1", cleaned)
    return cleaned.replace("\\|", "|").strip()


def _break_long_tokens(text: str, max_token_len: int = 36) -> str:
    """Insert spaces into very long unbroken tokens (URLs/hashes) so PDF cells wrap cleanly."""
    parts: list[str] = []
    for token in text.split(" "):
        if len(token) <= max_token_len:
            parts.append(token)
        else:
            chunks = [token[i : i + max_token_len] for i in range(0, len(token), max_token_len)]
            parts.append(" ".join(chunks))
    return " ".join(parts)


def _split_markdown_table_row(line: str) -> list[str]:
    stripped = line.strip()
    if stripped.startswith("|"):
        stripped = stripped[1:]
    if stripped.endswith("|"):
        stripped = stripped[:-1]
    # Split on unescaped pipes
    cells = re.split(r"(?<!\\)\|", stripped)
    return [_clean_inline_markdown(cell) for cell in cells]


class _CorporateReportPDF(FPDF):
    """Styled FPDF document with Turkish Unicode font support and corporate header/footer."""

    def __init__(self, *, font_family: str, unicode_enabled: bool, doc_title: str) -> None:
        super().__init__(orientation="P", unit="mm", format="A4")
        self.custom_font_family = font_family
        self.unicode_enabled = unicode_enabled
        self.doc_title = doc_title
        self.set_auto_page_break(auto=True, margin=16)
        self.set_margins(14, 14, 14)

    def safe_text(self, text: str) -> str:
        if self.unicode_enabled:
            # Strip non-BMP characters (e.g. emojis) that standard TTF fonts lack
            return "".join(ch if ord(ch) <= 0xFFFF else "" for ch in text)
        return text.translate(_TR_FALLBACK_TRANS).encode("latin-1", errors="ignore").decode("latin-1")

    def footer(self) -> None:
        self.set_y(-12)
        self.set_font(self.custom_font_family, "", 8)
        self.set_text_color(100, 116, 139)
        left_note = self.safe_text("Siber Ajan — Kurumsal Güvenlik Değerlendirme Raporu (Gizli)")
        page_label = self.safe_text(f"Sayfa {self.page_no()} / {{nb}}")
        self.cell(0, 6, left_note, align="L")
        self.set_x(14)
        self.cell(0, 6, page_label, align="R")


class PdfReportExporter:
    """Converts Markdown security reports into corporate PDF documents with secret redaction."""

    def __init__(self, security_guard: SecurityGuard | None = None) -> None:
        self.security_guard = security_guard or SecurityGuard()
        self.last_redacted_text: str = ""
        self.last_font_used: str = ""
        self.last_compliance_summary: dict[str, Any] = {}

    @staticmethod
    def _extract_metadata_and_risk(markdown_text: str) -> tuple[str, dict[str, str], dict[str, int]]:
        title = "Kurumsal Güvenlik Değerlendirme Raporu"
        meta: dict[str, str] = {}
        risk = {"high": 0, "medium": 0, "low": 0}
        risk_parsed_from_table = False

        for raw_line in markdown_text.splitlines():
            line = raw_line.strip()
            if line.startswith("# ") and title == "Kurumsal Güvenlik Değerlendirme Raporu":
                title = _clean_inline_markdown(line[2:])
                continue

            meta_match = re.match(r"^-\s+\*\*([^*:]+):?\*\*\s*(.+)$", line)
            if meta_match:
                key = meta_match.group(1).strip().rstrip(":")
                val = _clean_inline_markdown(meta_match.group(2))
                meta[key] = val
                continue

            # Parse risk distribution rows like "| High (Yüksek) | 3 |"
            high_m = re.match(r"^\|\s*High\b[^|]*\|\s*(\d+)\s*\|$", line, re.IGNORECASE)
            if high_m:
                risk["high"] = int(high_m.group(1))
                risk_parsed_from_table = True
            med_m = re.match(r"^\|\s*Medium\b[^|]*\|\s*(\d+)\s*\|$", line, re.IGNORECASE)
            if med_m:
                risk["medium"] = int(med_m.group(1))
                risk_parsed_from_table = True
            low_m = re.match(r"^\|\s*Low\b[^|]*\|\s*(\d+)\s*\|$", line, re.IGNORECASE)
            if low_m:
                risk["low"] = int(low_m.group(1))
                risk_parsed_from_table = True

        if not risk_parsed_from_table:
            for raw_line in markdown_text.splitlines():
                stripped = raw_line.strip()
                if stripped.startswith("| HIGH |"):
                    risk["high"] += 1
                elif stripped.startswith("| MEDIUM |"):
                    risk["medium"] += 1
                elif stripped.startswith("| LOW |"):
                    risk["low"] += 1

        return title, meta, risk

    def export_markdown_to_pdf_bytes(
        self,
        markdown_content: str,
        *,
        title: str | None = None,
        report_name: str = "",
    ) -> bytes:
        """Sanitize secrets from ``markdown_content`` and render a corporate PDF byte buffer."""
        redacted_md = self.security_guard.redact_secrets(markdown_content or "")
        self.last_redacted_text = redacted_md

        extracted_title, meta, risk = self._extract_metadata_and_risk(redacted_md)
        doc_title = title or extracted_title

        regular_ttf, bold_ttf = _find_ttf_pair()
        if regular_ttf:
            font_family = "TRSans"
            unicode_enabled = True
            self.last_font_used = regular_ttf
        else:
            font_family = "Helvetica"
            unicode_enabled = False
            self.last_font_used = "Helvetica (fallback)"

        pdf = _CorporateReportPDF(
            font_family=font_family,
            unicode_enabled=unicode_enabled,
            doc_title=doc_title,
        )
        pdf.alias_nb_pages()

        if regular_ttf and bold_ttf:
            pdf.add_font(font_family, "", regular_ttf)
            pdf.add_font(font_family, "B", bold_ttf)

        pdf.add_page()

        # --- 1. Corporate Cover Header Banner ---
        pdf.set_fill_color(15, 23, 42)  # Deep Navy #0F172A
        pdf.rect(0, 0, 210, 38, style="F")
        pdf.set_fill_color(14, 165, 233)  # Cyan Accent #0EA5E9
        pdf.rect(0, 38, 210, 2, style="F")

        pdf.set_xy(14, 9)
        pdf.set_font(font_family, "B", 16)
        pdf.set_text_color(248, 250, 252)
        pdf.multi_cell(182, 8, pdf.safe_text(doc_title))

        pdf.set_x(14)
        pdf.set_font(font_family, "", 9)
        pdf.set_text_color(148, 163, 184)
        subtitle = "Siber Ajan — Otonom Güvenlik Değerlendirme ve Raporlama Motoru"
        if report_name:
            subtitle += f"  |  {report_name}"
        pdf.cell(182, 6, pdf.safe_text(subtitle), new_x="LMARGIN", new_y="NEXT")

        pdf.set_y(46)

        # --- 2. Date / Target Metadata Summary Box ---
        generated_utc = (
            meta.get("Oluşturulma Zamanı (UTC)")
            or meta.get("Generated (UTC)")
            or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        )
        target_val = meta.get("Hedef") or meta.get("Target") or report_name or "-"
        task_val = meta.get("Görev") or meta.get("Task") or "Güvenlik Değerlendirmesi"
        agents_val = meta.get("Çalıştırılan Ajanlar") or "-"

        pdf.set_fill_color(241, 245, 249)  # Slate-100
        pdf.set_draw_color(203, 213, 225)  # Slate-300
        box_y = pdf.get_y()
        pdf.set_font(font_family, "B", 9)
        pdf.set_text_color(30, 41, 59)
        meta_rows = [
            ("Tarih (UTC):", generated_utc),
            ("Hedef:", target_val),
            ("Görev:", task_val),
            ("Ajanlar:", agents_val),
        ]
        pdf.rect(14, box_y, 182, 26, style="DF")
        pdf.set_xy(17, box_y + 2.5)
        for label, val in meta_rows:
            pdf.set_font(font_family, "B", 8.5)
            pdf.set_text_color(51, 65, 85)
            pdf.cell(26, 5.5, pdf.safe_text(label))
            pdf.set_font(font_family, "", 8.5)
            pdf.set_text_color(15, 23, 42)
            pdf.cell(150, 5.5, pdf.safe_text(val[:115]), new_x="LMARGIN", new_y="NEXT")
            pdf.set_x(17)

        pdf.set_y(box_y + 31)

        # --- 3. Corporate Risk Distribution Summary Cards ---
        card_w = 58
        card_h = 18
        gap = 4
        cards = [
            ("HIGH RİSK", str(risk["high"]), (254, 226, 226), (185, 28, 28)),
            ("MEDIUM RİSK", str(risk["medium"]), (254, 243, 199), (180, 83, 9)),
            ("LOW / INFO", str(risk["low"]), (224, 242, 254), (3, 105, 161)),
        ]
        start_y = pdf.get_y()
        for idx, (label, count_str, bg_rgb, fg_rgb) in enumerate(cards):
            x = 14 + idx * (card_w + gap)
            pdf.set_fill_color(*bg_rgb)
            pdf.set_draw_color(*fg_rgb)
            pdf.rect(x, start_y, card_w, card_h, style="DF")
            pdf.set_xy(x + 3, start_y + 2.5)
            pdf.set_font(font_family, "B", 8)
            pdf.set_text_color(*fg_rgb)
            pdf.cell(card_w - 6, 4.5, pdf.safe_text(label), align="C")
            pdf.set_xy(x + 3, start_y + 8)
            pdf.set_font(font_family, "B", 13)
            pdf.cell(card_w - 6, 7.5, pdf.safe_text(count_str), align="C")

        pdf.set_y(start_y + card_h + 7)

        # --- 4. Render Markdown Body (Sections, Tables, Lists, Paragraphs) ---
        lines = redacted_md.splitlines()
        i = 0
        skip_top_meta = True

        while i < len(lines):
            raw = lines[i]
            stripped = raw.strip()

            # Skip duplicate top-level H1 & header metadata already placed in cover box
            if skip_top_meta:
                if not stripped or stripped.startswith("# ") or stripped == "---" or re.match(r"^-\s+\*\*[^*:]+:?\*\*", stripped):
                    i += 1
                    continue
                skip_top_meta = False

            if not stripped:
                pdf.ln(2.5)
                i += 1
                continue

            if stripped == "---":
                y_line = pdf.get_y() + 1.5
                pdf.set_draw_color(203, 213, 225)
                pdf.line(14, y_line, 196, y_line)
                pdf.ln(4)
                i += 1
                continue

            # Section headings
            if stripped.startswith("## "):
                heading = _clean_inline_markdown(stripped[3:])
                pdf.ln(3)
                pdf.set_font(font_family, "B", 12)
                pdf.set_text_color(15, 23, 42)
                pdf.multi_cell(0, 7, pdf.safe_text(heading))
                y_u = pdf.get_y()
                pdf.set_draw_color(14, 165, 233)
                pdf.line(14, y_u, 196, y_u)
                pdf.ln(3)
                i += 1
                continue

            if stripped.startswith("### "):
                subheading = _clean_inline_markdown(stripped[4:])
                pdf.ln(2)
                pdf.set_font(font_family, "B", 10.5)
                pdf.set_text_color(30, 41, 59)
                pdf.multi_cell(0, 6, pdf.safe_text(subheading))
                pdf.ln(1)
                i += 1
                continue

            # Markdown Table block
            if stripped.startswith("|") and i + 1 < len(lines) and _TABLE_SEP_RE.match(lines[i + 1].strip()):
                header_cells = _split_markdown_table_row(stripped)
                table_rows: list[list[str]] = [header_cells]
                i += 2  # skip header + separator
                while i < len(lines) and lines[i].strip().startswith("|"):
                    row_cells = _split_markdown_table_row(lines[i])
                    # Normalize column count to match header
                    while len(row_cells) < len(header_cells):
                        row_cells.append("")
                    table_rows.append(row_cells[: len(header_cells)])
                    i += 1

                self._render_table(pdf, font_family, table_rows)
                pdf.ln(3)
                continue

            # Code fences
            if stripped.startswith("```"):
                i += 1
                code_lines: list[str] = []
                while i < len(lines) and not lines[i].strip().startswith("```"):
                    code_lines.append(lines[i])
                    i += 1
                if i < len(lines):
                    i += 1
                if code_lines:
                    pdf.set_fill_color(248, 250, 252)
                    pdf.set_font(font_family, "", 8.5)
                    pdf.set_text_color(30, 41, 59)
                    block = "\n".join(code_lines[:40])
                    pdf.multi_cell(0, 4.8, pdf.safe_text(_break_long_tokens(block, 70)), border=1, fill=True)
                    pdf.ln(2)
                continue

            # Bullet / numbered list items
            if re.match(r"^(?:[-*+]\s+|\d+\.\s+)", stripped):
                clean_item = _clean_inline_markdown(stripped)
                pdf.set_font(font_family, "", 9.2)
                pdf.set_text_color(30, 41, 59)
                pdf.set_x(17)
                pdf.multi_cell(179, 5.2, pdf.safe_text(_break_long_tokens(clean_item, 48)))
                pdf.ln(1)
                i += 1
                continue

            # Regular paragraph
            para = _clean_inline_markdown(stripped)
            pdf.set_font(font_family, "", 9.5)
            pdf.set_text_color(30, 41, 59)
            pdf.multi_cell(0, 5.4, pdf.safe_text(_break_long_tokens(para, 52)))
            pdf.ln(1.2)
            i += 1

        # --- 5. Automated Compliance Mapping Summary (OWASP Top 10 2021 & MITRE ATT&CK) ---
        _, extracted_findings = SarifReportExporter.extract_findings_from_markdown(redacted_md)
        compliance_summary = ComplianceMapper(
            security_guard=self.security_guard
        ).summarize_findings(extracted_findings)
        self.last_compliance_summary = compliance_summary

        if compliance_summary.get("total_mapped", 0) > 0:
            pdf.ln(4)
            pdf.set_font(font_family, "B", 12)
            pdf.set_text_color(15, 23, 42)
            pdf.multi_cell(
                0,
                7,
                pdf.safe_text("Uyumluluk Çerçevesi Eşlemesi (OWASP Top 10 2021 & MITRE ATT&CK)"),
            )
            y_comp = pdf.get_y()
            pdf.set_draw_color(14, 165, 233)
            pdf.line(14, y_comp, 196, y_comp)
            pdf.ln(3)

            owasp_rows = [["OWASP Top 10 (2021) Kategorisi", "Bulgu Sayısı"]] + [
                [item["category"], str(item["count"])]
                for item in compliance_summary.get("owasp_distribution", [])
            ]
            if len(owasp_rows) > 1:
                self._render_table(pdf, font_family, owasp_rows)
                pdf.ln(3)

            mitre_rows = [["MITRE ATT&CK Tekniği", "AdET"]] + [
                [f"{item['technique']} — {item['name']}", str(item["count"])]
                for item in compliance_summary.get("mitre_distribution", [])
            ]
            if len(mitre_rows) > 1:
                mitre_rows[0][1] = "Bulgu Sayısı"
                self._render_table(pdf, font_family, mitre_rows)
                pdf.ln(2)

        # --- 6. Threat & Impact Summary (if not already embedded in Markdown) ---
        if (
            extracted_findings
            and "Tehdit Senaryosu, Veri/Yetki Etkisi" not in redacted_md
        ):
            impact_data = ImpactRemediationEngine(
                security_guard=self.security_guard
            ).analyze_findings(extracted_findings, target=target_val)
            if impact_data.get("analyzed_count", 0) > 0:
                pdf.ln(4)
                pdf.set_font(font_family, "B", 12)
                pdf.set_text_color(15, 23, 42)
                pdf.multi_cell(
                    0,
                    7,
                    pdf.safe_text("Tehdit Senaryosu, Veri/Yetki Etkisi & Düzeltme Planı"),
                )
                y_imp = pdf.get_y()
                pdf.set_draw_color(14, 165, 233)
                pdf.line(14, y_imp, 196, y_imp)
                pdf.ln(3)
                impact_rows = [["Kural ID", "Önem", "Etkilenen Veri / Yetki", "Öncelikli Düzeltme"]] + [
                    [
                        item["rule_id"],
                        item["severity"].upper(),
                        item["data_and_access_impact"].get("affected_privilege_scope", "-"),
                        (item["remediation_plan"].get("steps") or ["-"])[0],
                    ]
                    for item in impact_data.get("items", [])[:12]
                ]
                self._render_table(pdf, font_family, impact_rows)
                pdf.ln(2)

        output = pdf.output()
        return bytes(output)

    @staticmethod
    def _render_table(
        pdf: _CorporateReportPDF,
        font_family: str,
        rows: list[list[str]],
    ) -> None:
        if not rows or not rows[0]:
            return
        num_cols = len(rows[0])

        # Choose smart relative widths based on column count
        if num_cols == 2:
            col_widths: tuple[int, ...] = (140, 42)
        elif num_cols == 4:
            col_widths = (34, 46, 22, 80)
        elif num_cols == 5:
            col_widths = (32, 28, 20, 34, 68)
        elif num_cols == 6:
            col_widths = (16, 30, 30, 16, 46, 44)
        else:
            equal = max(18, int(182 / num_cols))
            col_widths = tuple([equal] * num_cols)

        pdf.set_font(font_family, "", 8)
        pdf.set_draw_color(203, 213, 225)
        pdf.set_text_color(30, 41, 59)

        headings_style = FontFace(
            emphasis="BOLD",
            color=(248, 250, 252),
            fill_color=(15, 23, 42),
        )

        with pdf.table(
            col_widths=col_widths,
            borders_layout="ALL",
            cell_fill_color=(248, 250, 252),
            cell_fill_mode=TableCellFillMode.ROWS,
            headings_style=headings_style,
            line_height=4.8,
            padding=1.8,
        ) as table:
            for row_vals in rows:
                row = table.row()
                for cell_val in row_vals:
                    safe_val = pdf.safe_text(_break_long_tokens(cell_val, 22))
                    row.cell(safe_val)

    def export_file_to_pdf_bytes(self, md_path: str | Path) -> bytes:
        """Read a local Markdown report file and render it as PDF bytes."""
        path = Path(md_path)
        content = path.read_text(encoding="utf-8", errors="replace")
        return self.export_markdown_to_pdf_bytes(content, report_name=path.name)
