"""Safe multimodal file & image attachment parser for chat endpoints.

Supports images (PNG, JPG, JPEG, WEBP), documents (PDF, DOCX), and text/code/data
files (TXT, MD, LOG, JSON, XML, CSV, YAML, YML, PY, C, CPP, CS, JAVA, JS, TS,
HTML, SQL, SH, PS1) with strict size limits, path traversal rejection, and
ZIP/XML bomb protections.
"""

from __future__ import annotations

import base64
import io
import re
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

IMAGE_EXTENSIONS: frozenset[str] = frozenset({"png", "jpg", "jpeg", "webp"})
DOCUMENT_EXTENSIONS: frozenset[str] = frozenset({"pdf", "docx"})
TEXT_EXTENSIONS: frozenset[str] = frozenset(
    {
        "txt",
        "md",
        "log",
        "json",
        "xml",
        "csv",
        "yaml",
        "yml",
        "py",
        "c",
        "cpp",
        "cs",
        "java",
        "js",
        "ts",
        "html",
        "sql",
        "sh",
        "ps1",
    }
)
ALLOWED_EXTENSIONS: frozenset[str] = (
    IMAGE_EXTENSIONS | DOCUMENT_EXTENSIONS | TEXT_EXTENSIONS
)

MIME_BY_EXTENSION: dict[str, str] = {
    "png": "image/png",
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
    "webp": "image/webp",
    "pdf": "application/pdf",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "txt": "text/plain",
    "md": "text/markdown",
    "log": "text/plain",
    "json": "application/json",
    "xml": "application/xml",
    "csv": "text/csv",
    "yaml": "application/x-yaml",
    "yml": "application/x-yaml",
    "py": "text/x-python",
    "c": "text/x-c",
    "cpp": "text/x-c++",
    "cs": "text/x-csharp",
    "java": "text/x-java-source",
    "js": "text/javascript",
    "ts": "text/typescript",
    "html": "text/html",
    "sql": "application/sql",
    "sh": "text/x-shellscript",
    "ps1": "text/plain",
}

DEFAULT_MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024  # 10 MB per file
DEFAULT_MAX_ATTACHMENTS = 5
MAX_EXTRACTED_TEXT_CHARS = 32_000
MAX_ZIP_ENTRIES = 500
MAX_ZIP_UNCOMPRESSED_BYTES = 30 * 1024 * 1024  # 30 MB total
MAX_ZIP_COMPRESSION_RATIO = 100.0
MAX_DOCX_XML_BYTES = 10 * 1024 * 1024
MAX_PDF_PAGES = 100

_DANGEROUS_XML_RE = re.compile(
    r"<!\s*(?:DOCTYPE|ENTITY)\b",
    re.IGNORECASE,
)


class AttachmentError(ValueError):
    """Raised when an uploaded attachment violates format, size, or safety checks."""


class ParsedAttachment(BaseModel):
    """Normalized representation of a parsed file or image attachment."""

    filename: str
    extension: str
    kind: Literal["image", "document", "text"]
    mime_type: str
    size_bytes: int
    summary: str
    extracted_text: str = ""
    image_data_uri: str = ""
    truncated: bool = False
    page_count: int = 0
    metadata: dict[str, Any] = Field(default_factory=dict)


def sanitize_attachment_filename(raw_name: str) -> tuple[str, str]:
    """Validate filename against path traversal and enforce extension allowlist."""
    name = str(raw_name or "").strip()
    if not name or "\x00" in name:
        raise AttachmentError("Geçersiz dosya adı.")
    if ".." in name or "/" in name or "\\" in name or ":" in name:
        raise AttachmentError(
            "Güvenlik ihlali: Dosya adında dizin geçişi (path traversal) karakterleri yasaktır."
        )

    clean_name = Path(name).name
    if not clean_name or clean_name in {".", ".."}:
        raise AttachmentError("Geçersiz dosya adı.")

    ext = Path(clean_name).suffix.lstrip(".").lower()
    if not ext or ext not in ALLOWED_EXTENSIONS:
        raise AttachmentError(
            f"Desteklenmeyen dosya uzantısı: '.{ext or 'yok'}'. "
            f"İzin verilenler: görsel (png, jpg, jpeg, webp), belge (pdf, docx) "
            f"ve metin/kod dosyaları."
        )
    return clean_name, ext


def _check_xml_safety(raw_text: str, *, label: str) -> None:
    """Block XXE and Billion Laughs XML bomb constructs."""
    if _DANGEROUS_XML_RE.search(raw_text):
        raise AttachmentError(
            f"Güvenlik engeli ({label}): XML içinde DOCTYPE/ENTITY (XXE/XML bomb) yasaktır."
        )


def _validate_image_magic(content: bytes, ext: str) -> None:
    """Ensure uploaded image bytes match their declared image format."""
    if ext == "png":
        if not content.startswith(b"\x89PNG\r\n\x1a\n"):
            raise AttachmentError("Dosya geçerli bir PNG görseli değil (magic bytes uyuşmuyor).")
    elif ext in {"jpg", "jpeg"}:
        if not content.startswith(b"\xff\xd8\xff"):
            raise AttachmentError("Dosya geçerli bir JPEG görseli değil (magic bytes uyuşmuyor).")
    elif ext == "webp":
        if len(content) < 12 or content[:4] != b"RIFF" or content[8:12] != b"WEBP":
            raise AttachmentError("Dosya geçerli bir WEBP görseli değil (magic bytes uyuşmuyor).")


def _validate_zip_bomb(zf: zipfile.ZipFile) -> None:
    """Reject ZIP archives exhibiting ZIP-bomb entry counts, ratios, or uncompressed size."""
    infos = zf.infolist()
    if len(infos) > MAX_ZIP_ENTRIES:
        raise AttachmentError(
            f"Güvenlik engeli: Arşiv çok fazla öğe içeriyor ({len(infos)} > {MAX_ZIP_ENTRIES})."
        )

    total_uncompressed = 0
    for info in infos:
        if ".." in info.filename or info.filename.startswith(("/", "\\")):
            raise AttachmentError("Güvenlik engeli: Arşiv içinde path traversal yolu tespit edildi.")
        total_uncompressed += max(0, int(info.file_size))
        if total_uncompressed > MAX_ZIP_UNCOMPRESSED_BYTES:
            raise AttachmentError(
                "Güvenlik engeli: Sıkıştırılmış arşiv açılmış boyut sınırını aşıyor (ZIP bomb koruması)."
            )
        if info.compress_size > 0 and info.file_size > 1_000_000:
            ratio = float(info.file_size) / float(info.compress_size)
            if ratio > MAX_ZIP_COMPRESSION_RATIO:
                raise AttachmentError(
                    "Güvenlik engeli: Aşırı sıkıştırma oranı tespit edildi (ZIP bomb koruması)."
                )


def _extract_docx_text(content: bytes, filename: str) -> str:
    """Safely extract text from DOCX using ZIP-bomb validation and XML parsing."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(content))
    except zipfile.BadZipFile as exc:
        raise AttachmentError(f"'{filename}' geçerli bir DOCX arşivi değil.") from exc

    with zf:
        _validate_zip_bomb(zf)
        xml_targets = [
            name
            for name in zf.namelist()
            if name == "word/document.xml"
            or re.fullmatch(r"word/(?:header|footer)\d+\.xml", name)
        ]
        if not xml_targets:
            raise AttachmentError(
                f"'{filename}' içinde 'word/document.xml' bulunamadı."
            )

        # Put document.xml first
        xml_targets.sort(key=lambda n: (0 if n == "word/document.xml" else 1, n))
        paragraphs: list[str] = []

        for entry_name in xml_targets:
            with zf.open(entry_name) as handle:
                raw_xml_bytes = handle.read(MAX_DOCX_XML_BYTES + 1)
            if len(raw_xml_bytes) > MAX_DOCX_XML_BYTES:
                raise AttachmentError(
                    "Güvenlik engeli: DOCX XML içeriği maksimum boyut sınırını aşıyor."
                )
            xml_text = raw_xml_bytes.decode("utf-8", errors="replace")
            _check_xml_safety(xml_text, label=f"{filename}:{entry_name}")

            try:
                root = ET.fromstring(xml_text)
            except ET.ParseError as exc:
                raise AttachmentError(
                    f"'{filename}' DOCX XML yapısı ayrıştırılamadı."
                ) from exc

            for elem in root.iter():
                tag = elem.tag.split("}")[-1] if "}" in elem.tag else elem.tag
                if tag == "p":
                    parts: list[str] = []
                    for child in elem.iter():
                        ctag = child.tag.split("}")[-1] if "}" in child.tag else child.tag
                        if ctag == "t" and child.text:
                            parts.append(child.text)
                        elif ctag == "tab":
                            parts.append("\t")
                        elif ctag in {"br", "cr"}:
                            parts.append("\n")
                    line = "".join(parts).strip()
                    if line:
                        paragraphs.append(line)

        return "\n".join(paragraphs).strip()


def _extract_pdf_text(content: bytes, filename: str) -> tuple[str, int]:
    """Extract text from PDF using pypdf (preferred), pdfplumber, or safe fallback."""
    if not content.lstrip()[:5].startswith(b"%PDF-"):
        raise AttachmentError(f"'{filename}' geçerli bir PDF dosyası değil (%PDF başlığı yok).")

    # 1. Preferred: pypdf
    try:
        from pypdf import PdfReader  # type: ignore[import-not-found]

        reader = PdfReader(io.BytesIO(content))
        total_pages = len(reader.pages)
        pages_to_read = min(total_pages, MAX_PDF_PAGES)
        chunks: list[str] = []
        for idx in range(pages_to_read):
            page_text = (reader.pages[idx].extract_text() or "").strip()
            if page_text:
                chunks.append(f"--- Sayfa {idx + 1} ---\n{page_text}")
        return "\n\n".join(chunks).strip(), total_pages
    except ImportError:
        pass
    except Exception as exc:
        raise AttachmentError(f"'{filename}' PDF içeriği okunamadı: {type(exc).__name__}") from exc

    # 2. Secondary: pdfplumber
    try:
        import pdfplumber  # type: ignore[import-not-found]

        with pdfplumber.open(io.BytesIO(content)) as pdf:
            total_pages = len(pdf.pages)
            pages_to_read = min(total_pages, MAX_PDF_PAGES)
            chunks = []
            for idx in range(pages_to_read):
                page_text = (pdf.pages[idx].extract_text() or "").strip()
                if page_text:
                    chunks.append(f"--- Sayfa {idx + 1} ---\n{page_text}")
            return "\n\n".join(chunks).strip(), total_pages
    except ImportError:
        pass
    except Exception as exc:
        raise AttachmentError(f"'{filename}' PDF içeriği okunamadı: {type(exc).__name__}") from exc

    # 3. Pure-Python safe fallback for uncompressed literal text operators
    raw_latin = content.decode("latin-1", errors="ignore")
    literal_strings = re.findall(r"\(([^()\\]{2,200})\)", raw_latin)
    cleaned = [s.strip() for s in literal_strings if any(ch.isalnum() for ch in s)]
    return "\n".join(cleaned[:500]).strip(), 1


class AttachmentParser:
    """Validates and extracts text or base64 vision payloads from uploaded files."""

    def __init__(
        self,
        *,
        max_bytes: int = DEFAULT_MAX_ATTACHMENT_BYTES,
        max_text_chars: int = MAX_EXTRACTED_TEXT_CHARS,
    ) -> None:
        self.max_bytes = max(1024, int(max_bytes))
        self.max_text_chars = max(500, int(max_text_chars))

    def parse_bytes(self, filename: str, content: bytes) -> ParsedAttachment:
        """Validate and parse a single uploaded file from raw bytes."""
        clean_name, ext = sanitize_attachment_filename(filename)
        if not isinstance(content, (bytes, bytearray)):
            raise AttachmentError("Dosya içeriği geçersiz.")
        raw_bytes = bytes(content)
        size = len(raw_bytes)
        if size == 0:
            raise AttachmentError(f"'{clean_name}' dosyası boş.")
        if size > self.max_bytes:
            limit_mb = round(self.max_bytes / (1024 * 1024), 2)
            raise AttachmentError(
                f"'{clean_name}' boyut sınırını aşıyor ({size} bayt > {limit_mb} MB)."
            )

        mime_type = MIME_BY_EXTENSION.get(ext, "application/octet-stream")

        if ext in IMAGE_EXTENSIONS:
            _validate_image_magic(raw_bytes, ext)
            b64 = base64.b64encode(raw_bytes).decode("ascii")
            data_uri = f"data:{mime_type};base64,{b64}"
            return ParsedAttachment(
                filename=clean_name,
                extension=ext,
                kind="image",
                mime_type=mime_type,
                size_bytes=size,
                summary=f"Görsel eklendi ({ext.upper()}, {round(size / 1024, 1)} KB)",
                image_data_uri=data_uri,
                metadata={"vision_ready": True},
            )

        if ext == "docx":
            extracted = _extract_docx_text(raw_bytes, clean_name)
            truncated = len(extracted) > self.max_text_chars
            if truncated:
                extracted = extracted[: self.max_text_chars] + "\n...[içerik boyut sınırı nedeniyle kırpıldı]"
            return ParsedAttachment(
                filename=clean_name,
                extension=ext,
                kind="document",
                mime_type=mime_type,
                size_bytes=size,
                summary=f"DOCX belgesi çözümlendi ({len(extracted)} karakter)",
                extracted_text=extracted,
                truncated=truncated,
            )

        if ext == "pdf":
            extracted, page_count = _extract_pdf_text(raw_bytes, clean_name)
            truncated = len(extracted) > self.max_text_chars
            if truncated:
                extracted = extracted[: self.max_text_chars] + "\n...[içerik boyut sınırı nedeniyle kırpıldı]"
            return ParsedAttachment(
                filename=clean_name,
                extension=ext,
                kind="document",
                mime_type=mime_type,
                size_bytes=size,
                summary=f"PDF belgesi çözümlendi ({page_count} sayfa, {len(extracted)} karakter)",
                extracted_text=extracted,
                truncated=truncated,
                page_count=page_count,
            )

        # Plain text / code / JSON / XML / CSV / YAML / LOG
        text = raw_bytes.decode("utf-8-sig", errors="replace")
        if ext == "xml":
            _check_xml_safety(text, label=clean_name)

        truncated = len(text) > self.max_text_chars
        if truncated:
            text = text[: self.max_text_chars] + "\n...[içerik boyut sınırı nedeniyle kırpıldı]"

        line_count = text.count("\n") + (1 if text else 0)
        return ParsedAttachment(
            filename=clean_name,
            extension=ext,
            kind="text",
            mime_type=mime_type,
            size_bytes=size,
            summary=f"{ext.upper()} dosyası okundu ({line_count} satır, {len(text)} karakter)",
            extracted_text=text,
            truncated=truncated,
            metadata={"line_count": line_count},
        )


def normalize_chat_attachments(
    raw_attachments: list[dict[str, Any]] | None,
    *,
    max_attachments: int = DEFAULT_MAX_ATTACHMENTS,
    max_text_chars: int = MAX_EXTRACTED_TEXT_CHARS,
) -> tuple[list[dict[str, Any]], list[dict[str, str]], list[str]]:
    """Validate and split attachment payloads passed to chat endpoints.

    Returns ``(text_docs, image_items, attachment_names)`` where:
      - ``text_docs``: list of ``{"filename", "kind", "extracted_text"}``
      - ``image_items``: list of ``{"filename", "mime_type", "image_data_uri"}``
      - ``attachment_names``: list of clean filenames
    """
    if not raw_attachments:
        return [], [], []

    if len(raw_attachments) > max_attachments:
        raise AttachmentError(
            f"Tek mesajda en fazla {max_attachments} ek gönderilebilir."
        )

    text_docs: list[dict[str, Any]] = []
    image_items: list[dict[str, str]] = []
    names: list[str] = []

    for item in raw_attachments:
        if not isinstance(item, dict):
            continue
        raw_name = str(item.get("filename") or "").strip()
        clean_name, ext = sanitize_attachment_filename(raw_name)
        names.append(clean_name)

        kind = str(item.get("kind") or ("image" if ext in IMAGE_EXTENSIONS else "text")).lower()
        data_uri = str(item.get("image_data_uri") or "").strip()
        extracted_text = str(item.get("extracted_text") or "")

        if kind == "image" or ext in IMAGE_EXTENSIONS:
            if not data_uri.startswith("data:image/") or ";base64," not in data_uri:
                raise AttachmentError(
                    f"'{clean_name}' için geçerli base64 görsel verisi bulunamadı."
                )
            mime_type = str(item.get("mime_type") or MIME_BY_EXTENSION.get(ext, "image/png"))
            image_items.append(
                {
                    "filename": clean_name,
                    "mime_type": mime_type,
                    "image_data_uri": data_uri,
                }
            )
        else:
            if ext == "xml" and extracted_text:
                _check_xml_safety(extracted_text, label=clean_name)
            if len(extracted_text) > max_text_chars:
                extracted_text = extracted_text[:max_text_chars] + "\n...[kırpıldı]"
            text_docs.append(
                {
                    "filename": clean_name,
                    "kind": kind,
                    "extension": ext,
                    "extracted_text": extracted_text,
                }
            )

    return text_docs, image_items, names
