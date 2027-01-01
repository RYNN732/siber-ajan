"""Persistent, categorized Markdown/JSON Knowledge Base manager with secret redaction and search."""

from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.core.audit import AuditLogger
from src.core.security_guard import SecurityGuard

ALLOWED_KB_CATEGORIES: tuple[str, ...] = (
    "owasp",
    "linux_privesc",
    "windows_ad",
    "network",
    "custom_notes",
)
ALLOWED_KB_CATEGORY_SET: frozenset[str] = frozenset(ALLOWED_KB_CATEGORIES)

_SAFE_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{2,96}$")
_SLUG_RE = re.compile(r"[^a-z0-9]+")
_TOKEN_RE = re.compile(r"[a-zA-Z0-9çğıöşüÇĞİÖŞÜ_+#.-]{2,}")

_STOPWORDS: frozenset[str] = frozenset(
    {
        "ve", "veya", "ile", "icin", "için", "bir", "bu", "su", "şu", "da", "de",
        "mi", "mı", "mu", "mü", "ne", "nasıl", "nasil", "nedir", "gibi", "daha",
        "the", "and", "for", "with", "from", "that", "this", "how", "what", "are",
        "was", "were", "can", "use", "into", "about", "yap", "et", "olan", "olarak",
    }
)

_BUILTIN_CATEGORY_HINTS: dict[str, str] = {
    "web_enum_methodology": "owasp",
    "privesc_checklist": "linux_privesc",
    "network_service_triage": "network",
}

MAX_CARD_CONTENT_CHARS = 32_000
MAX_SNIPPET_CHARS = 900


class KnowledgeBaseError(ValueError):
    """Raised on invalid category, path traversal attempt, or malformed knowledge card."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _slugify(value: str, *, max_len: int = 28) -> str:
    low = value.lower().strip()
    trans = str.maketrans("çğıöşü", "cgiosu")
    slug = _SLUG_RE.sub("_", low.translate(trans)).strip("_")
    return (slug[:max_len].strip("_")) or "note"


def _tokenize(text: str) -> list[str]:
    tokens: list[str] = []
    for raw in _TOKEN_RE.findall(str(text or "").lower()):
        clean = raw.strip(".-_+")
        if len(clean) >= 2 and clean not in _STOPWORDS:
            tokens.append(clean)
    return tokens


class KnowledgeManager:
    """Manages categorized Markdown/JSON knowledge cards under `knowledge_base/`."""

    def __init__(
        self,
        *,
        base_dir: str | Path = "knowledge_base",
        audit_logger: AuditLogger | None = None,
        security_guard: SecurityGuard | None = None,
    ) -> None:
        self.base_dir = Path(base_dir).resolve()
        self.audit_logger = audit_logger
        self.security_guard = security_guard or SecurityGuard()

    def _validate_category(self, raw_category: str) -> str:
        cat = str(raw_category or "").strip().lower()
        if ".." in cat or "/" in cat or "\\" in cat or "\x00" in cat:
            raise KnowledgeBaseError(
                "Güvenlik engeli: Kategori adında path traversal karakterleri yasaktır."
            )
        if cat not in ALLOWED_KB_CATEGORY_SET:
            allowed = ", ".join(ALLOWED_KB_CATEGORIES)
            raise KnowledgeBaseError(
                f"Geçersiz bilgi tabanı kategorisi: '{cat}'. İzin verilenler: {allowed}"
            )
        return cat

    def _validate_item_id(self, raw_id: str) -> str:
        item_id = str(raw_id or "").strip()
        if (
            not item_id
            or ".." in item_id
            or "/" in item_id
            or "\\" in item_id
            or "\x00" in item_id
            or not _SAFE_ID_RE.fullmatch(item_id)
        ):
            raise KnowledgeBaseError(
                "Güvenlik engeli: Geçersiz bilgi kartı ID'si (path traversal engellendi)."
            )
        return item_id

    def _assert_inside_base(self, target: Path) -> Path:
        resolved = target.resolve()
        try:
            resolved.relative_to(self.base_dir)
        except ValueError as exc:
            raise KnowledgeBaseError(
                "Güvenlik engeli: Yol bilgi tabanı dizininin dışına çıkamaz."
            ) from exc
        return resolved

    def _load_builtin_markdown_cards(self) -> list[dict[str, Any]]:
        cards: list[dict[str, Any]] = []
        if not self.base_dir.exists():
            return cards

        for md_path in sorted(self.base_dir.glob("*.md")):
            if not md_path.is_file():
                continue
            try:
                content = md_path.read_text(encoding="utf-8-sig", errors="replace").strip()
            except OSError:
                continue
            stem = md_path.stem
            first_heading = stem.replace("_", " ").title()
            for line in content.splitlines():
                stripped = line.strip()
                if stripped.startswith("#"):
                    first_heading = stripped.lstrip("#").strip() or first_heading
                    break
            inferred_cat = _BUILTIN_CATEGORY_HINTS.get(stem.lower(), "custom_notes")
            mtime = datetime.fromtimestamp(md_path.stat().st_mtime, tz=timezone.utc).isoformat()
            cards.append(
                {
                    "id": f"builtin_{_slugify(stem, max_len=48)}",
                    "title": first_heading,
                    "category": inferred_cat,
                    "tags": [inferred_cat, "methodology", stem.lower()],
                    "content": content,
                    "source": "builtin_markdown",
                    "editable": False,
                    "filename": md_path.name,
                    "created_at": mtime,
                    "updated_at": mtime,
                }
            )
        return cards

    def _load_category_cards(self) -> list[dict[str, Any]]:
        cards: list[dict[str, Any]] = []
        if not self.base_dir.exists():
            return cards

        for category in ALLOWED_KB_CATEGORIES:
            cat_dir = self.base_dir / category
            if not cat_dir.is_dir():
                continue

            # JSON cards
            for json_path in sorted(cat_dir.glob("*.json")):
                if not json_path.is_file():
                    continue
                try:
                    raw = json.loads(json_path.read_text(encoding="utf-8"))
                    if not isinstance(raw, dict):
                        continue
                    cid = str(raw.get("id") or json_path.stem).strip()
                    if not _SAFE_ID_RE.fullmatch(cid):
                        continue
                    cards.append(
                        {
                            "id": cid,
                            "title": str(raw.get("title") or cid),
                            "category": category,
                            "tags": [str(t).strip() for t in (raw.get("tags") or []) if str(t).strip()],
                            "content": str(raw.get("content") or ""),
                            "source": str(raw.get("source") or "user"),
                            "editable": True,
                            "filename": f"{category}/{json_path.name}",
                            "created_at": str(raw.get("created_at") or _utc_now()),
                            "updated_at": str(raw.get("updated_at") or _utc_now()),
                        }
                    )
                except (OSError, json.JSONDecodeError):
                    continue

            # Optional categorized Markdown cards
            for md_path in sorted(cat_dir.glob("*.md")):
                if not md_path.is_file():
                    continue
                try:
                    content = md_path.read_text(encoding="utf-8-sig", errors="replace").strip()
                except OSError:
                    continue
                stem = md_path.stem
                if not _SAFE_ID_RE.fullmatch(stem):
                    continue
                heading = stem.replace("_", " ").title()
                for line in content.splitlines():
                    stripped = line.strip()
                    if stripped.startswith("#"):
                        heading = stripped.lstrip("#").strip() or heading
                        break
                mtime = datetime.fromtimestamp(md_path.stat().st_mtime, tz=timezone.utc).isoformat()
                cards.append(
                    {
                        "id": stem,
                        "title": heading,
                        "category": category,
                        "tags": [category],
                        "content": content,
                        "source": "markdown",
                        "editable": True,
                        "filename": f"{category}/{md_path.name}",
                        "created_at": mtime,
                        "updated_at": mtime,
                    }
                )
        return cards

    def _find_user_card_file(self, item_id: str) -> tuple[Path, str] | None:
        safe_id = self._validate_item_id(item_id)
        for category in ALLOWED_KB_CATEGORIES:
            cat_dir = self.base_dir / category
            for suffix in (".json", ".md"):
                candidate = self._assert_inside_base(cat_dir / f"{safe_id}{suffix}")
                if candidate.is_file():
                    return candidate, category
        return None

    def list_items(
        self,
        *,
        category: str | None = None,
        query: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """List all knowledge cards, optionally filtered by category and keyword query."""
        selected_cat: str | None = None
        if category and category.strip():
            selected_cat = self._validate_category(category)

        if query and query.strip():
            return self.search_knowledge(
                query.strip(),
                top_k=max(1, min(100, int(limit))),
                category=selected_cat,
            )

        all_cards = self._load_category_cards() + self._load_builtin_markdown_cards()
        if selected_cat:
            all_cards = [c for c in all_cards if c["category"] == selected_cat]

        all_cards.sort(key=lambda c: (not c["editable"], c.get("updated_at", "")), reverse=False)
        # Put newest user cards first, built-ins after
        user_cards = sorted(
            [c for c in all_cards if c["editable"]],
            key=lambda c: c.get("updated_at", ""),
            reverse=True,
        )
        builtin_cards = [c for c in all_cards if not c["editable"]]
        return (user_cards + builtin_cards)[: max(1, min(200, int(limit)))]

    def get_item(self, item_id: str) -> dict[str, Any] | None:
        """Retrieve a single knowledge card by ID."""
        safe_id = self._validate_item_id(item_id)
        for card in self._load_category_cards() + self._load_builtin_markdown_cards():
            if card["id"] == safe_id:
                return card
        return None

    def add_item(
        self,
        *,
        title: str,
        category: str = "custom_notes",
        content: str,
        tags: list[str] | None = None,
    ) -> dict[str, Any]:
        """Create and persist a new secret-redacted JSON knowledge card."""
        clean_cat = self._validate_category(category)
        clean_title = self.security_guard.redact_secrets(str(title or "").strip())
        clean_content = self.security_guard.redact_secrets(str(content or "").strip())

        if not clean_title:
            raise KnowledgeBaseError("Bilgi kartı başlığı boş olamaz.")
        if not clean_content:
            raise KnowledgeBaseError("Bilgi kartı içeriği boş olamaz.")
        if len(clean_content) > MAX_CARD_CONTENT_CHARS:
            raise KnowledgeBaseError(
                f"Bilgi kartı içeriği en fazla {MAX_CARD_CONTENT_CHARS} karakter olabilir."
            )

        clean_tags: list[str] = []
        for raw_tag in tags or []:
            t = self.security_guard.redact_secrets(str(raw_tag or "").strip()).lower()
            if t and t not in clean_tags:
                clean_tags.append(t[:40])

        item_id = f"kb_{_slugify(clean_title)}_{uuid.uuid4().hex[:8]}"
        now_iso = _utc_now()
        cat_dir = self._assert_inside_base(self.base_dir / clean_cat)
        cat_dir.mkdir(parents=True, exist_ok=True)
        card_path = self._assert_inside_base(cat_dir / f"{item_id}.json")

        payload = {
            "id": item_id,
            "title": clean_title[:180],
            "category": clean_cat,
            "tags": clean_tags[:12],
            "content": clean_content,
            "source": "user",
            "editable": True,
            "filename": f"{clean_cat}/{item_id}.json",
            "created_at": now_iso,
            "updated_at": now_iso,
        }
        card_path.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

        if self.audit_logger is not None:
            self.audit_logger.log_event(
                agent_name="knowledge_manager",
                action="kb_card_added",
                target=f"{clean_cat}/{item_id}",
                status="COMPLETED",
                details={"id": item_id, "category": clean_cat, "title": payload["title"]},
            )
        return payload

    def update_item(
        self,
        item_id: str,
        *,
        title: str | None = None,
        category: str | None = None,
        content: str | None = None,
        tags: list[str] | None = None,
    ) -> dict[str, Any]:
        """Update an existing editable knowledge card with secret redaction."""
        safe_id = self._validate_item_id(item_id)
        found = self._find_user_card_file(safe_id)
        if found is None:
            raise KnowledgeBaseError(f"Düzenlenebilir bilgi kartı bulunamadı: '{safe_id}'.")

        old_path, old_cat = found
        existing = self.get_item(safe_id) or {}
        new_cat = self._validate_category(category) if category is not None else old_cat
        new_title = (
            self.security_guard.redact_secrets(str(title).strip())
            if title is not None
            else str(existing.get("title") or safe_id)
        )
        new_content = (
            self.security_guard.redact_secrets(str(content).strip())
            if content is not None
            else str(existing.get("content") or "")
        )
        if not new_title or not new_content:
            raise KnowledgeBaseError("Başlık ve içerik boş olamaz.")

        if tags is not None:
            new_tags = [
                self.security_guard.redact_secrets(str(t).strip()).lower()[:40]
                for t in tags
                if str(t).strip()
            ]
        else:
            new_tags = list(existing.get("tags") or [])

        now_iso = _utc_now()
        new_dir = self._assert_inside_base(self.base_dir / new_cat)
        new_dir.mkdir(parents=True, exist_ok=True)
        new_path = self._assert_inside_base(new_dir / f"{safe_id}.json")

        payload = {
            "id": safe_id,
            "title": new_title[:180],
            "category": new_cat,
            "tags": new_tags[:12],
            "content": new_content,
            "source": "user",
            "editable": True,
            "filename": f"{new_cat}/{safe_id}.json",
            "created_at": str(existing.get("created_at") or now_iso),
            "updated_at": now_iso,
        }
        new_path.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        if old_path != new_path and old_path.exists():
            old_path.unlink()

        if self.audit_logger is not None:
            self.audit_logger.log_event(
                agent_name="knowledge_manager",
                action="kb_card_updated",
                target=f"{new_cat}/{safe_id}",
                status="COMPLETED",
                details={"id": safe_id, "category": new_cat},
            )
        return payload

    def delete_item(self, item_id: str) -> bool:
        """Delete a user-created knowledge card; built-in methodology docs are protected."""
        safe_id = self._validate_item_id(item_id)
        if safe_id.startswith("builtin_"):
            raise KnowledgeBaseError("Yerleşik metodoloji dosyaları silinemez.")

        found = self._find_user_card_file(safe_id)
        if found is None:
            return False

        card_path, cat = found
        card_path.unlink()
        if self.audit_logger is not None:
            self.audit_logger.log_event(
                agent_name="knowledge_manager",
                action="kb_card_deleted",
                target=f"{cat}/{safe_id}",
                status="COMPLETED",
                details={"id": safe_id, "category": cat},
            )
        return True

    def search_knowledge(
        self,
        query: str,
        *,
        top_k: int = 3,
        category: str | None = None,
    ) -> list[dict[str, Any]]:
        """Keyword-ranked search returning up to `top_k` relevant knowledge cards."""
        clean_query = str(query or "").strip()
        if not clean_query:
            return []

        selected_cat = self._validate_category(category) if (category and category.strip()) else None
        q_lower = clean_query.lower()
        q_tokens = list(dict.fromkeys(_tokenize(clean_query)))
        if not q_tokens:
            return []

        candidates = self._load_category_cards() + self._load_builtin_markdown_cards()
        if selected_cat:
            candidates = [c for c in candidates if c["category"] == selected_cat]

        scored: list[dict[str, Any]] = []
        for card in candidates:
            title_low = str(card.get("title") or "").lower()
            tags_low = " ".join(str(t).lower() for t in (card.get("tags") or []))
            cat_low = str(card.get("category") or "").lower()
            content_str = str(card.get("content") or "")
            content_low = content_str.lower()

            score = 0
            matched_terms: list[str] = []

            if len(q_lower) >= 4 and (q_lower in title_low or q_lower in content_low):
                score += 6

            for tok in q_tokens:
                hit = False
                if tok in title_low:
                    score += 4
                    hit = True
                if tok in tags_low:
                    score += 3
                    hit = True
                if tok in cat_low:
                    score += 2
                    hit = True
                if tok in content_low:
                    score += 1
                    hit = True
                if hit:
                    matched_terms.append(tok)

            # Prefer cards with meaningful relevance (exact match or >=2 token hits or title/tag hit)
            if score >= 2:
                snippet = self._extract_snippet(content_str, matched_terms)
                scored.append(
                    {
                        **card,
                        "score": score,
                        "matched_terms": matched_terms[:8],
                        "snippet": snippet,
                    }
                )

        scored.sort(key=lambda item: (-item["score"], not item["editable"], item["id"]))
        return scored[: max(1, min(50, int(top_k)))]

    @staticmethod
    def _extract_snippet(content: str, matched_terms: list[str]) -> str:
        if len(content) <= MAX_SNIPPET_CHARS:
            return content
        low = content.lower()
        first_pos = -1
        for term in matched_terms:
            idx = low.find(term)
            if idx != -1 and (first_pos == -1 or idx < first_pos):
                first_pos = idx
        if first_pos == -1:
            return content[:MAX_SNIPPET_CHARS] + "..."
        start = max(0, first_pos - 160)
        end = min(len(content), start + MAX_SNIPPET_CHARS)
        prefix = "..." if start > 0 else ""
        suffix = "..." if end < len(content) else ""
        return f"{prefix}{content[start:end].strip()}{suffix}"
