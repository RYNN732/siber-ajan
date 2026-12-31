"""RAG-enabled Cybersecurity Expert Advisor Agent (CTF/Lab & Defensive Guidance)."""

from __future__ import annotations

import json
from typing import Any

from src.agents.base import AgentResult, BaseAgent
from src.core.audit import AuditLogger
from src.core.chat_history import ChatHistoryStore
from src.core.llm_client import OmniRouteClient
from src.core.memory import KnowledgeBase
from src.core.security_guard import PROMPT_INJECTION_GUARD_RULE, SecurityGuard

DEFAULT_ADVISOR_MAX_TOKENS = 8192
ADVISOR_SYSTEM_PROMPT = (
    "Sen uzman seviyesinde bir siber güvenlik, CTF ve yerel laboratuvar analiz danışmanısın. "
    "Kullanıcının sorusunu, paylaştığı araç/log/başlık/yapılandırma çıktılarını ve yerel bilgi "
    "tabanından (RAG) gelen metodoloji bağlamını inceleyerek kısa, net ve doğrudan teknik bir analiz üret.\n"
    "Odak noktaların:\n"
    "1) Doğrudan Teknik Analiz: Çıktıdaki kritik göstergeleri, sürüm/yapılandırma bulgularını ve anomalileri özetle.\n"
    "2) Öncelikli Zafiyet / Risk Hipotezleri: En yüksek etkili zafiyet vektörlerini (OWASP/CWE), kök nedenlerini ve saldırı yüzeyini risk sırasına göre belirt.\n"
    "3) Adım Adım Kali Terminal Doğrulama Akışı (PoC): Yalnızca teorik açıklama yapma. Yetkili yerel CTF/Lab ortamında bu açıkların gerçekten mevcut ve sömürülebilir olduğunu kanıtlamak için Kali Linux terminalinde sırasıyla çalıştırılacak adımları (Adım 1, Adım 2, Adım 3...) tam komutlarıyla, hangi parametrelerin (IP, port, URL vb.) değiştirileceğiyle ve her adımda ekranda görülmesi gereken beklenen çıktıyla birlikte ver.\n"
    "Üslup ve kurallar:\n"
    "- Gereksiz giriş cümleleri, etik/yasal uyarı tekrarları ve uzun savunma/sertleştirme (UFW, php.ini vb.) bölümleri yazma; savunma veya çözüm önerilerini yalnızca kullanıcı özellikle 'savunma', 'çözüm' veya 'sertleştirme' istediğinde ekle.\n"
    "- Yanıtların tamamen teknik, komut odaklı ve uzman seviyesinde olsun."
)


class SecurityAdvisorAgent(BaseAgent):
    """Provides RAG-augmented technical security guidance using tier='strong'."""

    def __init__(
        self,
        llm_client: OmniRouteClient | None = None,
        audit_logger: AuditLogger | None = None,
        knowledge_base: KnowledgeBase | None = None,
        chat_history: ChatHistoryStore | None = None,
        security_guard: SecurityGuard | None = None,
    ) -> None:
        super().__init__(llm_client=llm_client, audit_logger=audit_logger)
        base_dir = self.audit_logger.db_path.parent
        self.knowledge_base = knowledge_base or KnowledgeBase(db_path=base_dir / "memory.db")
        self.chat_history = chat_history or ChatHistoryStore(db_path=base_dir / "chat_history.db")
        self.security_guard = security_guard or SecurityGuard()

    @property
    def name(self) -> str:
        return "security_advisor_agent"

    @property
    def role(self) -> str:
        return "Cybersecurity Expert Advisor & Lab/CTF Technical Mentor"

    def _build_rag_context(self, query_text: str, limit: int = 5) -> list[dict[str, Any]]:
        cleaned = query_text.strip()
        if not cleaned:
            return []

        # Try full query first; if empty, probe meaningful keywords
        entries = self.knowledge_base.search(query=cleaned[:200], limit=limit, min_trust=0.5)
        if not entries:
            words = [w for w in cleaned.split() if len(w) >= 3]
            seen_ids: set[int | None] = set()
            for word in words[:6]:
                for hit in self.knowledge_base.search(query=word, limit=3, min_trust=0.5):
                    if hit.id not in seen_ids:
                        seen_ids.add(hit.id)
                        entries.append(hit)
                        if len(entries) >= limit:
                            break
                if len(entries) >= limit:
                    break
        return [entry.model_dump() for entry in entries[:limit]]

    @staticmethod
    def _fallback_advisory_response(
        question: str,
        tool_output: str,
        rag_context: list[dict[str, Any]],
    ) -> str:
        lines = [
            "### 1) Teknik Analiz ve Gözlemler",
            f"- İncelenen soru: {question}",
        ]
        if tool_output:
            preview = tool_output.strip().splitlines()[:5]
            lines.append(f"- Sağlanan çıktı özeti ({len(tool_output.splitlines())} satır): " + " | ".join(preview))
        lines.append("")
        lines.append("### 2) Bilgi Tabanı (RAG) Bağlamı")
        if rag_context:
            for entry in rag_context:
                lines.append(
                    f"- **`{entry.get('rule_id') or entry.get('category')}`** "
                    f"(güven={float(entry.get('trust_score', 0)):.2f}): {entry.get('content')}"
                )
        else:
            lines.append("- Yerel bilgi tabanında doğrudan eşleşen geçmiş kayıt bulunmadı.")
        lines.extend(
            [
                "",
                "### 3) Güvenli Doğrulama ve Savunma Adımları",
                "- Kapsam doğrulaması (`ScopeGuard`) ve yetkili değişiklik sınırlarını kontrol edin.",
                "- İlgili servis, başlık ve yapılandırma ayarlarını en az ayrıcalık ilkesine göre gözden geçirin.",
                "- LLM sunucusuna (OmniRoute) erişim sağlandığında bu sorguyu tekrarlayarak derin analiz alabilirsiniz.",
            ]
        )
        return "\n".join(lines)

    def execute(self, context: dict[str, Any]) -> AgentResult:
        question = str(context.get("question") or context.get("message") or context.get("task") or "").strip()
        tool_output = str(context.get("tool_output") or "").strip()
        session_id = str(context.get("session_id") or "default").strip() or "default"
        model = context.get("model")

        if not question and not tool_output:
            return AgentResult(
                agent_name=self.name,
                task="advisor_chat",
                status="FAILED",
                summary="Danışmana yöneltilecek soru veya analiz edilecek araç çıktısı boş olamaz.",
                findings=[],
                metadata={"session_id": session_id, "error": "empty_input"},
            )

        effective_question = question or "Sağlanan araç çıktısını analiz et ve savunma önerileri sun."
        target_label = f"chat:{session_id}"

        self.audit_logger.log_event(
            agent_name=self.name,
            action="advisor_chat",
            target=target_label,
            status="STARTED",
            details={
                "session_id": session_id,
                "has_tool_output": bool(tool_output),
                "question_preview": effective_question[:160],
            },
        )

        # 1. Retrieve RAG context from local KnowledgeBase
        rag_query = f"{effective_question} {tool_output[:200]}".strip()
        rag_context = self._build_rag_context(rag_query, limit=5)

        # 2. Load recent conversation history for this session
        recent_turns = self.chat_history.get_history(session_id=session_id, limit=6)
        history_block = [
            {"role": msg.role, "message": msg.message[:600]} for msg in recent_turns
        ]

        # 3. Compose prompt for tier="strong"
        prompt_sections: list[str] = []
        if rag_context:
            prompt_sections.append(
                "### Yerel Bilgi Tabanı Bağlamı (RAG)\n"
                + json.dumps(
                    [
                        {
                            "category": e.get("category"),
                            "rule_id": e.get("rule_id"),
                            "target": e.get("target"),
                            "trust_score": e.get("trust_score"),
                            "content": e.get("content"),
                        }
                        for e in rag_context
                    ],
                    ensure_ascii=False,
                    indent=2,
                )
            )
        if history_block:
            prompt_sections.append(
                "### Önceki Sohbet Bağlamı\n"
                + json.dumps(history_block, ensure_ascii=False, indent=2)
            )
        prompt_sections.append(
            f"### Kullanıcı Sorusu\n{self.security_guard.redact_secrets(effective_question)}"
        )
        safe_tool_output = ""
        if tool_output:
            safe_tool_output = self.security_guard.redact_secrets(tool_output)
            isolated_output = self.security_guard.isolate_untrusted_data(tool_output)
            prompt_sections.append(
                f"### Yapıştırılan Araç / Rapor Çıktısı (İzole Edilmiş)\n{isolated_output}"
            )

        user_prompt = "\n\n".join(prompt_sections)
        guarded_system_prompt = f"{ADVISOR_SYSTEM_PROMPT}\n\n{PROMPT_INJECTION_GUARD_RULE}"

        # 4. Call OmniRouteClient with tier="strong"
        used_fallback = False
        token_usage = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
        selected_model = str(
            model or getattr(self.llm_client, "strong_model", "") or "auto"
        )
        try:
            max_tokens = int(context.get("max_tokens") or DEFAULT_ADVISOR_MAX_TOKENS)
            answer = self.llm_client.chat(
                system_prompt=guarded_system_prompt,
                user_prompt=user_prompt,
                model=model,
                tier="strong",
                agent_name=self.name,
                target=target_label,
                max_tokens=max_tokens,
            ).strip()
            token_usage = self._read_last_token_usage()
            last_model_attr = getattr(self.llm_client, "last_model", None)
            if isinstance(last_model_attr, str) and last_model_attr:
                selected_model = last_model_attr
            if not answer:
                used_fallback = True
                answer = self._fallback_advisory_response(
                    effective_question, safe_tool_output, rag_context
                )
        except Exception:
            used_fallback = True
            answer = self._fallback_advisory_response(
                effective_question, safe_tool_output, rag_context
            )

        # 5. Persist both user turn and assistant reply (with secrets redacted)
        self.chat_history.add_message(
            session_id=session_id,
            role="user",
            message=self.security_guard.redact_secrets(effective_question),
            tool_output=safe_tool_output,
        )
        self.chat_history.add_message(
            session_id=session_id,
            role="assistant",
            message=answer,
            model=selected_model,
            total_tokens=token_usage["total_tokens"],
        )

        self.audit_logger.log_event(
            agent_name=self.name,
            action="advisor_chat",
            target=target_label,
            status="COMPLETED",
            details={
                "session_id": session_id,
                "model_tier": "strong",
                "model": selected_model,
                "rag_hits": len(rag_context),
                "total_tokens": token_usage["total_tokens"],
                "used_fallback": used_fallback,
            },
        )

        return AgentResult(
            agent_name=self.name,
            task=effective_question,
            status="SUCCESS",
            summary=answer,
            findings=[],
            metadata={
                "session_id": session_id,
                "answer": answer,
                "rag_hits": len(rag_context),
                "rag_context": rag_context,
                "model_tier": "strong",
                "model": selected_model,
                "token_usage": token_usage,
                "used_fallback": used_fallback,
            },
        )
