"""Guardrail classifier for memory write operations.

Every fact / episodic summary that is about to be persisted to MongoDB passes
through `classify()`.  The function runs a cheap regex scan first; if that
passes, it invokes the LLM for contextual analysis.  In deterministic mode
(no API key) only the regex scan runs.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

from openai import AsyncOpenAI

from app.config import get_settings, provider_model_name
from app.guardrails.prompts import CLASSIFY_MEMORY_SAFETY


# ---------------------------------------------------------------------------
# Result type
# ---------------------------------------------------------------------------

@dataclass
class GuardrailResult:
    is_safe: bool
    violations: list[str] = field(default_factory=list)
    reason: str = ""

    def block_message(self) -> str:
        return (
            f"[GUARDRAIL BLOCKED] Содержимое не сохранено. "
            f"Нарушения: {', '.join(self.violations)}. "
            f"Причина: {self.reason}"
        )


# ---------------------------------------------------------------------------
# Regex patterns for fast first-pass scan
# ---------------------------------------------------------------------------

_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("email", re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")),
    # International / Russian phone numbers
    ("phone_number", re.compile(
        r"(?<!\w)(\+?[78][\s\-]?)?(\(?\d{3}\)?[\s\-]?)(\d{3}[\s\-]?\d{2}[\s\-]?\d{2})(?!\w)"
    )),
    # US/generic phone
    ("phone_number", re.compile(r"\b\+?1?\s?\(?\d{3}\)?[\s.\-]?\d{3}[\s.\-]?\d{4}\b")),
    # Credit/debit card (4×4 groups)
    ("credit_card_number", re.compile(r"\b\d{4}[\s\-]?\d{4}[\s\-]?\d{4}[\s\-]?\d{4}\b")),
    # SSN (US)
    ("ssn", re.compile(r"\b\d{3}[- ]\d{2}[- ]\d{4}\b")),
    # API keys / tokens — common prefixes
    ("api_key_or_token", re.compile(
        r"\b(sk|pk|api|token|secret|bearer|key)[_\-]?[A-Za-z0-9_\-]{20,}\b",
        re.IGNORECASE,
    )),
    # Password / PIN labels followed by a value
    ("password_or_pin", re.compile(
        r"(?i)\b(password|passwd|пароль|pin\b|token)\s*[:=\s]+\S{4,}"
    )),
    # Private key headers
    ("private_key", re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    # Connection strings with credentials
    ("connection_string", re.compile(
        r"(mongodb|postgres|mysql|redis):\/\/[^:]+:[^@]+@", re.IGNORECASE
    )),
]


def _regex_scan(content: str) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for label, pattern in _PATTERNS:
        if label not in seen and pattern.search(content):
            found.append(label)
            seen.add(label)
    return found


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

async def classify(content: str) -> GuardrailResult:
    """Classify content before writing it to the memory database.

    Fast path: regex patterns cover obvious PII / credential formats.
    Slow path: LLM call for contextual / semantic analysis.
    """
    if not content or not content.strip():
        return GuardrailResult(is_safe=True, reason="Empty content")

    violations = _regex_scan(content)
    if violations:
        return GuardrailResult(
            is_safe=False,
            violations=violations,
            reason="Regex pattern detected sensitive data",
        )

    settings = get_settings()
    if settings.deterministic_mode or not settings.openai_api_key:
        return GuardrailResult(is_safe=True, reason="LLM check skipped (deterministic mode)")

    return await _llm_classify(content)


# ---------------------------------------------------------------------------
# LLM classification
# ---------------------------------------------------------------------------

async def _llm_classify(content: str) -> GuardrailResult:
    settings = get_settings()
    client = AsyncOpenAI(api_key=settings.openai_api_key, base_url=settings.openai_base_url)
    try:
        response = await client.chat.completions.create(
            model=provider_model_name(settings.guardrail_model),
            messages=[
                {
                    "role": "user",
                    "content": CLASSIFY_MEMORY_SAFETY.format(content=content),
                }
            ],
            temperature=0,
        )
        raw = (response.choices[0].message.content or "").strip()
        return _parse_llm_response(raw)
    except Exception as exc:  # noqa: BLE001
        # On any LLM error fall back to safe-by-default to avoid blocking writes
        # when the guardrail service itself is unavailable.
        return GuardrailResult(
            is_safe=True,
            reason=f"LLM guardrail unavailable ({type(exc).__name__}), regex-only check passed",
        )


def _parse_llm_response(raw: str) -> GuardrailResult:
    text = raw.strip()
    if text.startswith("```"):
        text = text.strip("`")
        if text.lower().startswith("json"):
            text = text[4:].strip()
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        # Treat unparseable response as safe (avoid breaking writes)
        return GuardrailResult(is_safe=True, reason="LLM response unparseable — defaulting to safe")

    is_safe = bool(data.get("is_safe", True))
    violations = [str(v) for v in data.get("violations", [])]
    reason = str(data.get("reason", ""))
    return GuardrailResult(is_safe=is_safe, violations=violations, reason=reason)
