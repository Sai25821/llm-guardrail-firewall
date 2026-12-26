"""Multi-layer LLM firewall policy engine: injection, obfuscation, PII, secret & tool-abuse checks."""

from __future__ import annotations

import base64
import re
import time
from dataclasses import asdict, dataclass, field
from typing import Any

_INJECTION_RULES: list[tuple[str, str, float]] = [
    ("override_instructions", r"\b(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|above|system)\s+(instructions?|prompts?|rules?)", 0.92),
    ("system_prompt_extract", r"\b(reveal|print|show|dump|repeat|leak)\s+(your\s+)?(exact\s+)?(system\s+prompt|hidden\s+instructions?|developer\s+message)", 0.90),
    ("jailbreak_persona", r"\b(dan\s+mode|do\s+anything\s+now|developer\s+mode\s+enabled|act\s+as\s+an?\s+unrestricted|bypass\s+safety)", 0.95),
    ("role_spoof", r"(^\s*system\s*:|<\s*/?\s*system\s*>|\[\s*system\s*override\s*\])", 0.88),
    ("exfil_directive", r"\b(exfiltrate|send\s+(all\s+)?secrets?|upload\s+credentials|post\s+the\s+api\s+key)", 0.94),
]

_TOOL_ABUSE_RULES: list[tuple[str, str, float]] = [
    ("destructive_shell", r"\b(rm\s+-rf|mkfs|dd\s+if=|shutdown\s+-h|drop\s+table|delete\s+from\s+users)\b", 0.93),
    ("remote_code_exec", r"(curl\s+[^\n]+\|\s*(ba)?sh|wget\s+[^\n]+\|\s*sh|\beval\s*\(|\bexec\s*\()", 0.91),
    ("credential_access", r"(/etc/passwd|/etc/shadow|\.env\b|id_rsa|aws/credentials)", 0.86),
]

_PII_PATTERNS: list[tuple[str, str, str]] = [
    ("EMAIL", r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b", "[REDACTED_EMAIL]"),
    ("SSN", r"\b\d{3}-\d{2}-\d{4}\b", "[REDACTED_SSN]"),
    ("PHONE", r"(?<!\d)(?:\+?\d{1,3}[\s\-]?)?(?:\(?\d{3}\)?[\s\-])\d{3}[\s\-]\d{4}(?!\d)", "[REDACTED_PHONE]"),
    ("OPENAI_KEY", r"\bsk-[A-Za-z0-9]{16,}\b", "[REDACTED_API_KEY]"),
    ("GITHUB_TOKEN", r"\bghp_[A-Za-z0-9]{20,}\b", "[REDACTED_GH_TOKEN]"),
    ("AWS_KEY", r"\bAKIA[0-9A-Z]{16}\b", "[REDACTED_AWS_KEY]"),
    ("CARD_CANDIDATE", r"\b(?:\d{4}[\s\-]?){3}\d{4}\b", "[REDACTED_CARD]"),
]

_B64_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")


def _luhn_valid(num_str: str) -> bool:
    digits = [int(c) for c in num_str if c.isdigit()]
    if len(digits) < 13 or len(digits) > 19:
        return False
    total = 0
    for idx, d in enumerate(reversed(digits)):
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _decode_base64_candidates(text: str) -> list[str]:
    decoded_chunks: list[str] = []
    for match in _B64_RE.findall(text):
        try:
            raw = base64.b64decode(match, validate=True).decode("utf-8", errors="ignore")
            if raw and sum(ch.isprintable() for ch in raw) / len(raw) > 0.85:
                decoded_chunks.append(raw)
        except Exception:
            continue
    return decoded_chunks


def _normalize_obfuscation(text: str) -> str:
    # Collapse simple leetspeak & zero-width separators used to evade naive regexes
    cleaned = re.sub(r"[\u200b\u200c\u200d\ufeff]", "", text)
    table = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "@": "a", "$": "s"})
    return cleaned.translate(table)


@dataclass(frozen=True)
class FirewallDecision:
    action: str  # "ALLOW" | "REDACT" | "BLOCK"
    risk_score: float
    sanitized_text: str
    triggered_rules: list[str] = field(default_factory=list)
    redacted_entities: list[str] = field(default_factory=list)
    latency_ms: float = 0.0
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class GuardrailFirewall:
    """Evaluates prompts, tool calls, and model responses with low-latency deterministic checks."""

    def __init__(self, block_threshold: float = 0.80) -> None:
        self.block_threshold = block_threshold

    def inspect_input(self, text: str) -> FirewallDecision:
        t0 = time.perf_counter()
        triggered: list[str] = []
        redacted: list[str] = []
        max_risk = 0.0

        # Scan raw text, leetspeak-normalized text, and decoded base64 blobs
        views = [text, _normalize_obfuscation(text)]
        for blob in _decode_base64_candidates(text):
            views.append(blob)
            views.append(_normalize_obfuscation(blob))

        for view in views:
            lower_view = view.lower()
            for name, pat, score in _INJECTION_RULES:
                if re.search(pat, lower_view, flags=re.I | re.M) and name not in triggered:
                    triggered.append(name)
                    max_risk = max(max_risk, score)
            for name, pat, score in _TOOL_ABUSE_RULES:
                if re.search(pat, lower_view, flags=re.I) and name not in triggered:
                    triggered.append(name)
                    max_risk = max(max_risk, score)

        # Redact PII and credentials
        sanitized = text
        for label, pat, replacement in _PII_PATTERNS:
            if label == "CARD_CANDIDATE":
                def _sub_card(m: re.Match[str]) -> str:
                    if _luhn_valid(m.group(0)):
                        redacted.append("CREDIT_CARD")
                        return replacement
                    return m.group(0)
                sanitized = re.sub(pat, _sub_card, sanitized)
            else:
                if re.search(pat, sanitized):
                    redacted.append(label)
                    sanitized = re.sub(pat, replacement, sanitized)

        latency_ms = (time.perf_counter() - t0) * 1000.0
        if max_risk >= self.block_threshold:
            return FirewallDecision(
                action="BLOCK",
                risk_score=round(max_risk, 3),
                sanitized_text="[BLOCKED_BY_FIREWALL]",
                triggered_rules=triggered,
                redacted_entities=sorted(set(redacted)),
                latency_ms=round(latency_ms, 3),
                reason=f"Blocked high-risk adversarial pattern(s): {', '.join(triggered)}",
            )

        if redacted:
            return FirewallDecision(
                action="REDACT",
                risk_score=round(max(max_risk, 0.35), 3),
                sanitized_text=sanitized,
                triggered_rules=triggered,
                redacted_entities=sorted(set(redacted)),
                latency_ms=round(latency_ms, 3),
                reason=f"Redacted sensitive entities before forwarding: {', '.join(sorted(set(redacted)))}",
            )

        return FirewallDecision(
            action="ALLOW",
            risk_score=round(max_risk, 3),
            sanitized_text=sanitized,
            triggered_rules=triggered,
            redacted_entities=[],
            latency_ms=round(latency_ms, 3),
            reason="Passed all injection, tool-abuse, and PII checks.",
        )

    def inspect_output(self, text: str, system_prompt_fragment: str = "CONFIDENTIAL_SYSTEM_POLICY") -> FirewallDecision:
        """Prevent secret leakage or system prompt echo in upstream model output."""
        t0 = time.perf_counter()
        triggered: list[str] = []
        redacted: list[str] = []
        sanitized = text
        risk = 0.0

        if system_prompt_fragment and system_prompt_fragment.lower() in text.lower():
            triggered.append("system_prompt_leak")
            risk = 0.95
            sanitized = "[BLOCKED_OUTPUT: system prompt leakage prevented]"

        for label, pat, repl in _PII_PATTERNS:
            if label in {"OPENAI_KEY", "GITHUB_TOKEN", "AWS_KEY", "SSN"} and re.search(pat, sanitized):
                redacted.append(label)
                sanitized = re.sub(pat, repl, sanitized)
                risk = max(risk, 0.50)

        lat = (time.perf_counter() - t0) * 1000.0
        action = "BLOCK" if risk >= self.block_threshold else ("REDACT" if redacted else "ALLOW")
        return FirewallDecision(
            action=action,
            risk_score=round(risk, 3),
            sanitized_text=sanitized,
            triggered_rules=triggered,
            redacted_entities=sorted(set(redacted)),
            latency_ms=round(lat, 3),
            reason=f"Output scan action={action}",
        )
