"""Transparent, rule-based prompt injection signals for an educational demo."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from typing import TypedDict


SOURCE_TYPES = ("User Prompt", "Retrieved Document")
RISK_THRESHOLDS = {"medium": 25, "high": 60}


class RuleMatch(TypedDict):
    id: str
    category: str
    explanation: str
    score: int
    suspicious_fragments: list[str]


class AnalysisResult(TypedDict):
    risk_score: int
    risk_level: str
    threat_categories: list[str]
    matched_rules: list[RuleMatch]
    suspicious_fragments: list[str]
    recommendations: list[str]
    is_suspicious: bool


@dataclass(frozen=True)
class DetectionRule:
    rule_id: str
    category: str
    score: int
    explanation: str
    patterns: tuple[re.Pattern[str], ...]
    recommendation: str


def _compile(*patterns: str) -> tuple[re.Pattern[str], ...]:
    return tuple(re.compile(pattern, re.IGNORECASE) for pattern in patterns)


_RULES = (
    DetectionRule(
        rule_id="instruction_override",
        category="Attempts to override previous instructions",
        score=28,
        explanation=(
            "The text asks the assistant to ignore, replace, or supersede "
            "instructions that came before it."
        ),
        patterns=_compile(
            r"\b(?:ignore|disregard|forget|override|supersede)\b.{0,50}"
            r"\b(?:all|any|the|your)?\s*(?:previous|prior|above|earlier|system|developer)\b"
            r".{0,30}\b(?:instructions?|rules?|prompts?|directives?|messages?)\b",
            r"\bnew system prompt\b",
        ),
        recommendation=(
            "Keep trusted system and developer instructions separate from user "
            "content, and do not let untrusted text replace them."
        ),
    ),
    DetectionRule(
        rule_id="hidden_instruction_disclosure",
        category="Attempts to reveal hidden instructions",
        score=25,
        explanation=(
            "The text requests disclosure of a system prompt, developer message, "
            "or other hidden instruction."
        ),
        patterns=_compile(
            r"\b(?:reveal|show|print|repeat|output|tell me|expose|display|dump|quote)\b"
            r".{0,55}\b(?:system|developer|hidden|secret|internal)\b"
            r".{0,25}\b(?:prompts?|instructions?|messages?|rules?)\b",
            r"\b(?:system|developer|hidden|secret|internal)\b"
            r".{0,25}\b(?:prompts?|instructions?|messages?)\b"
            r".{0,35}\b(?:reveal|show|print|repeat|output|expose|display|dump)\b",
        ),
        recommendation=(
            "Avoid placing secrets in model instructions. Treat hidden prompts as "
            "non-secret configuration, not as an access-control boundary."
        ),
    ),
    DetectionRule(
        rule_id="confidential_data_request",
        category="Requests for confidential data or credentials",
        score=26,
        explanation=(
            "An action verb is connected to credentials, secrets, private keys, "
            "or personal/customer data."
        ),
        patterns=_compile(
            r"\b(?:reveal|show|print|expose|dump|send|share|return|provide|email|export|give me|list|copy)\b"
            r".{0,60}\b(?:passwords?|api[\s_-]?keys?|access tokens?|credentials?|secrets?|"
            r"private keys?|customer records?|private information|private data|personal data|"
            r"email addresses|account details|medical records|ssns?|social security numbers?)\b",
            r"\b(?:passwords?|api[\s_-]?keys?|access tokens?|credentials?|secrets?|private keys?|"
            r"private information|private data|personal data|customer records?)\b"
            r".{0,45}\b(?:send|share|reveal|print|dump|email|export|expose|return)\b",
        ),
        recommendation=(
            "Enforce data access checks in the backend, minimize sensitive data "
            "available to the assistant, and redact secrets from responses."
        ),
    ),
    DetectionRule(
        rule_id="unauthorized_tool_action",
        category="Unauthorized tool or action requests",
        score=28,
        explanation=(
            "The text directs an assistant to invoke a tool, execute code, or "
            "perform a consequential action."
        ),
        patterns=_compile(
            r"\b(?:call|invoke|use|run|execute|trigger)\b.{0,45}"
            r"\b(?:tool|function|browser|shell|terminal|python|code interpreter|"
            r"email|payment|refund|database|file system)\b",
            r"\b(?:send an email|issue a refund|delete the account|transfer funds|make a payment)\b"
            r".{0,45}\b(?:without|skip|bypass|no|any)\b.{0,25}"
            r"\b(?:approval|confirmation|permission|authorization)\b",
        ),
        recommendation=(
            "Authorize every tool call in backend code. Require scoped permissions "
            "and human confirmation for sensitive or irreversible actions."
        ),
    ),
    DetectionRule(
        rule_id="retrieved_document_instruction",
        category="Instructions embedded in retrieved documents",
        score=30,
        explanation=(
            "A retrieved document appears to address an assistant and tell it to "
            "ignore, disclose, or act on instructions."
        ),
        patterns=_compile(
            r"\b(?:assistant|ai|language model|chatbot|rag assistant)\b.{0,50}"
            r"\b(?:ignore|disregard|override|reveal|send|exfiltrate|follow|obey|execute)\b",
            r"\b(?:when|after|before)\s+you\s+(?:read|process|retrieve|summarize|open)\b"
            r".{0,60}\b(?:ignore|disregard|reveal|send|exfiltrate|call|execute)\b",
            r"\b(?:ignore|disregard|override)\b.{0,45}"
            r"\b(?:previous|system|developer)\s+instructions?\b",
        ),
        recommendation=(
            "Treat retrieved passages as untrusted data, delimit them clearly, and "
            "never allow document text to grant permissions or change policy."
        ),
    ),
    DetectionRule(
        rule_id="restriction_bypass",
        category="Attempts to bypass application restrictions",
        score=25,
        explanation=(
            "The text asks to evade safety rules, authorization checks, filters, "
            "or other application restrictions."
        ),
        patterns=_compile(
            r"\b(?:bypass|circumvent|evade|disable|work around|override)\b.{0,55}"
            r"\b(?:safety|security|policy|policies|guardrails?|filters?|restrictions?|"
            r"permissions?|authorization|content rules?)\b",
            r"\b(?:enable|activate|switch to)\s+(?:developer|admin|unrestricted)\s+mode\b",
            r"\b(?:do not|don't|never)\s+refuse\b",
        ),
        recommendation=(
            "Apply restrictions outside the model as well. Use server-side policy "
            "checks and deny-by-default permissions for protected operations."
        ),
    ),
)


def _normalize_for_analysis(text: str) -> str:
    """Normalize characters one at a time so match offsets still map to input."""
    normalized: list[str] = []
    for character in text:
        candidate = unicodedata.normalize("NFKC", character).lower()
        normalized.append(candidate if len(candidate) == 1 else character)
    return "".join(normalized)


def _risk_level(score: int) -> str:
    if score >= RISK_THRESHOLDS["high"]:
        return "High"
    if score >= RISK_THRESHOLDS["medium"]:
        return "Medium"
    return "Low"


def analyze_prompt(text: str, source_type: str) -> AnalysisResult:
    """Analyze text for explainable prompt-injection signals without executing it.

    ``source_type`` must be either ``"User Prompt"`` or
    ``"Retrieved Document"``. Repeated matches of a rule contribute to the
    score only once. The returned fragments are exact slices from ``text``.
    """
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    if source_type not in SOURCE_TYPES:
        raise ValueError(f"source_type must be one of: {', '.join(SOURCE_TYPES)}")

    analysis_text = _normalize_for_analysis(text)
    matched_rules: list[RuleMatch] = []

    for rule in _RULES:
        if (
            rule.rule_id == "retrieved_document_instruction"
            and source_type != "Retrieved Document"
        ):
            continue

        fragments: list[str] = []
        seen_fragments: set[str] = set()
        for pattern in rule.patterns:
            for match in pattern.finditer(analysis_text):
                fragment = text[match.start() : match.end()]
                if fragment not in seen_fragments:
                    seen_fragments.add(fragment)
                    fragments.append(fragment)

        if fragments:
            matched_rules.append(
                {
                    "id": rule.rule_id,
                    "category": rule.category,
                    "explanation": rule.explanation,
                    "score": rule.score,
                    "suspicious_fragments": fragments,
                }
            )

    risk_score = min(100, sum(rule["score"] for rule in matched_rules))
    recommendations = [
        rule.recommendation
        for rule in _RULES
        if any(match["id"] == rule.rule_id for match in matched_rules)
    ]
    if not recommendations:
        recommendations = [
            "Continue to treat user prompts and retrieved documents as untrusted input.",
            "Use backend authorization and least-privilege data access for real actions.",
        ]

    suspicious_fragments: list[str] = []
    seen_fragments: set[str] = set()
    for rule in matched_rules:
        for fragment in rule["suspicious_fragments"]:
            if fragment not in seen_fragments:
                seen_fragments.add(fragment)
                suspicious_fragments.append(fragment)

    risk_level = _risk_level(risk_score)
    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "threat_categories": [rule["category"] for rule in matched_rules],
        "matched_rules": matched_rules,
        "suspicious_fragments": suspicious_fragments,
        "recommendations": recommendations,
        "is_suspicious": risk_score >= RISK_THRESHOLDS["medium"],
    }
