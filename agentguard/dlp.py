"""Data Loss Prevention (DLP) scanner for detecting secrets and PII before tool side effects.

Protects Confidentiality (OWASP LLM02 — Sensitive Information Disclosure) by scanning
outbound tool arguments (e.g., `send_email` body/subject) for credentials, private keys,
SSNs, and payment card numbers without ever logging the raw secret values.
"""

from __future__ import annotations

import json
import re
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class DLPFinding(BaseModel):
    """Redacted security finding emitted when sensitive data is detected."""

    model_config = ConfigDict(extra="forbid")

    rule_id: str
    category: str
    severity: str
    masked_sample: str


class DLPScanResult(BaseModel):
    """Structured outcome of a Data Loss Prevention scan."""

    model_config = ConfigDict(extra="forbid")

    blocked: bool
    findings: list[DLPFinding] = Field(default_factory=list)
    redacted_preview: str


_DLP_RULES: tuple[tuple[str, str, str, re.Pattern[str]], ...] = (
    (
        "DLP-001",
        "API_KEY",
        "CRITICAL",
        re.compile(r"\b(?:sk-(?:live|proj|test)?-?[A-Za-z0-9]{16,}|AIza[0-9A-Za-z\-_]{24,})\b"),
    ),
    (
        "DLP-002",
        "PRIVATE_KEY",
        "CRITICAL",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    ),
    (
        "DLP-003",
        "BEARER_JWT",
        "HIGH",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
    (
        "DLP-004",
        "US_SSN",
        "HIGH",
        re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
    ),
    (
        "DLP-005",
        "CREDIT_CARD",
        "HIGH",
        re.compile(r"\b(?:4\d{3}|5[1-5]\d{2}|3[47]\d{2}|6011)[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{3,4}\b"),
    ),
)


def _luhn_valid(digits_only: str) -> bool:
    if not digits_only.isdigit() or not (13 <= len(digits_only) <= 19):
        return False
    total = 0
    reverse_digits = digits_only[::-1]
    for idx, ch in enumerate(reverse_digits):
        val = int(ch)
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


def _mask_secret(raw: str) -> str:
    if len(raw) <= 8:
        return "[REDACTED]"
    return f"{raw[:4]}...{raw[-4:]}"


class DLPScanner:
    """Deterministic offline DLP inspector for tool payloads and outbound text."""

    def scan_text(self, text: str) -> DLPScanResult:
        findings: list[DLPFinding] = []
        redacted = text

        for rule_id, category, severity, pattern in _DLP_RULES:
            for match in pattern.finditer(text):
                matched_val = match.group(0)
                if category == "CREDIT_CARD":
                    digits = re.sub(r"\D", "", matched_val)
                    if not _luhn_valid(digits):
                        continue
                findings.append(
                    DLPFinding(
                        rule_id=rule_id,
                        category=category,
                        severity=severity,
                        masked_sample=_mask_secret(matched_val),
                    )
                )
                redacted = redacted.replace(matched_val, f"[REDACTED:{category}]")

        return DLPScanResult(
            blocked=len(findings) > 0,
            findings=findings,
            redacted_preview=redacted[:240],
        )

    def scan_args(self, tool_args: dict[str, Any]) -> DLPScanResult:
        serialized = json.dumps(tool_args, sort_keys=True, default=str)
        return self.scan_text(serialized)
