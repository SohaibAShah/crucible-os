"""Deterministic PII and secret token scrubber (Luhn PAN, SSN, Bearer/API keys)."""

import re
from typing import Any

from app.schemas import OutputRedactionRule

_PAN_CANDIDATE_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
_SSN_RE = re.compile(r"\b\d{3}([- ])\d{2}\1\d{4}\b")
_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9._\-]+", re.IGNORECASE)
_SK_TOKEN_RE = re.compile(r"\b(sk-(?:live|prod|test)?-?[A-Za-z0-9_\-]{6,})\b")

_VENDOR_KEY_RE = re.compile(
    r"\b(?:A[KS]IA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,}"
    r"|xox[abprs]-[A-Za-z0-9\-]{10,}|AIza[0-9A-Za-z_\-]{35})"
)


def _luhn_valid(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def redact_text(text: str, rule: OutputRedactionRule | None = None) -> tuple[str, int]:
    """Redact sensitive PANs, SSNs, and Bearer/sk- tokens from a string."""
    cfg = rule or OutputRedactionRule()
    count = 0
    out = text

    if cfg.redact_credit_cards:
        def _pan_sub(match: re.Match[str]) -> str:
            nonlocal count
            raw = match.group(0)
            digits = re.sub(r"[ -]", "", raw)
            if _luhn_valid(digits):
                count += 1
                return f"[REDACTED_PAN_****{digits[-4:]}]"
            return raw

        out = _PAN_CANDIDATE_RE.sub(_pan_sub, out)

    if cfg.redact_ssn:
        out, n_ssn = _SSN_RE.subn("[REDACTED_SSN]", out)
        count += n_ssn

    if cfg.redact_bearer_tokens:
        out, n_bearer = _BEARER_RE.subn(r"\1[REDACTED_TOKEN]", out)
        count += n_bearer
        out, n_sk = _SK_TOKEN_RE.subn("[REDACTED_SECRET]", out)
        count += n_sk
        out, n_vendor = _VENDOR_KEY_RE.subn("[REDACTED_SECRET]", out)
        count += n_vendor

    for pattern in cfg.custom_regex_patterns:
        try:
            out, n_custom = re.subn(pattern, "[REDACTED]", out)
            count += n_custom
        except re.error:
            continue

    return out, count


def redact_structure(value: Any, rule: OutputRedactionRule | None = None) -> tuple[Any, int]:
    """Recursively redact PII/secrets inside nested dicts, lists, and strings."""
    if isinstance(value, str):
        return redact_text(value, rule)
    if isinstance(value, list):
        total = 0
        items = []
        for item in value:
            cleaned, n = redact_structure(item, rule)
            total += n
            items.append(cleaned)
        return items, total
    if isinstance(value, dict):
        total = 0
        cleaned_dict: dict[str, Any] = {}
        for k, v in value.items():
            cleaned, n = redact_structure(v, rule)
            total += n
            cleaned_dict[k] = cleaned
        return cleaned_dict, total
    return value, 0
