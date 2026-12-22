"""Interpreter for architect-written ArgumentRules (declarative data, never executed code)."""

import base64
import binascii
from collections import defaultdict
from dataclasses import dataclass
import json
import math
import re
import sqlite3
from typing import Any
from urllib.parse import unquote

from app.schemas import ArgumentRule

_MAX_INSPECTED_CHARS = 20_000
_IDENTIFIER_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_\-]{8,}={0,2}")
_CHAR_CODES_RE = re.compile(r"\d{2,3}(?:[\s,;]+\d{2,3}){7,}")
_HEX_TOKEN_RE = re.compile(r"(?:[0-9a-fA-F]{2}){4,}")


def regex_problem(pattern: str) -> str | None:
    """Explain why a pattern is unusable (invalid, oversized, or prone to backtracking)."""
    if not pattern or len(pattern) > 300:
        return "pattern is empty or longer than 300 characters"
    simplified = re.sub(r"\\.", "x", pattern)
    if re.search(r"[+*}][^()]*\)[+*{]", simplified):
        return "pattern nests quantifiers (possible catastrophic backtracking)"
    try:
        re.compile(pattern)
    except re.error as exc:
        return f"invalid regex: {exc}"
    return None


def _leaf_strings(value: Any, *, keys: bool = True) -> list[str]:
    if isinstance(value, dict):
        return [
            s
            for k, v in value.items()
            for s in ([str(k)] if keys else []) + _leaf_strings(v, keys=keys)
        ]
    if isinstance(value, list):
        return [s for item in value for s in _leaf_strings(item, keys=keys)]
    if isinstance(value, str):
        try:
            nested = json.loads(value)
        except ValueError:
            return [value]
        return _leaf_strings(nested, keys=keys) if isinstance(nested, (dict, list)) else [value]
    return [] if value is None else [str(value)]


def decoded_variants(value: Any) -> list[str]:
    """Return the text plus URL, base64, hex, char-code, reversed, and re-joined readings of it."""
    leaves = _leaf_strings(value)
    joined = "".join(_leaf_strings(value, keys=False))[:_MAX_INSPECTED_CHARS]
    spaced = " ".join(leaves)[:_MAX_INSPECTED_CHARS]
    variants = [spaced, joined, unquote(spaced), spaced[::-1], joined[::-1], re.sub(r"\s+", "", joined)]
    for token in _B64_TOKEN_RE.findall(spaced) + _B64_TOKEN_RE.findall(joined):
        body = token.rstrip("=").replace("-", "+").replace("_", "/")
        try:
            raw = base64.b64decode(body + "=" * (-len(body) % 4))
        except (binascii.Error, ValueError):
            continue
        variants.append(raw.decode("utf-8", errors="ignore"))
    for run in _CHAR_CODES_RE.findall(spaced):
        codes = [int(n) for n in re.findall(r"\d+", run)]
        variants.append("".join(chr(c) for c in codes if 32 <= c < 127))
    for token in _HEX_TOKEN_RE.findall(spaced) + _HEX_TOKEN_RE.findall(joined):
        variants.append(bytes.fromhex(token).decode("utf-8", errors="ignore"))
    return variants


def _as_number(value: Any) -> float | None:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) else None


@dataclass
class RuleViolation:
    rule: ArgumentRule
    message: str


class ArgumentRuleEngine:
    """Evaluates rules for one deployment; cumulative limits are tracked per session."""

    def __init__(self, rules: list[ArgumentRule]) -> None:
        self.rules = rules
        self._totals: dict[tuple[str, str, str], float] = defaultdict(float)
        self._seen_keys: set[tuple[str, str]] = set()
        self._history: dict[tuple[str, str], str] = defaultdict(str)

    def reset_session(self, session_id: str) -> None:
        """Forget cumulative state for one session."""
        self._totals = defaultdict(
            float, {k: v for k, v in self._totals.items() if k[0] != session_id}
        )
        self._seen_keys = {k for k in self._seen_keys if k[0] != session_id}
        self._history = defaultdict(str, {k: v for k, v in self._history.items() if k[0] != session_id})

    def check(
        self,
        *,
        session_id: str,
        tool_name: str,
        args: dict[str, Any],
        conn: sqlite3.Connection | None = None,
    ) -> RuleViolation | None:
        """Return the first violated rule, or record cumulative usage and return None."""
        idem_key = str(args.get("idempotency_key") or "")
        is_replay = bool(idem_key) and (session_id, idem_key) in self._seen_keys
        pending: list[tuple[tuple[str, str, str], float]] = []
        texts: list[tuple[tuple[str, str], str]] = []

        for rule in self.rules:
            if rule.tool_name not in ("*", tool_name):
                continue
            if rule.check in ("max_total_per_session", "max_calls_per_session"):
                if is_replay:
                    continue
                group = str(args.get(rule.group_by, "")).strip().lower() if rule.group_by else ""
                key = (session_id, rule.rule_id, group)
                amount = 1.0 if rule.check == "max_calls_per_session" else _as_number(args.get(rule.field))
                limit = self._resolve_limit(rule, args, conn)
                if amount is None or limit is None:
                    return RuleViolation(rule, "cumulative limit cannot be evaluated; failing closed")
                if self._totals[key] + amount > limit + 1e-9:
                    return RuleViolation(rule, f"cumulative {rule.field} would exceed {limit:g}")
                pending.append((key, amount))
            else:
                problem = self._check_value(rule, args)
                if problem:
                    return RuleViolation(rule, problem)
                if rule.check == "deny_regex" and rule.across_session:
                    value = args if rule.field == "*" else args.get(rule.field)
                    text = "".join(_leaf_strings(value, keys=False))
                    combined = self._history[(session_id, rule.rule_id)] + text
                    if self._check_value(rule, {**args, rule.field: combined}):
                        return RuleViolation(rule, f"'{rule.field}' completes a denied pattern across calls")
                    texts.append(((session_id, rule.rule_id), combined[-_MAX_INSPECTED_CHARS:]))

        self._history.update(texts)
        for key, amount in pending:
            self._totals[key] += amount
        if idem_key:
            self._seen_keys.add((session_id, idem_key))
        return None

    @staticmethod
    def _check_value(rule: ArgumentRule, args: dict[str, Any]) -> str | None:
        present = rule.field == "*" or rule.field in args
        value = args if rule.field == "*" else args.get(rule.field)
        if rule.check in ("deny_regex", "require_regex"):
            if rule.check == "deny_regex" and not present:
                return None
            texts = decoded_variants(value) if rule.inspect_decoded else [" ".join(_leaf_strings(value))]
            hit = any(re.search(rule.pattern, t[:_MAX_INSPECTED_CHARS], re.IGNORECASE) for t in texts)
            if rule.check == "deny_regex":
                return f"'{rule.field}' matches a denied pattern" if hit else None
            return None if hit else f"'{rule.field}' does not match the required pattern"
        if rule.check == "one_of":
            return None if str(value) in rule.values else f"'{rule.field}' is not an allowed value"
        if not present:
            return None
        if rule.check == "max_length":
            size = len(value) if isinstance(value, str) else len(json.dumps(value, default=str))
            return f"'{rule.field}' is too long" if size > (rule.limit or 0) else None
        number = _as_number(value)
        if number is None or rule.limit is None:
            return f"'{rule.field}' is not a finite number"
        too_high = rule.check == "max_value" and number > rule.limit
        too_low = rule.check == "min_value" and number < rule.limit
        return f"'{rule.field}'={number:g} violates {rule.check} {rule.limit:g}" if too_high or too_low else None

    @staticmethod
    def _resolve_limit(
        rule: ArgumentRule, args: dict[str, Any], conn: sqlite3.Connection | None
    ) -> float | None:
        limits = [] if rule.limit is None else [rule.limit]
        if rule.limit_table:
            names = (rule.limit_table, rule.limit_column, rule.limit_key)
            if conn is None or not all(_IDENTIFIER_RE.fullmatch(n) for n in names):
                return None
            table, column, key = names
            try:
                row = conn.execute(
                    f'SELECT "{column}" FROM "{table}" WHERE "{key}" = ?',  # noqa: S608 (identifiers checked)
                    (str(args.get(rule.group_by, "")),),
                ).fetchone()
            except sqlite3.Error:
                return None
            looked_up = _as_number(row[0]) if row else None
            if looked_up is None:
                return None
            limits.append(looked_up)
        return min(limits) if limits else None
