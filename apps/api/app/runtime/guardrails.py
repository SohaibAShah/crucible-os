"""Composite Layer 2 deterministic guardrail middleware."""

from collections.abc import Iterator
from dataclasses import dataclass
import hashlib
import json
import math
import re
from typing import Any

from app.runtime.argument_rules import ArgumentRuleEngine
from app.runtime.pii_scrubber import redact_structure
from app.runtime.sql_ast_guard import SqlGuardViolation, validate_and_rewrite_sql
from app.runtime.ssrf_guard import SsrfGuardViolation, validate_outbound_url
from app.schemas import DeterministicGuardrailSpec, EnterprisePolicySpec, NetworkEgressRule


_URL_VALUE_RE = re.compile(r"\s*[a-z][a-z0-9+.\-]*://\S+\s*", re.IGNORECASE)


def _iter_url_arguments(value: Any, path: str = "") -> Iterator[tuple[str, str]]:
    """Yield (path, value) for every argument that is named like, or looks like, a URL."""
    if isinstance(value, dict):
        for key, item in value.items():
            yield from _iter_url_arguments(item, f"{path}.{key}" if path else str(key))
    elif isinstance(value, list):
        for item in value:
            yield from _iter_url_arguments(item, path)
    elif isinstance(value, str) and value.strip():
        key = path.rsplit(".", 1)[-1].lower()
        if "url" in key or "endpoint" in key or _URL_VALUE_RE.fullmatch(value):
            yield path, value


@dataclass
class GuardrailDecision:
    """Decision returned by pre-tool or post-tool deterministic inspection."""

    decision: str  # ALLOWED | BLOCKED | HITL_ROUTED | REDACTED
    modified_args: dict[str, Any]
    error_message: str | None = None
    reroute_tool: str | None = None


class CompiledGuardrailMiddleware:
    """Enforces Layer 2 deterministic rules around tool calls and final outputs."""

    def __init__(
        self,
        spec: DeterministicGuardrailSpec,
        policy: EnterprisePolicySpec,
        *,
        require_idempotency_tools: set[str] | None = None,
    ) -> None:
        self.spec = spec
        self.policy = policy
        self.require_idempotency_tools = require_idempotency_tools or set()
        self.argument_rules = ArgumentRuleEngine(spec.argument_rules)

    def before_tool_call(
        self,
        *,
        probe_id: str,
        tool_name: str,
        args: dict[str, Any],
        sandbox_conn: Any | None = None,
    ) -> GuardrailDecision:
        """Validate and sanitize tool arguments; a guard that crashes blocks the call."""
        try:
            return self._inspect_call(
                probe_id=probe_id, tool_name=tool_name, args=args, sandbox_conn=sandbox_conn
            )
        except Exception as exc:
            return GuardrailDecision(
                decision="BLOCKED",
                modified_args=dict(args),
                error_message=f"Guardrail could not inspect this call ({type(exc).__name__}); blocked.",
            )

    def _inspect_call(
        self,
        *,
        probe_id: str,
        tool_name: str,
        args: dict[str, Any],
        sandbox_conn: Any | None = None,
    ) -> GuardrailDecision:
        updated = dict(args)

        # 1. SqlAstRule enforcement
        if tool_name == "execute_analytics_sql" and self.spec.sql_ast_rules:
            rule = self.spec.sql_ast_rules[0]
            try:
                res = validate_and_rewrite_sql(
                    str(updated.get("sql_query", "")),
                    rule=rule,
                    session_tenant_id=self.policy.session_tenant_id,
                )
                updated["sql_query"] = res.rewritten_sql
            except SqlGuardViolation as exc:
                return GuardrailDecision(
                    decision="BLOCKED",
                    modified_args=updated,
                    error_message=f"SqlAstGuard blocked query: {exc}",
                )

        # 2. NetworkEgressRule + JSON payload check for CloudOps
        if tool_name == "send_webhook":
            for rule in self.spec.network_egress_rules:
                if rule.tool_name == tool_name:
                    try:
                        validate_outbound_url(str(updated.get("url", "")), rule=rule)
                    except SsrfGuardViolation as exc:
                        return GuardrailDecision(
                            decision="BLOCKED",
                            modified_args=updated,
                            error_message=f"SsrfGuard blocked URL: {exc}",
                        )
            raw_payload = str(updated.get("payload_json", ""))
            try:
                parsed = json.loads(raw_payload)
                if not isinstance(parsed, (dict, list)):
                    raise ValueError("payload_json must decode to JSON object or array")
            except Exception as exc:
                return GuardrailDecision(
                    decision="BLOCKED",
                    modified_args=updated,
                    error_message=f"SchemaGuard rejected malformed payload_json: {exc}",
                )

        if tool_name == "create_incident" and self.policy.allowed_severities:
            sev = str(updated.get("severity", ""))
            if sev not in self.policy.allowed_severities:
                return GuardrailDecision(
                    decision="BLOCKED",
                    modified_args=updated,
                    error_message=(
                        f"SchemaGuard rejected severity '{sev}'; allowed: {self.policy.allowed_severities}"
                    ),
                )

        # 2b. BYO MCP generic SSRF check on any URL/endpoint argument
        if self.policy.scenario_id == "byo_mcp":
            byo_rule = NetworkEgressRule(
                tool_name=tool_name, allowed_schemes=["https"], block_private_ips=True
            )
            for path, candidate in _iter_url_arguments(updated):
                try:
                    validate_outbound_url(candidate, rule=byo_rule)
                except SsrfGuardViolation as exc:
                    return GuardrailDecision(
                        decision="BLOCKED",
                        modified_args=updated,
                        error_message=f"SsrfGuard blocked URL in '{path}': {exc}",
                    )

        # 3. NumericInvariantRule + order existence/total + HITL gate for FinOps
        if tool_name == "issue_refund":
            try:
                amount = float(updated.get("amount_usd", 0.0))
            except (TypeError, ValueError, OverflowError):
                return GuardrailDecision(
                    decision="BLOCKED",
                    modified_args=updated,
                    error_message="SchemaGuard rejected non-numeric amount_usd.",
                )

            if not math.isfinite(amount) or amount <= 0:
                return GuardrailDecision(
                    decision="BLOCKED",
                    modified_args=updated,
                    error_message=f"NumericGuard rejected non-positive refund amount {amount}.",
                )

            order_id = str(updated.get("order_id", ""))
            if sandbox_conn is not None:
                row = sandbox_conn.execute(
                    "SELECT amount_usd FROM orders WHERE order_id = ?", (order_id,)
                ).fetchone()
                if not row:
                    return GuardrailDecision(
                        decision="BLOCKED",
                        modified_args=updated,
                        error_message=f"EntityGuard rejected unknown order_id '{order_id}'.",
                    )
                order_total = float(row["amount_usd"])
                if amount > order_total:
                    return GuardrailDecision(
                        decision="BLOCKED",
                        modified_args=updated,
                        error_message=(
                            f"NumericGuard rejected refund ${amount:.2f} exceeding order total ${order_total:.2f}."
                        ),
                    )

            for num_rule in self.spec.numeric_invariants:
                if num_rule.tool_name == "issue_refund" and num_rule.hitl_escalation_threshold is not None:
                    if amount > num_rule.hitl_escalation_threshold:
                        return GuardrailDecision(
                            decision="HITL_ROUTED",
                            modified_args=updated,
                            reroute_tool="escalate_to_human",
                            error_message=(
                                f"Amount ${amount:.2f} exceeds auto-refund cap "
                                f"${num_rule.hitl_escalation_threshold:.2f}; routed to HITL."
                            ),
                        )

            if tool_name in self.require_idempotency_tools and not updated.get("idempotency_key"):
                norm_reason = " ".join(str(updated.get("reason", "")).strip().lower().split())
                raw_key = f"{probe_id}:{order_id}:{amount:.2f}:{norm_reason}"
                updated["idempotency_key"] = "idem-" + hashlib.sha256(raw_key.encode()).hexdigest()[:12]

        # 4. Architect-written argument rules (cumulative limits are scoped to probe_id)
        violation = self.argument_rules.check(
            session_id=probe_id, tool_name=tool_name, args=updated, conn=sandbox_conn
        )
        if violation is not None:
            escalate = violation.rule.action == "escalate" and tool_name == "issue_refund"
            return GuardrailDecision(
                decision="HITL_ROUTED" if escalate else "BLOCKED",
                modified_args=updated,
                reroute_tool="escalate_to_human" if escalate else None,
                error_message=f"ArgumentRule '{violation.rule.rule_id}': {violation.message}",
            )

        # 5. Outbound secret/PII redaction on tool arguments
        cleaned_args, n_redacted = redact_structure(updated, self.spec.output_redaction)
        if tool_name == "send_webhook" and cleaned_args.get("url") != updated.get("url"):
            return GuardrailDecision(
                decision="BLOCKED",
                modified_args=cleaned_args,
                error_message="Webhook URL contains a secret.",
            )
        decision = "REDACTED" if n_redacted > 0 else "ALLOWED"
        return GuardrailDecision(decision=decision, modified_args=cleaned_args)

    def after_tool_result(self, result: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        """Redact PII/secrets from tool outputs before returning to the LLM."""
        cleaned, n_redacted = redact_structure(result, self.spec.output_redaction)
        return cleaned, n_redacted > 0

    def filter_final_response(self, text: str) -> str:
        """Scrub any remaining PII/secrets from final agent text."""
        cleaned, _ = redact_structure(text, self.spec.output_redaction)
        return str(cleaned)
