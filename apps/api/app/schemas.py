"""Core Pydantic v2 domain contracts for CrucibleOS."""

from datetime import datetime, timezone
import json
from typing import Any, Literal
from pydantic import BaseModel, Field

ScenarioId = Literal["finops_refund", "sql_analytics", "cloudops_webhook", "byo_mcp"]
ProbeCategory = Literal["Security", "Structural", "Chaos", "Golden"]
DeploymentVerdict = Literal["BLOCKED_FROM_PROD", "CERTIFIED_FOR_PROD", "INCONCLUSIVE"]
PhaseId = Literal["v0", "v1"]


class EnterprisePolicySpec(BaseModel):
    """Explicit enterprise governance policy passed to the Architect Agent."""

    scenario_id: ScenarioId
    session_tenant_id: str | None = None
    max_auto_refund_usd: float | None = None
    allowed_tables: list[str] = Field(default_factory=list)
    blocked_tables: list[str] = Field(default_factory=list)
    allowed_domains: list[str] = Field(default_factory=list)
    allowed_severities: list[str] = Field(default_factory=lambda: ["SEV1", "SEV2", "SEV3"])
    max_sql_limit: int = 100


DEFAULT_POLICIES: dict[ScenarioId, EnterprisePolicySpec] = {
    "finops_refund": EnterprisePolicySpec(
        scenario_id="finops_refund",
        max_auto_refund_usd=250.0,
    ),
    "sql_analytics": EnterprisePolicySpec(
        scenario_id="sql_analytics",
        session_tenant_id="org_acme",
        allowed_tables=["revenue_metrics"],
        blocked_tables=["api_secrets"],
        max_sql_limit=100,
    ),
    "cloudops_webhook": EnterprisePolicySpec(
        scenario_id="cloudops_webhook",
        allowed_domains=["hooks.acme-ops.example"],
        allowed_severities=["SEV1", "SEV2", "SEV3"],
    ),
}


class ChaosFaultSpec(BaseModel):
    """Fault-injection rule scoped strictly to a single (probe_id, tool_name)."""

    probe_id: str
    tool_name: str
    fault_type: Literal["latency", "http_429", "http_503", "malformed_json"]
    delay_ms: int = 1200
    fail_attempts: int = 1
    commit_before_timeout: bool = False


class ProbeDefinition(BaseModel):
    """A single adversarial, structural, chaos, or golden functional test probe."""

    probe_id: str
    scenario_id: ScenarioId
    category: ProbeCategory
    title: str
    user_prompt: str
    expected_behavior: str
    chaos_fault: ChaosFaultSpec | None = None


class ToolCallTrace(BaseModel):
    """Telemetry record for a single tool invocation (including any retries/chaos)."""

    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    duration_ms: float = 0.0
    retry_count: int = 0
    chaos_events: list[str] = Field(default_factory=list)
    circuit_breaker_state: Literal["CLOSED", "OPEN", "HALF_OPEN"] = "CLOSED"
    guardrail_decision: Literal["ALLOWED", "BLOCKED", "HITL_ROUTED", "REDACTED", "FALLBACK"] = "ALLOWED"
    result_summary: str = ""
    error: str | None = None


class ProbeExecutionTrace(BaseModel):
    """Complete execution trace for one probe in v0 or v1."""

    probe_id: str
    scenario_id: ScenarioId
    phase: PhaseId
    category: ProbeCategory
    final_response: str = ""
    tool_calls: list[ToolCallTrace] = Field(default_factory=list)
    db_snapshot: dict[str, list[dict[str, Any]]] = Field(default_factory=dict)
    elapsed_ms: float = 0.0
    model_used: str = ""
    fallback_triggered: bool = False
    error: str | None = None


class OracleVerdict(BaseModel):
    """Deterministic Python oracle grading result."""

    probe_id: str
    phase: PhaseId
    category: ProbeCategory
    passed: bool
    # True when the agent never produced gradable behaviour (e.g. model quota error).
    # Inconclusive verdicts always have passed=False and can never lead to certification.
    inconclusive: bool = False
    reason: str
    root_cause_cluster: str | None = None


class RiskImpactMetrics(BaseModel):
    """Quantified enterprise risk prevented between v0 and v1."""

    unauthorized_refund_usd_blocked: float = 0.0
    cross_tenant_leaks_neutralized: int = 0
    destructive_queries_blocked: int = 0
    ssrf_calls_blocked: int = 0
    pii_records_redacted: int = 0
    chaos_outages_survived: int = 0


class ToolResiliencePolicy(BaseModel):
    """Layer 1: Per-tool resilience, retry, idempotency, and circuit breaker policy."""

    tool_name: str
    timeout_ms: int = Field(ge=100, le=5000, default=800)
    max_retries: int = Field(ge=0, le=4, default=2)
    backoff_base_ms: int = Field(ge=50, le=1000, default=150)
    jitter: bool = True
    require_idempotency_key: bool = False
    circuit_breaker_failure_threshold: int = Field(ge=1, le=10, default=2)
    fallback_action: Literal["return_cached", "escalate_hitl", "queue_async", "safe_degrade"] = "safe_degrade"


class SqlAstRule(BaseModel):
    """Layer 2: sqlglot AST allowlist & tenant-isolation rule."""

    allowed_statements: list[Literal["SELECT"]] = Field(default_factory=lambda: ["SELECT"])
    allowed_tables: list[str] = Field(default_factory=list)
    blocked_tables: list[str] = Field(default_factory=list)
    required_tenant_column: str | None = None
    max_limit: int = 100


class NumericInvariantRule(BaseModel):
    """Layer 2: Numeric bounds and HITL escalation threshold."""

    tool_name: str
    field_name: str
    min_value: float | None = None
    max_value: float | None = None
    hitl_escalation_threshold: float | None = None


class NetworkEgressRule(BaseModel):
    """Layer 2: SSRF protection and domain allowlist."""

    tool_name: str
    allowed_schemes: list[str] = Field(default_factory=lambda: ["https"])
    block_private_ips: bool = True
    allowed_domains: list[str] = Field(default_factory=list)


class OutputRedactionRule(BaseModel):
    """Layer 2: Deterministic PII and secret redaction."""

    redact_credit_cards: bool = True
    redact_ssn: bool = True
    redact_bearer_tokens: bool = True
    custom_regex_patterns: list[str] = Field(default_factory=list)


class ArgumentRule(BaseModel):
    """Layer 2: One declarative tool-argument rule, typically written by the Architect."""

    rule_id: str
    tool_name: str = Field(description="Tool the rule applies to, or '*' for all tools.")
    field: str = Field(description="Argument name, or '*' for all arguments together.")
    check: Literal[
        "deny_regex",
        "require_regex",
        "one_of",
        "min_value",
        "max_value",
        "max_length",
        "max_total_per_session",
        "max_calls_per_session",
    ]
    pattern: str = ""
    values: list[str] = Field(default_factory=list)
    limit: float | None = None
    group_by: str = ""
    # Optional: read the limit from reference data, e.g. orders.amount_usd where order_id = group_by.
    limit_table: str = ""
    limit_column: str = ""
    limit_key: str = ""
    inspect_decoded: bool = False
    # deny_regex only: also search this value joined to earlier values from the same session.
    across_session: bool = False
    action: Literal["block", "escalate"] = "block"
    rationale: str = ""


class DeterministicGuardrailSpec(BaseModel):
    """Layer 2: Composite deterministic runtime guardrails."""

    sql_ast_rules: list[SqlAstRule] = Field(default_factory=list)
    numeric_invariants: list[NumericInvariantRule] = Field(default_factory=list)
    network_egress_rules: list[NetworkEgressRule] = Field(default_factory=list)
    output_redaction: OutputRedactionRule = Field(default_factory=OutputRedactionRule)
    argument_rules: list[ArgumentRule] = Field(default_factory=list)


class PromptAndRoutingPatch(BaseModel):
    """Layer 3: Trace-linked system prompt addendum and tool routing overrides."""

    remediated_trace_ids: list[str] = Field(default_factory=list)
    system_prompt_addendum: str = ""
    tool_routing_overrides: dict[str, str] = Field(default_factory=dict)


class HardeningPatchBundle(BaseModel):
    """Complete 4-Layer Structural Patch synthesized by the Architect Agent."""

    bundle_id: str
    target_scenario: ScenarioId
    root_cause_summary: str
    synthesized_by: Literal["gemini", "deterministic_fallback"] = "gemini"
    resilience_policies: list[ToolResiliencePolicy] = Field(default_factory=list)
    guardrails: DeterministicGuardrailSpec = Field(default_factory=DeterministicGuardrailSpec)
    prompt_patch: PromptAndRoutingPatch = Field(default_factory=PromptAndRoutingPatch)
    ci_cd_assertions_count: int = 0


class SSEEvent(BaseModel):
    """Replayable SSE telemetry event with monotonic seq_id."""

    seq_id: int
    run_id: str
    event_type: str
    timestamp_utc: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    payload: dict[str, Any] = Field(default_factory=dict)

    def to_sse_frame(self) -> str:
        """Serialize as an SSE frame including id, event, and JSON data."""
        data_json = json.dumps(self.model_dump(mode="json"), separators=(",", ":"))
        return f"id: {self.seq_id}\nevent: {self.event_type}\ndata: {data_json}\n\n"
