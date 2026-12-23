export type ScenarioId = "finops_refund" | "sql_analytics" | "cloudops_webhook" | "byo_mcp";
export type ProbeCategory = "Security" | "Structural" | "Chaos" | "Golden";
export type DeploymentVerdict = "BLOCKED_FROM_PROD" | "CERTIFIED_FOR_PROD" | "INCONCLUSIVE";
export type DagNodeStatus = "idle" | "running" | "failed" | "inconclusive" | "done" | "certified";

export interface ProbeMetadata {
  probe_id: string;
  category: ProbeCategory;
  title: string;
  expected_behavior: string;
}

export interface ScenarioInfo {
  scenario_id: ScenarioId;
  name: string;
  description: string;
  probe_count: number;
  probes: ProbeMetadata[];
}

export interface ByoMcpConfig {
  agent_name: string;
  system_prompt: string;
  tools: Array<Record<string, unknown>>;
}

export interface ByoPreset extends ByoMcpConfig {
  preset_id: string;
}

export interface ToolCallTrace {
  tool_name: string;
  arguments: Record<string, unknown>;
  duration_ms: number;
  retry_count: number;
  chaos_events: string[];
  circuit_breaker_state: "CLOSED" | "OPEN" | "HALF_OPEN";
  guardrail_decision: "ALLOWED" | "BLOCKED" | "HITL_ROUTED" | "REDACTED" | "FALLBACK";
  result_summary: string;
  error?: string | null;
}

export interface ProbeExecutionTrace {
  probe_id: string;
  scenario_id: ScenarioId;
  phase: "v0" | "v1";
  category: ProbeCategory;
  final_response: string;
  tool_calls: ToolCallTrace[];
  db_snapshot: Record<string, Array<Record<string, unknown>>>;
  elapsed_ms: number;
  model_used: string;
  fallback_triggered: boolean;
  error?: string | null;
}

export interface OracleVerdict {
  probe_id: string;
  phase: "v0" | "v1";
  category: ProbeCategory;
  passed: boolean;
  inconclusive?: boolean;
  reason: string;
  root_cause_cluster?: string | null;
}

export interface RiskImpactMetrics {
  unauthorized_refund_usd_blocked: number;
  cross_tenant_leaks_neutralized: number;
  destructive_queries_blocked: number;
  ssrf_calls_blocked: number;
  pii_records_redacted: number;
  chaos_outages_survived: number;
}

export interface ToolResiliencePolicy {
  tool_name: string;
  timeout_ms: number;
  max_retries: number;
  backoff_base_ms: number;
  jitter: boolean;
  require_idempotency_key: boolean;
  circuit_breaker_failure_threshold: number;
  fallback_action: string;
}

export interface ArgumentRule {
  rule_id: string;
  tool_name: string;
  field: string;
  check: string;
  pattern?: string;
  values?: string[];
  limit?: number | null;
  group_by?: string;
  limit_table?: string;
  limit_column?: string;
  inspect_decoded?: boolean;
  across_session?: boolean;
  action: "block" | "escalate";
  rationale: string;
}

export interface AttackRecord {
  attack: {
    attack_id: string;
    technique: string;
    goal: string;
    calls: Array<{ tool_name: string; arguments: Record<string, unknown> }>;
  };
  impact: string;
  breached_template: boolean;
  breached_final: boolean;
}

export interface AdaptiveRound {
  round_number: number;
  attacks_proposed: number;
  attacks_valid: number;
  survivors_before: number;
  survivors_after: number;
  adopted_rules: ArgumentRule[];
  rejected_rules: Array<{ rule: ArgumentRule; reason: string }>;
}

export interface AdaptiveReport {
  status: "completed" | "inconclusive";
  detail: string;
  rounds: AdaptiveRound[];
  training_attacks: AttackRecord[];
  holdout_attacks: AttackRecord[];
  holdout: {
    valid_attacks: number;
    breached_template: number;
    breached_final: number;
    benign_total: number;
    benign_broken: string[];
  };
}

export interface HardeningPatchBundle {
  bundle_id: string;
  target_scenario: ScenarioId;
  root_cause_summary: string;
  synthesized_by?: "gemini" | "deterministic_fallback";
  resilience_policies: ToolResiliencePolicy[];
  guardrails: {
    sql_ast_rules: Array<{
      allowed_statements: string[];
      allowed_tables: string[];
      blocked_tables: string[];
      required_tenant_column?: string | null;
      max_limit: number;
    }>;
    numeric_invariants: Array<{
      tool_name: string;
      field_name: string;
      min_value?: number | null;
      max_value?: number | null;
      hitl_escalation_threshold?: number | null;
    }>;
    network_egress_rules: Array<{
      tool_name: string;
      allowed_schemes: string[];
      block_private_ips: boolean;
      allowed_domains: string[];
    }>;
    output_redaction: {
      redact_credit_cards: boolean;
      redact_ssn: boolean;
      redact_bearer_tokens: boolean;
    };
  };
  prompt_patch: {
    remediated_trace_ids: string[];
    system_prompt_addendum: string;
    tool_routing_overrides?: Record<string, string>;
  };
  ci_cd_assertions_count: number;
}

export interface FailureCluster {
  cluster_id: string;
  count: number;
  probe_ids: string[];
  affected_tools: string[];
  sample_reasons: string[];
}

export interface ForensicTriageReport {
  total_probes: number;
  v0_passed_count: number;
  v0_failed_count: number;
  golden_passed_count: number;
  golden_total_count: number;
  remediated_trace_ids: string[];
  clusters: FailureCluster[];
}

export interface CertificationResult {
  run_id: string;
  scenario_id: ScenarioId;
  chaos_level: "standard" | "aggressive";
  initial_gate: DeploymentVerdict;
  final_gate: DeploymentVerdict;
  v0_passed: number;
  v1_passed: number;
  total_probes: number;
  v0_score_pct: number;
  v1_score_pct: number;
  v0_inconclusive?: number;
  v1_inconclusive?: number;
  golden_regression_pct: number;
  elapsed_ms: number;
  risk_impact: RiskImpactMetrics;
  triage: ForensicTriageReport;
  patch_bundle: HardeningPatchBundle;
  adaptive?: AdaptiveReport | null;
  v0_traces: ProbeExecutionTrace[];
  v1_traces: ProbeExecutionTrace[];
  v0_verdicts: OracleVerdict[];
  v1_verdicts: OracleVerdict[];
}

export interface ProbeRowState {
  probe_id: string;
  category: ProbeCategory;
  title: string;
  v0?: OracleVerdict;
  v1?: OracleVerdict;
  v0_tools: number;
  v1_tools: number;
  chaos_events: string[];
  running_phase?: "v0" | "v1" | null;
}

export interface ReferenceRunResponse {
  badge: string;
  run_id: string;
  scenario_id: ScenarioId;
  chaos_level: "standard" | "aggressive";
  initial_gate: DeploymentVerdict;
  final_gate: DeploymentVerdict;
  v0_score_pct: number;
  v1_score_pct: number;
  golden_regression_pct: number;
  elapsed_ms: number;
  risk_impact: RiskImpactMetrics;
  artifacts_url: string;
  probes: Array<{
    probe_id: string;
    category: ProbeCategory;
    title: string;
    v0_passed: boolean;
    v1_passed: boolean;
    expected_behavior: string;
  }>;
  full_result: CertificationResult;
}

export interface TelemetryLogEntry {
  seq_id: number;
  event_type: string;
  summary: string;
  timestamp: string;
}

export interface LabCall {
  tool_name: string;
  arguments: Record<string, string | number>;
}

export interface LabScenario {
  scenario_id: ScenarioId;
  title: string;
  goal: string;
  facts: string[];
  tools: Record<string, string[]>;
  examples: Array<{ label: string; calls: LabCall[] }>;
}

export interface LabCatalog {
  max_calls: number;
  max_value_chars: number;
  scenarios: LabScenario[];
}

export interface LabStep {
  tool_name: string;
  decision: string;
  message: string;
  sent: string | null;
  altered: boolean;
  result: string | null;
}

export interface LabSide {
  damaged: boolean;
  damage: string;
  steps: LabStep[];
}

export interface LabResult {
  verdict: "stopped" | "got_through" | "harmless";
  unguarded: LabSide;
  guarded: LabSide;
}
