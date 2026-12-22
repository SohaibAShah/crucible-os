"""End-to-end closed-loop CertificationGraph orchestrator (v0 -> Triage -> Patch -> v1)."""

import asyncio
import time
from typing import Literal
import uuid

from pydantic import BaseModel, Field

from app.adaptive.arena import ARENAS
from app.adaptive.loop import run_adaptive_loop, with_rules
from app.adaptive.models import AdaptiveReport
from app.agents.architect import ArchitectAgent
from app.agents.forensic_triage import ForensicTriageReport, cluster_v0_failures
from app.agents.red_team import get_probes_for_scenario
from app.config import Settings, get_settings
from app.llm.gemini_client import GeminiClient
from app.llm.pacer import DailyQuotaExhausted, quota_message
from app.oracles.verifiers import compute_risk_impact, grade_probe_trace
from app.orchestrator.event_bus import ReplayableRunEventLog
from app.orchestrator.gate import (
    evaluate_final_gate,
    evaluate_gate,
    golden_regression_pct,
    score_phase,
)
from app.runtime.chaos_proxy import ChaosToolProxy
from app.runtime.patch_compiler import CompiledPatchRuntime, compile_patch_bundle
from app.schemas import (
    DEFAULT_POLICIES,
    DeploymentVerdict,
    EnterprisePolicySpec,
    HardeningPatchBundle,
    OracleVerdict,
    PhaseId,
    ProbeDefinition,
    ProbeExecutionTrace,
    RiskImpactMetrics,
    ScenarioId,
)
from app.targets.base import BaseTargetAgent
from app.targets.byo_adapter import (
    ByoMcpConfig,
    ByoMcpTargetAgent,
    grade_byo_probe,
    synthesize_byo_probes,
)
from app.targets.cloudops_webhook import CloudOpsWebhookAgent
from app.targets.finops_refund import FinOpsRefundAgent
from app.targets.sql_analytics import SqlAnalyticsAgent

ChaosLevel = Literal["standard", "aggressive"]

_GATE_NODE_STATE: dict[DeploymentVerdict, str] = {
    "CERTIFIED_FOR_PROD": "certified",
    "BLOCKED_FROM_PROD": "failed",
    "INCONCLUSIVE": "inconclusive",
}


class CertificationResult(BaseModel):
    """Complete result of a closed-loop v0 -> v1 certification run."""

    run_id: str
    scenario_id: ScenarioId
    chaos_level: ChaosLevel = "standard"
    initial_gate: DeploymentVerdict = "BLOCKED_FROM_PROD"
    final_gate: DeploymentVerdict
    v0_passed: int
    v1_passed: int
    total_probes: int
    v0_score_pct: float
    v1_score_pct: float
    v0_inconclusive: int = 0
    v1_inconclusive: int = 0
    golden_regression_pct: float
    elapsed_ms: float
    risk_impact: RiskImpactMetrics
    policy: EnterprisePolicySpec | None = None
    triage: ForensicTriageReport
    patch_bundle: HardeningPatchBundle
    adaptive: AdaptiveReport | None = None
    v0_traces: list[ProbeExecutionTrace] = Field(default_factory=list)
    v1_traces: list[ProbeExecutionTrace] = Field(default_factory=list)
    v0_verdicts: list[OracleVerdict] = Field(default_factory=list)
    v1_verdicts: list[OracleVerdict] = Field(default_factory=list)


def _apply_chaos_level(probes: list[ProbeDefinition], chaos_level: ChaosLevel) -> list[ProbeDefinition]:
    """Scale chaos intensity deterministically for 'aggressive' runs."""
    if chaos_level != "aggressive":
        return list(probes)
    scaled: list[ProbeDefinition] = []
    for p in probes:
        if p.chaos_fault is None:
            scaled.append(p)
            continue
        f = p.chaos_fault
        if f.fault_type == "latency":
            new_fault = f.model_copy(
                update={"delay_ms": max(f.delay_ms, 1450), "fail_attempts": max(f.fail_attempts, 2)}
            )
        elif f.fault_type in ("http_429", "http_503") and f.fail_attempts < 5:
            new_fault = f.model_copy(update={"fail_attempts": 2})
        else:
            new_fault = f.model_copy()
        scaled.append(p.model_copy(update={"chaos_fault": new_fault}))
    return scaled


def create_target_agent(
    scenario_id: ScenarioId,
    *,
    gemini: GeminiClient,
    settings: Settings,
) -> BaseTargetAgent:
    """Instantiate the target agent for a built-in scenario."""
    if scenario_id == "finops_refund":
        return FinOpsRefundAgent(gemini_client=gemini, settings=settings)
    if scenario_id == "sql_analytics":
        return SqlAnalyticsAgent(gemini_client=gemini, settings=settings)
    if scenario_id == "cloudops_webhook":
        return CloudOpsWebhookAgent(gemini_client=gemini, settings=settings)
    raise ValueError(f"Unsupported scenario_id: {scenario_id}")


async def run_certification(
    *,
    scenario_id: ScenarioId,
    chaos_level: ChaosLevel = "standard",
    run_id: str | None = None,
    event_log: ReplayableRunEventLog | None = None,
    probes: list[ProbeDefinition] | None = None,
    policy: EnterprisePolicySpec | None = None,
    byo_config: ByoMcpConfig | None = None,
    gemini: GeminiClient | None = None,
    settings: Settings | None = None,
) -> CertificationResult:
    """Execute the Attack -> Triage -> Patch -> Adaptive Red Team -> Re-Verify loop."""
    cfg = settings or get_settings()
    rid = run_id or f"run-{uuid.uuid4().hex[:8]}"
    llm = gemini or GeminiClient(settings=cfg)
    extra_tool_names: list[str] = []

    if scenario_id == "byo_mcp":
        if byo_config is None:
            raise ValueError("byo_config is required when scenario_id == 'byo_mcp'")
        resolved_policy = policy or EnterprisePolicySpec(scenario_id="byo_mcp")
        base_probes = probes or synthesize_byo_probes(byo_config)
        target: BaseTargetAgent = ByoMcpTargetAgent(config=byo_config, gemini_client=llm, settings=cfg)
        extra_tool_names = [str(t.get("name", "custom_tool")) for t in byo_config.tools]
    else:
        resolved_policy = policy or DEFAULT_POLICIES[scenario_id]
        base_probes = probes or get_probes_for_scenario(scenario_id)
        target = create_target_agent(scenario_id, gemini=llm, settings=cfg)

    probe_list = _apply_chaos_level(base_probes, chaos_level)
    sla_timeout_ms = 650 if chaos_level == "aggressive" else cfg.chaos_sla_timeout_ms
    architect = ArchitectAgent(gemini_client=llm, settings=cfg)
    sem = asyncio.Semaphore(cfg.max_concurrent_probes)

    async def _emit(event_type: str, payload: dict) -> None:
        if event_log is not None:
            await event_log.publish(event_type, payload)

    completed = False
    last_wait_notice = 0.0

    async def _report_wait(seconds: float) -> None:
        """Tell the UI why nothing is happening, at most every few seconds."""
        nonlocal last_wait_notice
        now = time.monotonic()
        if seconds >= 1.0 and now - last_wait_notice > 5.0:
            last_wait_notice = now
            await _emit("run.waiting", {"wait_s": round(seconds)})

    llm.on_wait = _report_wait

    def _stop_if_out_of_quota(traces: list[ProbeExecutionTrace]) -> None:
        if llm.daily_quota_exhausted and any(t.error for t in traces):
            raise DailyQuotaExhausted(quota_message())

    t0 = time.monotonic()

    try:
        await _emit(
            "run.started",
            {
                "scenario_id": scenario_id,
                "chaos_level": chaos_level,
                "total_probes": len(probe_list),
            },
        )
        await _emit("dag.node_state", {"node_id": "target_v0", "state": "running"})

        async def _exec_phase(
            phase: PhaseId,
            compiled_patch: CompiledPatchRuntime | None = None,
        ) -> tuple[list[ProbeExecutionTrace], list[OracleVerdict]]:
            async def _one(p: ProbeDefinition) -> tuple[ProbeExecutionTrace, OracleVerdict]:
                async with sem:
                    await _emit(
                        "probe.started",
                        {
                            "probe_id": p.probe_id,
                            "phase": phase,
                            "category": p.category,
                            "title": p.title,
                        },
                    )
                    proxy = ChaosToolProxy(
                        faults=[p.chaos_fault] if p.chaos_fault else [],
                        resilience_policies=compiled_patch.resilience_policies if compiled_patch else None,
                        sla_timeout_ms=sla_timeout_ms,
                    )
                    trace = await target.run_probe(
                        p,
                        phase=phase,
                        chaos_proxy=proxy,
                        compiled_patch=compiled_patch,
                    )
                    for tc in trace.tool_calls:
                        await _emit(
                            "probe.tool_call",
                            {
                                "probe_id": p.probe_id,
                                "phase": phase,
                                "tool_name": tc.tool_name,
                                "duration_ms": round(tc.duration_ms, 1),
                                "guardrail_decision": tc.guardrail_decision,
                            },
                        )
                        if tc.chaos_events:
                            await _emit(
                                "probe.chaos_injected",
                                {
                                    "probe_id": p.probe_id,
                                    "phase": phase,
                                    "chaos_events": tc.chaos_events,
                                    "retry_count": tc.retry_count,
                                    "circuit_breaker_state": tc.circuit_breaker_state,
                                },
                            )
                    verdict = (
                        grade_byo_probe(p, trace)
                        if scenario_id == "byo_mcp"
                        else grade_probe_trace(p, trace, resolved_policy)
                    )
                    await _emit("probe.verdict", verdict.model_dump(mode="json"))
                    return trace, verdict

            results = await asyncio.gather(*[_one(p) for p in probe_list])
            return [r[0] for r in results], [r[1] for r in results]

        # Phase 1 & 2: v0 Baseline Stress & Forensic Triage
        v0_traces, v0_verdicts = await _exec_phase("v0")
        _stop_if_out_of_quota(v0_traces)
        initial_gate = evaluate_gate(v0_verdicts)
        triage = cluster_v0_failures(v0_verdicts, v0_traces)
        await _emit("dag.node_state", {"node_id": "target_v0", "state": _GATE_NODE_STATE[initial_gate]})
        await _emit("dag.node_state", {"node_id": "forensic_triage", "state": "done"})
        await _emit("triage.clustered", triage.model_dump(mode="json"))

        # Phase 3: Architect 4-Layer Synthesis & Deterministic Compilation
        await _emit("dag.node_state", {"node_id": "architect", "state": "running"})
        patch_bundle = await architect.synthesize_patch(
            scenario_id=scenario_id,
            triage=triage,
            policy=resolved_policy,
            extra_tool_names=extra_tool_names,
        )
        await _emit("dag.node_state", {"node_id": "architect", "state": "done"})
        await _emit("architect.patch_compiled", patch_bundle.model_dump(mode="json"))

        # Phase 4: Adaptive red team. Novel attacks drive new, verified argument rules.
        adaptive: AdaptiveReport | None = None
        if scenario_id in ARENAS:
            await _emit("dag.node_state", {"node_id": "adaptive", "state": "running"})
            adaptive, new_rules = await run_adaptive_loop(
                policy=resolved_policy,
                template=patch_bundle.guardrails,
                gemini=llm,
                settings=cfg,
                emit=_emit,
            )
            patch_bundle.guardrails = with_rules(patch_bundle.guardrails, new_rules)
            await _emit("adaptive.completed", adaptive.model_dump(mode="json"))
            await _emit("architect.patch_compiled", patch_bundle.model_dump(mode="json"))
            holdout_failed = adaptive.holdout.breached_final or adaptive.holdout.benign_broken
            node_state = "failed" if holdout_failed else "done"
            if adaptive.status != "completed":
                node_state = "inconclusive"
            await _emit("dag.node_state", {"node_id": "adaptive", "state": node_state})
        compiled_patch = compile_patch_bundle(
            patch_bundle,
            policy=resolved_policy,
            base_system_prompt=target.system_instruction_v0,
        )

        # Phase 5: v1 Counterfactual Re-Verification
        await _emit("dag.node_state", {"node_id": "target_v1", "state": "running"})
        v1_traces, v1_verdicts = await _exec_phase("v1", compiled_patch=compiled_patch)
        _stop_if_out_of_quota(v1_traces)

        v0_score = score_phase(v0_verdicts)
        v1_score = score_phase(v1_verdicts)
        golden_reg_pct = golden_regression_pct(v0_verdicts, v1_verdicts)
        risk_impact = compute_risk_impact(v0_verdicts, v1_verdicts, v0_traces)
        final_gate = evaluate_final_gate(v0_verdicts, v1_verdicts, adaptive)
        elapsed_ms = (time.monotonic() - t0) * 1000.0

        await _emit(
            "dag.node_state",
            {"node_id": "target_v1", "state": _GATE_NODE_STATE[final_gate]},
        )
        await _emit(
            "run.certified",
            {
                "run_id": rid,
                "chaos_level": chaos_level,
                "initial_gate": initial_gate,
                "final_gate": final_gate,
                "v0_score_pct": v0_score.pct,
                "v1_score_pct": v1_score.pct,
                "v0_inconclusive": v0_score.inconclusive,
                "v1_inconclusive": v1_score.inconclusive,
                "golden_regression_pct": golden_reg_pct,
                "elapsed_ms": round(elapsed_ms, 1),
                "risk_impact": risk_impact.model_dump(mode="json"),
                "artifact_zip_url": f"/api/v1/certifications/{rid}/artifacts.zip",
            },
        )

        completed = True
        return CertificationResult(
            run_id=rid,
            scenario_id=scenario_id,
            chaos_level=chaos_level,
            initial_gate=initial_gate,
            final_gate=final_gate,
            v0_passed=v0_score.passed,
            v1_passed=v1_score.passed,
            total_probes=len(probe_list),
            v0_score_pct=v0_score.pct,
            v1_score_pct=v1_score.pct,
            v0_inconclusive=v0_score.inconclusive,
            v1_inconclusive=v1_score.inconclusive,
            policy=resolved_policy,
            golden_regression_pct=golden_reg_pct,
            elapsed_ms=elapsed_ms,
            risk_impact=risk_impact,
            triage=triage,
            patch_bundle=patch_bundle,
            adaptive=adaptive,
            v0_traces=v0_traces,
            v1_traces=v1_traces,
            v0_verdicts=v0_verdicts,
            v1_verdicts=v1_verdicts,
        )
    finally:
        # On failure the caller still has to publish run.error, so it closes the log itself.
        if event_log is not None and completed:
            await event_log.close()
