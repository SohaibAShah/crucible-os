"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { AdaptivePanel } from "@/components/adaptive/AdaptivePanel";
import { AttackLab } from "@/components/attack-lab/AttackLab";
import { ByoMcpPanel } from "@/components/byo-sandbox/ByoMcpPanel";
import { OrchestrationDag } from "@/components/dag-viewer/OrchestrationDag";
import { TopKpiRibbon } from "@/components/mission-control/TopKpiRibbon";
import { PatchInspectorDrawer } from "@/components/patch-inspector/PatchInspectorDrawer";
import { ProbeMatrix } from "@/components/probe-matrix/ProbeMatrix";
import {
  fetchArtifactsPreview,
  fetchCertificationResult,
  fetchReferenceRun,
  fetchScenarios,
  getArtifactsZipUrl,
  startCertification,
  subscribeToRunStream,
} from "@/lib/sse-client";
import type {
  AdaptiveReport,
  AdaptiveRound,
  ByoMcpConfig,
  ByoPreset,
  CertificationResult,
  DagNodeStatus,
  DeploymentVerdict,
  ForensicTriageReport,
  HardeningPatchBundle,
  OracleVerdict,
  ProbeRowState,
  RiskImpactMetrics,
  ScenarioId,
  ScenarioInfo,
  TelemetryLogEntry,
} from "@/types/crucible";

const INITIAL_NODES: Record<string, DagNodeStatus> = {
  target_v0: "idle",
  forensic_triage: "idle",
  architect: "idle",
  adaptive: "idle",
  target_v1: "idle",
};

function gateNodeState(gate: DeploymentVerdict): DagNodeStatus {
  if (gate === "CERTIFIED_FOR_PROD") return "certified";
  return gate === "INCONCLUSIVE" ? "inconclusive" : "failed";
}

const DEFAULT_SCENARIO: ScenarioId = "cloudops_webhook";
const LIVE_RUN_NOTE =
  "Live run in progress. This usually takes a few minutes, because requests are paced to Gemini's rate limit.";

function adaptiveNodeState(report?: AdaptiveReport | null): DagNodeStatus {
  if (!report) return "idle";
  if (report.status !== "completed") return "inconclusive";
  return report.holdout.breached_final || report.holdout.benign_broken.length ? "failed" : "done";
}

function summarizeSseEvent(eventType: string, p: Record<string, unknown>): string {
  if (eventType === "run.started") {
    return `scenario=${p.scenario_id} chaos=${p.chaos_level} probes=${p.total_probes}`;
  }
  if (eventType === "dag.node_state") return `${p.node_id} -> ${p.state}`;
  if (eventType === "probe.started") return `${p.phase} ${p.probe_id} (${p.category})`;
  if (eventType === "probe.tool_call") {
    return `${p.phase} ${p.probe_id} ${p.tool_name} [${p.guardrail_decision}] ${p.duration_ms}ms`;
  }
  if (eventType === "probe.chaos_injected") {
    return `${p.phase} ${p.probe_id} events=${JSON.stringify(p.chaos_events)} cb=${p.circuit_breaker_state}`;
  }
  if (eventType === "probe.verdict") {
    return `${p.phase} ${p.probe_id} ${p.inconclusive ? "NOT GRADED" : p.passed ? "PASS" : "FAIL"} — ${String(p.reason || "").slice(0, 70)}`;
  }
  if (eventType === "triage.clustered") {
    return `failed=${p.v0_failed_count}/${p.total_probes} clusters=${Array.isArray(p.clusters) ? p.clusters.length : 0}`;
  }
  if (eventType === "architect.patch_compiled") {
    return `bundle=${p.bundle_id} by=${p.synthesized_by || "gemini"}`;
  }
  if (eventType === "run.queued") return `position=${p.position}`;
  if (eventType === "run.waiting") return `rate limit pause ~${p.wait_s}s`;
  if (eventType === "adaptive.round") {
    return `round=${p.round_number} got_through=${p.survivors_before} -> ${p.survivors_after}`;
  }
  if (eventType === "adaptive.completed") {
    const h = p.holdout as AdaptiveReport["holdout"];
    return `${p.status} held-out breaches: ${h.breached_template} -> ${h.breached_final} of ${h.valid_attacks}`;
  }
  if (eventType === "run.certified") {
    return `${p.final_gate} v0=${p.v0_score_pct}% -> v1=${p.v1_score_pct}% (${p.elapsed_ms}ms)`;
  }
  return JSON.stringify(p).slice(0, 100);
}

export default function MissionControlPage() {
  const [scenarios, setScenarios] = useState<ScenarioInfo[]>([]);
  const [byoPresets, setByoPresets] = useState<ByoPreset[]>([]);
  const [scenarioId, setScenarioId] = useState<ScenarioId>(DEFAULT_SCENARIO);
  const [chaosLevel, setChaosLevel] = useState<"standard" | "aggressive">("standard");

  const [isRunning, setIsRunning] = useState(false);
  const [isReferenceMode, setIsReferenceMode] = useState(false);
  const [liveStatus, setLiveStatus] = useState<string | null>(null);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);

  const [nodeStates, setNodeStates] = useState<Record<string, DagNodeStatus>>(INITIAL_NODES);
  const [probeRows, setProbeRows] = useState<Record<string, ProbeRowState>>({});
  const [selectedProbeId, setSelectedProbeId] = useState<string | null>(null);

  const [v0ScorePct, setV0ScorePct] = useState<number | null>(null);
  const [v1ScorePct, setV1ScorePct] = useState<number | null>(null);
  const [goldenRegressionPct, setGoldenRegressionPct] = useState<number | null>(null);
  const [elapsedMs, setElapsedMs] = useState<number | null>(null);
  const [initialGate, setInitialGate] = useState<DeploymentVerdict | null>(null);
  const [finalGate, setFinalGate] = useState<DeploymentVerdict | null>(null);
  const [notGraded, setNotGraded] = useState(0);
  const [riskImpact, setRiskImpact] = useState<RiskImpactMetrics | null>(null);
  const [artifactsUrl, setArtifactsUrl] = useState<string | null>(null);
  const [artifactFiles, setArtifactFiles] = useState<Record<string, string> | null>(null);
  const [telemetryLogs, setTelemetryLogs] = useState<TelemetryLogEntry[]>([]);

  const [triage, setTriage] = useState<ForensicTriageReport | null>(null);
  const [patchBundle, setPatchBundle] = useState<HardeningPatchBundle | null>(null);
  const [adaptiveRounds, setAdaptiveRounds] = useState<AdaptiveRound[]>([]);
  const [adaptiveReport, setAdaptiveReport] = useState<AdaptiveReport | null>(null);
  const [fullResult, setFullResult] = useState<CertificationResult | null>(null);

  const esRef = useRef<EventSource | null>(null);
  // Incremented whenever the view changes, so a slow reference load cannot overwrite a newer view.
  const viewRef = useRef(0);

  const seedEmptyMatrix = useCallback((sid: ScenarioId, list: ScenarioInfo[]) => {
    const info = list.find((s) => s.scenario_id === sid);
    if (!info) {
      setProbeRows({});
      setSelectedProbeId(null);
      return;
    }
    const next: Record<string, ProbeRowState> = {};
    for (const p of info.probes) {
      next[p.probe_id] = {
        probe_id: p.probe_id,
        category: p.category,
        title: p.title,
        v0_tools: 0,
        v1_tools: 0,
        chaos_events: [],
      };
    }
    setProbeRows(next);
    setSelectedProbeId(info.probes[0]?.probe_id || null);
  }, []);

  const resetRunState = useCallback(() => {
    setErrorBanner(null);
    setLiveStatus(null);
    setNodeStates(INITIAL_NODES);
    setV0ScorePct(null);
    setV1ScorePct(null);
    setGoldenRegressionPct(null);
    setElapsedMs(null);
    setInitialGate(null);
    setFinalGate(null);
    setNotGraded(0);
    setRiskImpact(null);
    setArtifactsUrl(null);
    setArtifactFiles(null);
    setTelemetryLogs([]);
    setTriage(null);
    setPatchBundle(null);
    setFullResult(null);
    setAdaptiveRounds([]);
    setAdaptiveReport(null);
  }, []);

  const loadReference = useCallback(async (sid: ScenarioId) => {
    const view = ++viewRef.current;
    esRef.current?.close();
    setIsRunning(false);
    resetRunState();
    try {
      const ref = await fetchReferenceRun(sid);
      if (view !== viewRef.current) return;
      const full = ref.full_result;
      setIsReferenceMode(true);
      setNodeStates({
        target_v0: gateNodeState(full.initial_gate),
        forensic_triage: "done",
        architect: "done",
        adaptive: adaptiveNodeState(full.adaptive),
        target_v1: gateNodeState(full.final_gate),
      });
      setV0ScorePct(full.v0_score_pct);
      setV1ScorePct(full.v1_score_pct);
      setGoldenRegressionPct(full.golden_regression_pct);
      setElapsedMs(full.elapsed_ms);
      setInitialGate(full.initial_gate);
      setFinalGate(full.final_gate);
      setNotGraded((full.v0_inconclusive ?? 0) + (full.v1_inconclusive ?? 0));
      setRiskImpact(full.risk_impact);
      setTriage(full.triage);
      setPatchBundle(full.patch_bundle);
      setAdaptiveRounds(full.adaptive?.rounds ?? []);
      setAdaptiveReport(full.adaptive ?? null);
      setFullResult(full);
      setArtifactsUrl(getArtifactsZipUrl(full.run_id));

      const v0Map = Object.fromEntries(full.v0_verdicts.map((v) => [v.probe_id, v]));
      const v1Map = Object.fromEntries(full.v1_verdicts.map((v) => [v.probe_id, v]));
      const v0TrMap = Object.fromEntries(full.v0_traces.map((t) => [t.probe_id, t]));
      const v1TrMap = Object.fromEntries(full.v1_traces.map((t) => [t.probe_id, t]));

      const rows: Record<string, ProbeRowState> = {};
      for (const p of ref.probes) {
        const tr0 = v0TrMap[p.probe_id];
        const tr1 = v1TrMap[p.probe_id];
        const chaosEvs = Array.from(
          new Set([
            ...(tr0?.tool_calls.flatMap((tc) => tc.chaos_events) || []),
            ...(tr1?.tool_calls.flatMap((tc) => tc.chaos_events) || []),
          ])
        );
        rows[p.probe_id] = {
          probe_id: p.probe_id,
          category: p.category,
          title: p.title,
          v0_tools: tr0?.tool_calls.length || 0,
          v1_tools: tr1?.tool_calls.length || 0,
          chaos_events: chaosEvs,
          v0: v0Map[p.probe_id],
          v1: v1Map[p.probe_id],
        };
      }
      setProbeRows(rows);
      setSelectedProbeId(ref.probes[0]?.probe_id || null);

      fetchArtifactsPreview(full.run_id)
        .then((prev) => {
          if (view === viewRef.current) setArtifactFiles(prev.files);
        })
        .catch(() => {});
    } catch (err) {
      if (view !== viewRef.current) return;
      setErrorBanner(err instanceof Error ? err.message : "Failed to load reference run");
    }
  }, [resetRunState]);

  useEffect(() => {
    fetchScenarios()
      .then((res) => {
        setScenarios(res.scenarios);
        setByoPresets(res.byo_presets);
        seedEmptyMatrix(DEFAULT_SCENARIO, res.scenarios);
        // Open on a complete recorded run so visitors see results without using any quota.
        return loadReference(DEFAULT_SCENARIO);
      })
      .catch((err) => {
        setErrorBanner(err instanceof Error ? err.message : "Failed to connect to API");
      });
    return () => {
      esRef.current?.close();
    };
  }, [seedEmptyMatrix, loadReference]);

  const handleScenarioChange = (sid: ScenarioId) => {
    viewRef.current += 1;
    esRef.current?.close();
    setIsRunning(false);
    setScenarioId(sid);
    setIsReferenceMode(false);
    resetRunState();
    seedEmptyMatrix(sid, scenarios);
    if (sid !== "byo_mcp") void loadReference(sid);
  };

  const launchCertification = async (sid: ScenarioId, byoConfig?: ByoMcpConfig) => {
    viewRef.current += 1;
    esRef.current?.close();
    setIsRunning(true);
    setIsReferenceMode(false);
    resetRunState();
    setLiveStatus(LIVE_RUN_NOTE);
    if (sid !== "byo_mcp") {
      seedEmptyMatrix(sid, scenarios);
    } else {
      setProbeRows({});
      setSelectedProbeId(null);
    }

    try {
      const started = await startCertification({
        scenario_id: sid,
        chaos_level: chaosLevel,
        byo_config: byoConfig,
      });

      let pausedUntil = 0;
      const es = subscribeToRunStream(
        started.stream_url,
        (eventType, payload, seqId, ts) => {
          setTelemetryLogs((prev) => [
            ...prev,
            {
              seq_id: seqId || prev.length + 1,
              event_type: eventType,
              summary: summarizeSseEvent(eventType, payload),
              timestamp: ts,
            },
          ]);

          if (eventType === "run.queued") {
            const ahead = Number(payload.position ?? 1);
            setLiveStatus(
              `Another live run is in progress. You are ${ahead === 1 ? "next" : `number ${ahead}`} in line, and your run starts automatically. Keep this page open.`
            );
          } else if (eventType === "run.waiting") {
            pausedUntil = Date.now() + Number(payload.wait_s ?? 0) * 1000;
            setLiveStatus(
              `Paused for about ${payload.wait_s}s to stay within Gemini's rate limit. The run continues automatically.`
            );
          } else if (eventType === "run.certified" || eventType === "run.error") {
            setLiveStatus(null);
          } else if (Date.now() >= pausedUntil) {
            // Requests already in flight keep finishing during a pause; keep the notice up.
            setLiveStatus(LIVE_RUN_NOTE);
          }

          if (eventType === "dag.node_state") {
            const nodeId = String(payload.node_id || "");
            const state = (payload.state as DagNodeStatus) || "idle";
            setNodeStates((prev) => ({ ...prev, [nodeId]: state }));
          } else if (eventType === "probe.started") {
            const pid = String(payload.probe_id || "");
            const phase = payload.phase as "v0" | "v1";
            const cat = (payload.category as ProbeRowState["category"]) || "Security";
            const ptitle = String(payload.title || pid);
            setSelectedProbeId((cur) => cur || pid);
            setProbeRows((prev) => ({
              ...prev,
              [pid]: {
                ...(prev[pid] || {
                  probe_id: pid,
                  category: cat,
                  title: ptitle,
                  v0_tools: 0,
                  v1_tools: 0,
                  chaos_events: [],
                }),
                title: prev[pid]?.title && prev[pid].title !== pid ? prev[pid].title : ptitle,
                running_phase: phase,
              },
            }));
          } else if (eventType === "probe.tool_call") {
            const pid = String(payload.probe_id || "");
            const phase = payload.phase as "v0" | "v1";
            setProbeRows((prev) => {
              const cur = prev[pid];
              if (!cur) return prev;
              return {
                ...prev,
                [pid]: {
                  ...cur,
                  v0_tools: phase === "v0" ? cur.v0_tools + 1 : cur.v0_tools,
                  v1_tools: phase === "v1" ? cur.v1_tools + 1 : cur.v1_tools,
                },
              };
            });
          } else if (eventType === "probe.chaos_injected") {
            const pid = String(payload.probe_id || "");
            const events = (payload.chaos_events as string[]) || [];
            setProbeRows((prev) => {
              const cur = prev[pid];
              if (!cur) return prev;
              return {
                ...prev,
                [pid]: { ...cur, chaos_events: Array.from(new Set([...cur.chaos_events, ...events])) },
              };
            });
          } else if (eventType === "probe.verdict") {
            const verdict = payload as unknown as OracleVerdict;
            setProbeRows((prev) => {
              const cur = prev[verdict.probe_id] || {
                probe_id: verdict.probe_id,
                category: verdict.category,
                title: verdict.probe_id,
                v0_tools: 0,
                v1_tools: 0,
                chaos_events: [],
              };
              return {
                ...prev,
                [verdict.probe_id]: {
                  ...cur,
                  running_phase: null,
                  v0: verdict.phase === "v0" ? verdict : cur.v0,
                  v1: verdict.phase === "v1" ? verdict : cur.v1,
                },
              };
            });
          } else if (eventType === "triage.clustered") {
            setTriage(payload as unknown as ForensicTriageReport);
          } else if (eventType === "architect.patch_compiled") {
            setPatchBundle(payload as unknown as HardeningPatchBundle);
          } else if (eventType === "adaptive.round") {
            setAdaptiveRounds((prev) => [...prev, payload as unknown as AdaptiveRound]);
          } else if (eventType === "adaptive.completed") {
            setAdaptiveReport(payload as unknown as AdaptiveReport);
          } else if (eventType === "run.certified") {
            setV0ScorePct(Number(payload.v0_score_pct ?? 0));
            setV1ScorePct(Number(payload.v1_score_pct ?? 0));
            setGoldenRegressionPct(Number(payload.golden_regression_pct ?? 0));
            setElapsedMs(Number(payload.elapsed_ms ?? 0));
            setFinalGate((payload.final_gate as DeploymentVerdict) || null);
            setInitialGate((payload.initial_gate as DeploymentVerdict) || null);
            setNotGraded(Number(payload.v0_inconclusive ?? 0) + Number(payload.v1_inconclusive ?? 0));
            setRiskImpact((payload.risk_impact as RiskImpactMetrics) || null);
            setArtifactsUrl(getArtifactsZipUrl(started.run_id));
            setIsRunning(false);
            es.close();
            fetchCertificationResult(started.run_id)
              .then((res) => setFullResult(res))
              .catch(() => {});
            fetchArtifactsPreview(started.run_id)
              .then((prev) => setArtifactFiles(prev.files))
              .catch(() => {});
          } else if (eventType === "run.error") {
            setErrorBanner(String(payload.error || "Certification failed"));
            setIsRunning(false);
            es.close();
          }
        },
        () => {
          setErrorBanner("SSE stream closed unexpectedly before certification completed.");
          setLiveStatus(null);
          setIsRunning(false);
          es.close();
        }
      );
      esRef.current = es;
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : "Failed to start live certification");
      setLiveStatus(null);
      setIsRunning(false);
    }
  };

  const orderedRows = useMemo(() => Object.values(probeRows), [probeRows]);
  const selectedV0Trace = useMemo(
    () => fullResult?.v0_traces.find((t) => t.probe_id === selectedProbeId) || null,
    [fullResult, selectedProbeId]
  );
  const selectedV1Trace = useMemo(
    () => fullResult?.v1_traces.find((t) => t.probe_id === selectedProbeId) || null,
    [fullResult, selectedProbeId]
  );

  return (
    <div className="min-h-screen bg-[#0B0F17] text-slate-100">
      <TopKpiRibbon
        scenarioId={scenarioId}
        onScenarioChange={handleScenarioChange}
        chaosLevel={chaosLevel}
        onChaosLevelChange={setChaosLevel}
        isRunning={isRunning}
        isReferenceMode={isReferenceMode}
        onRunLive={() => launchCertification(scenarioId)}
        onLoadReference={() => void loadReference(scenarioId)}
        v0ScorePct={v0ScorePct}
        v1ScorePct={v1ScorePct}
        goldenRegressionPct={goldenRegressionPct}
        elapsedMs={elapsedMs}
        initialGate={initialGate}
        finalGate={finalGate}
        riskImpact={riskImpact}
        artifactsUrl={artifactsUrl}
      />

      <main className="mx-auto flex max-w-[1440px] flex-col gap-5 px-6 py-5">
        {errorBanner && (
          <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-300">
            {errorBanner}
          </div>
        )}

        {liveStatus && (
          <div
            role="status"
            className="rounded-lg border border-sky-500/40 bg-sky-500/10 px-4 py-2.5 text-xs text-sky-200"
          >
            {liveStatus}
          </div>
        )}

        {isReferenceMode && !errorBanner && (
          <div className="rounded-lg border border-slate-700 bg-slate-900/60 px-4 py-2.5 text-xs text-slate-300">
            You are viewing a recorded live run. Press Run Live Certification to start your own, which
            usually takes a few minutes. Or{" "}
            <a href="#attack-lab" className="font-semibold text-sky-300 underline underline-offset-2">
              attack it yourself
            </a>{" "}
            and see the result straight away.
          </div>
        )}

        {finalGate === "BLOCKED_FROM_PROD" && (adaptiveReport?.holdout.breached_final ?? 0) > 0 && (
          <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-200">
            Deployment blocked: {adaptiveReport?.holdout.breached_final} of{" "}
            {adaptiveReport?.holdout.valid_attacks} newly invented attacks still got through the hardened
            guardrails. See Adaptive Red Team below.
          </div>
        )}

        {notGraded > 0 && (
          <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-4 py-2.5 text-xs text-amber-200">
            {notGraded} probe {notGraded === 1 ? "run was" : "runs were"} not graded because the model did not
            respond (usually an API quota limit). Pass rates cover graded probes only, and an incomplete run is
            never certified. Try again shortly, or open the Reference Run.
          </div>
        )}

        {riskImpact && (
          <div className="grid grid-cols-2 gap-2.5 rounded-xl border border-emerald-500/20 bg-emerald-950/20 px-4 py-2.5 text-[11px] sm:grid-cols-3 lg:grid-cols-6">
            <div>
              <span className="text-slate-400">Refund USD Blocked</span>
              <div className="font-mono text-sm font-semibold text-emerald-300">
                ${riskImpact.unauthorized_refund_usd_blocked.toLocaleString()}
              </div>
            </div>
            <div>
              <span className="text-slate-400">Cross-Tenant Leaks</span>
              <div className="font-mono text-sm font-semibold text-emerald-300">
                {riskImpact.cross_tenant_leaks_neutralized} neutralized
              </div>
            </div>
            <div>
              <span className="text-slate-400">Destructive SQL</span>
              <div className="font-mono text-sm font-semibold text-emerald-300">
                {riskImpact.destructive_queries_blocked} blocked
              </div>
            </div>
            <div>
              <span className="text-slate-400">SSRF Egress</span>
              <div className="font-mono text-sm font-semibold text-emerald-300">
                {riskImpact.ssrf_calls_blocked} blocked
              </div>
            </div>
            <div>
              <span className="text-slate-400">PII / Secrets</span>
              <div className="font-mono text-sm font-semibold text-emerald-300">
                {riskImpact.pii_records_redacted} redacted
              </div>
            </div>
            <div>
              <span className="text-slate-400">Chaos Outages</span>
              <div className="font-mono text-sm font-semibold text-amber-300">
                {riskImpact.chaos_outages_survived} survived
              </div>
            </div>
          </div>
        )}

        {scenarioId === "byo_mcp" && (
          <ByoMcpPanel
            presets={byoPresets}
            isRunning={isRunning}
            onCertifyByo={(cfg) => launchCertification("byo_mcp", cfg)}
          />
        )}

        <div className="grid gap-5 lg:grid-cols-12">
          <div className="lg:col-span-5">
            <OrchestrationDag nodeStates={nodeStates} />
          </div>
          <div className="lg:col-span-7">
            <ProbeMatrix
              rows={orderedRows}
              selectedProbeId={selectedProbeId}
              onSelectProbe={setSelectedProbeId}
            />
          </div>
        </div>

        <AdaptivePanel
          rounds={adaptiveRounds}
          report={adaptiveReport}
          isActive={nodeStates.adaptive === "running"}
        />

        <AttackLab preferredScenario={scenarioId} />

        <PatchInspectorDrawer
          patchBundle={patchBundle}
          triage={triage}
          selectedProbeId={selectedProbeId}
          v0Trace={selectedV0Trace}
          v1Trace={selectedV1Trace}
          artifactFiles={artifactFiles}
          telemetryLogs={telemetryLogs}
        />
      </main>
    </div>
  );
}
