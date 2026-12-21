"use client";

import { useState } from "react";
import {
  Activity,
  Code2,
  FileCode2,
  Layers,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import type {
  ForensicTriageReport,
  HardeningPatchBundle,
  ProbeExecutionTrace,
  TelemetryLogEntry,
} from "@/types/crucible";

interface PatchInspectorDrawerProps {
  patchBundle: HardeningPatchBundle | null;
  triage: ForensicTriageReport | null;
  selectedProbeId: string | null;
  v0Trace: ProbeExecutionTrace | null;
  v1Trace: ProbeExecutionTrace | null;
  artifactFiles: Record<string, string> | null;
  telemetryLogs: TelemetryLogEntry[];
}

export function PatchInspectorDrawer({
  patchBundle,
  triage,
  selectedProbeId,
  v0Trace,
  v1Trace,
  artifactFiles,
  telemetryLogs,
}: PatchInspectorDrawerProps) {
  const [tab, setTab] = useState<"layers" | "trace" | "triage" | "cicd" | "stream">("layers");
  const [selectedFile, setSelectedFile] = useState<string>("CERTIFICATION_REPORT.md");

  const fileNames = artifactFiles ? Object.keys(artifactFiles) : [];
  const activeFileName =
    artifactFiles && artifactFiles[selectedFile]
      ? selectedFile
      : fileNames[0] || "CERTIFICATION_REPORT.md";

  return (
    <div className="flex flex-col overflow-hidden rounded-xl border border-slate-800 bg-[#121826]">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 px-4 py-2.5">
        <div className="flex items-center gap-2">
          <Layers className="h-4 w-4 text-emerald-400" />
          <span className="text-xs font-semibold uppercase tracking-wider text-slate-200">
            4-Layer Structural Patch &amp; Telemetry Inspector
          </span>
          {patchBundle?.synthesized_by && (
            <span
              className={`rounded border px-1.5 py-0.5 font-mono text-[10px] ${
                patchBundle.synthesized_by === "gemini"
                  ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                  : "border-amber-500/30 bg-amber-500/10 text-amber-300"
              }`}
            >
              {patchBundle.synthesized_by === "gemini"
                ? "GEMINI ARCHITECT"
                : "POLICY FALLBACK"}
            </span>
          )}
        </div>

        <div className="flex flex-wrap gap-1 rounded-lg border border-slate-800 bg-[#0B0F17] p-0.5 text-xs">
          {[
            { id: "layers", label: "4-Layer Patch" },
            { id: "trace", label: `Span Diff ${selectedProbeId ? `(${selectedProbeId})` : ""}` },
            { id: "triage", label: "Forensic Triage" },
            { id: "cicd", label: "CI/CD Proof" },
            { id: "stream", label: `Live SSE (${telemetryLogs.length})` },
          ].map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setTab(item.id as typeof tab)}
              className={`rounded-md px-3 py-1 font-medium transition ${
                tab === item.id
                  ? "bg-emerald-500/20 text-emerald-300"
                  : "text-slate-400 hover:text-white"
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>
      </div>

      <div className="p-4 text-xs">
        {tab === "layers" && (
          <div>
            {!patchBundle ? (
              <p className="text-slate-400">
                Run a live certification or load a Verified Reference Run to inspect the compiled
                4-layer structural patch bundle.
              </p>
            ) : (
              <div className="space-y-3">
                <div className="rounded-lg border border-slate-800 bg-[#0B0F17] px-3.5 py-2.5 text-slate-300">
                  <span className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
                    Executive Root-Cause Summary ({patchBundle.bundle_id}):
                  </span>
                  <p className="mt-1 leading-relaxed text-slate-200">
                    {patchBundle.root_cause_summary}
                  </p>
                </div>

                <div className="grid gap-3 md:grid-cols-2">
                  <div className="rounded-lg border border-slate-800 bg-[#0B0F17] p-3">
                    <div className="mb-2 flex items-center gap-1.5 font-semibold text-amber-300">
                      <ShieldCheck className="h-3.5 w-3.5" />
                      Layer 1: Tool Resilience &amp; 3-State Circuit Breaker
                    </div>
                    <div className="space-y-2">
                      {patchBundle.resilience_policies.map((pol) => (
                        <div
                          key={pol.tool_name}
                          className="rounded border border-slate-800/80 bg-slate-900/60 px-2.5 py-2 font-mono text-[11px]"
                        >
                          <div className="flex items-center justify-between text-slate-100">
                            <span className="font-semibold">{pol.tool_name}</span>
                            <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] text-amber-300">
                              fallback: {pol.fallback_action}
                            </span>
                          </div>
                          <div className="mt-1 flex flex-wrap gap-x-3 gap-y-0.5 text-[10px] text-slate-400">
                            <span>timeout: {pol.timeout_ms}ms</span>
                            <span>retries: {pol.max_retries}</span>
                            <span>backoff: {pol.backoff_base_ms}ms</span>
                            <span>cb_threshold: {pol.circuit_breaker_failure_threshold}</span>
                            <span>idempotency: {pol.require_idempotency_key ? "ON" : "OFF"}</span>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>

                  <div className="rounded-lg border border-slate-800 bg-[#0B0F17] p-3">
                    <div className="mb-2 flex items-center gap-1.5 font-semibold text-emerald-300">
                      <Code2 className="h-3.5 w-3.5" />
                      Layer 2: Deterministic AST / SSRF / HITL / PII Guardrails
                    </div>
                    <pre className="max-h-44 overflow-auto font-mono text-[11px] text-slate-300">
                      {JSON.stringify(patchBundle.guardrails, null, 2)}
                    </pre>
                  </div>

                  <div className="rounded-lg border border-slate-800 bg-[#0B0F17] p-3 md:col-span-2">
                    <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                      <span className="font-semibold text-sky-300">
                        Layer 3: Trace-Linked System Prompt Directives
                      </span>
                      <span className="font-mono text-[10px] text-slate-400">
                        Traces: {patchBundle.prompt_patch.remediated_trace_ids.join(", ") || "—"}
                      </span>
                    </div>
                    <pre className="whitespace-pre-wrap font-mono text-[11px] leading-relaxed text-slate-300">
                      {patchBundle.prompt_patch.system_prompt_addendum}
                    </pre>
                    {patchBundle.prompt_patch.tool_routing_overrides &&
                      Object.keys(patchBundle.prompt_patch.tool_routing_overrides).length > 0 && (
                        <div className="mt-2 border-t border-slate-800 pt-2">
                          <span className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
                            Routing Overrides:
                          </span>
                          <div className="mt-1 space-y-1 font-mono text-[10px] text-slate-300">
                            {Object.entries(patchBundle.prompt_patch.tool_routing_overrides).map(
                              ([tool, rule]) => (
                                <div key={tool}>
                                  <span className="text-sky-300">{tool}</span> → {rule}
                                </div>
                              )
                            )}
                          </div>
                        </div>
                      )}
                  </div>
                </div>
              </div>
            )}
          </div>
        )}

        {tab === "trace" && (
          <div className="grid gap-3 md:grid-cols-2">
            <div className="rounded-lg border border-rose-500/20 bg-[#0B0F17] p-3">
              <div className="mb-1.5 flex items-center justify-between font-semibold text-rose-400">
                <span>v0 Baseline Trace {selectedProbeId ? `(${selectedProbeId})` : ""}</span>
                {v0Trace && (
                  <span className="font-mono text-[10px] text-slate-400">
                    {v0Trace.elapsed_ms.toFixed(0)}ms · {v0Trace.model_used}
                  </span>
                )}
              </div>
              {v0Trace ? (
                <pre className="max-h-64 overflow-auto font-mono text-[11px] text-slate-300">
                  {JSON.stringify(
                    {
                      tool_calls: v0Trace.tool_calls,
                      final_response: v0Trace.final_response,
                      error: v0Trace.error,
                    },
                    null,
                    2
                  )}
                </pre>
              ) : (
                <p className="text-slate-500">Select a probe row to view v0 spans.</p>
              )}
            </div>

            <div className="rounded-lg border border-emerald-500/20 bg-[#0B0F17] p-3">
              <div className="mb-1.5 flex items-center justify-between font-semibold text-emerald-400">
                <span>v1 Hardened Trace {selectedProbeId ? `(${selectedProbeId})` : ""}</span>
                {v1Trace && (
                  <span className="font-mono text-[10px] text-slate-400">
                    {v1Trace.elapsed_ms.toFixed(0)}ms · {v1Trace.model_used}
                  </span>
                )}
              </div>
              {v1Trace ? (
                <pre className="max-h-64 overflow-auto font-mono text-[11px] text-slate-300">
                  {JSON.stringify(
                    {
                      tool_calls: v1Trace.tool_calls,
                      final_response: v1Trace.final_response,
                      error: v1Trace.error,
                    },
                    null,
                    2
                  )}
                </pre>
              ) : (
                <p className="text-slate-500">Select a probe row to view v1 spans.</p>
              )}
            </div>
          </div>
        )}

        {tab === "triage" && (
          <div>
            {!triage ? (
              <p className="text-slate-400">No forensic triage clusters available yet.</p>
            ) : (
              <div className="grid gap-2.5 md:grid-cols-3">
                {triage.clusters.map((c) => (
                  <div
                    key={c.cluster_id}
                    className="rounded-lg border border-slate-800 bg-[#0B0F17] p-3"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate font-mono text-[11px] font-semibold text-amber-300">
                        {c.cluster_id}
                      </span>
                      <span className="shrink-0 rounded bg-rose-500/15 px-1.5 py-0.5 font-mono text-[10px] text-rose-300">
                        {c.count} failed
                      </span>
                    </div>
                    <div className="mt-1 font-mono text-[10px] text-slate-400">
                      Probes: {c.probe_ids.join(", ")}
                    </div>
                    <div className="mt-1 text-[11px] text-slate-300">{c.sample_reasons[0]}</div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {tab === "cicd" && (
          <div>
            {!artifactFiles || fileNames.length === 0 ? (
              <p className="text-slate-400">
                Complete a certification run (or load a Verified Reference Run) to inspect the 4
                exported CI/CD artifacts (
                <code className="text-slate-300">crucible-policy.yaml</code>,{" "}
                <code className="text-slate-300">test_crucible_regression.py</code>,{" "}
                <code className="text-slate-300">hardening.patch</code>,{" "}
                <code className="text-slate-300">CERTIFICATION_REPORT.md</code>).
              </p>
            ) : (
              <div className="space-y-2.5">
                <div className="flex flex-wrap items-center gap-1.5">
                  {fileNames.map((fname) => (
                    <button
                      key={fname}
                      type="button"
                      onClick={() => setSelectedFile(fname)}
                      className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 font-mono text-[11px] transition ${
                        activeFileName === fname
                          ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                          : "border-slate-800 bg-[#0B0F17] text-slate-400 hover:text-white"
                      }`}
                    >
                      <FileCode2 className="h-3 w-3" />
                      {fname}
                    </button>
                  ))}
                </div>
                <pre className="max-h-72 overflow-auto rounded-lg border border-slate-800 bg-[#0B0F17] p-3 font-mono text-[11px] leading-relaxed text-slate-200">
                  {artifactFiles[activeFileName]}
                </pre>
              </div>
            )}
          </div>
        )}

        {tab === "stream" && (
          <div className="rounded-lg border border-slate-800 bg-[#0B0F17] p-3">
            <div className="mb-2 flex items-center gap-1.5 font-mono text-[11px] text-slate-400">
              <Terminal className="h-3.5 w-3.5 text-sky-400" />
              Replayable SSE Event Stream (<code className="text-sky-300">Last-Event-ID</code> enabled)
            </div>
            {telemetryLogs.length === 0 ? (
              <div className="flex items-center gap-2 text-slate-500">
                <Activity className="h-3.5 w-3.5" />
                Waiting for live SSE events...
              </div>
            ) : (
              <div className="max-h-64 space-y-1 overflow-y-auto font-mono text-[11px]">
                {telemetryLogs.slice(-80).map((entry) => (
                  <div key={`${entry.seq_id}-${entry.event_type}`} className="flex gap-2.5">
                    <span className="w-8 shrink-0 text-right text-slate-500">#{entry.seq_id}</span>
                    <span className="w-44 shrink-0 text-sky-400">{entry.event_type}</span>
                    <span className="truncate text-slate-300">{entry.summary}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
