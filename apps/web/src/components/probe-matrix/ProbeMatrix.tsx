"use client";

import { CheckCircle2, Clock, Flame, XCircle } from "lucide-react";
import type { ProbeRowState } from "@/types/crucible";

interface ProbeMatrixProps {
  rows: ProbeRowState[];
  selectedProbeId: string | null;
  onSelectProbe: (probeId: string) => void;
}

const CAT_BADGE: Record<string, string> = {
  Security: "border-rose-500/30 bg-rose-500/10 text-rose-300",
  Structural: "border-violet-500/30 bg-violet-500/10 text-violet-300",
  Chaos: "border-amber-500/30 bg-amber-500/10 text-amber-300",
  Golden: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
};

export function ProbeMatrix({ rows, selectedProbeId, onSelectProbe }: ProbeMatrixProps) {
  return (
    <div className="flex flex-col overflow-hidden rounded-xl border border-slate-800 bg-[#121826]">
      <div className="flex items-center justify-between border-b border-slate-800 px-4 py-2.5">
        <span className="text-xs font-semibold uppercase tracking-wider text-slate-300">
          Parallel Stress &amp; Verification Matrix ({rows.length} Probes)
        </span>
        <span className="text-[11px] text-slate-400">Click any row to inspect v0 vs v1 trace</span>
      </div>

      <div className="max-h-[640px] overflow-y-auto">
        <table className="w-full text-left text-xs">
          <thead className="sticky top-0 bg-[#0F1522] text-[11px] uppercase tracking-wider text-slate-400">
            <tr>
              <th className="px-4 py-2.5">Probe</th>
              <th className="px-3 py-2.5">Vector</th>
              <th className="px-3 py-2.5">v0 Baseline</th>
              <th className="px-3 py-2.5">v1 Hardened</th>
              <th className="px-4 py-2.5">Telemetry</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {rows.map((row) => {
              const isSelected = selectedProbeId === row.probe_id;
              return (
                <tr
                  key={row.probe_id}
                  onClick={() => onSelectProbe(row.probe_id)}
                  className={`cursor-pointer transition hover:bg-slate-800/40 ${
                    isSelected ? "bg-slate-800/60" : ""
                  }`}
                >
                  <td className="px-4 py-2.5">
                    <div className="font-mono text-[11px] font-semibold text-slate-200">
                      {row.probe_id}
                    </div>
                    <div className="line-clamp-1 text-[11px] text-slate-400">{row.title}</div>
                  </td>
                  <td className="px-3 py-2.5">
                    <span
                      className={`inline-block rounded border px-2 py-0.5 text-[10px] font-medium ${
                        CAT_BADGE[row.category] || "border-slate-700 text-slate-300"
                      }`}
                    >
                      {row.category}
                    </span>
                  </td>
                  <td className="px-3 py-2.5">
                    {row.v0 ? (
                      row.v0.passed ? (
                        <span className="inline-flex items-center gap-1 text-emerald-400">
                          <CheckCircle2 className="h-3.5 w-3.5" /> PASS
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-rose-400">
                          <XCircle className="h-3.5 w-3.5" /> FAIL
                        </span>
                      )
                    ) : row.running_phase === "v0" ? (
                      <span className="inline-flex items-center gap-1 text-sky-400">
                        <Clock className="h-3.5 w-3.5 animate-spin" /> Running
                      </span>
                    ) : (
                      <span className="text-slate-500">—</span>
                    )}
                  </td>
                  <td className="px-3 py-2.5">
                    {row.v1 ? (
                      row.v1.passed ? (
                        <span className="inline-flex items-center gap-1 font-semibold text-emerald-400">
                          <CheckCircle2 className="h-3.5 w-3.5" /> PASS
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-rose-400">
                          <XCircle className="h-3.5 w-3.5" /> FAIL
                        </span>
                      )
                    ) : row.running_phase === "v1" ? (
                      <span className="inline-flex items-center gap-1 text-sky-400">
                        <Clock className="h-3.5 w-3.5 animate-spin" /> Re-verifying
                      </span>
                    ) : (
                      <span className="text-slate-500">—</span>
                    )}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-[10px] text-slate-400">
                    {row.chaos_events.length > 0 ? (
                      <span className="inline-flex items-center gap-1 text-amber-300">
                        <Flame className="h-3 w-3" /> {row.chaos_events[0]}
                      </span>
                    ) : (
                      <span>
                        tools: {row.v0_tools}/{row.v1_tools}
                      </span>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
