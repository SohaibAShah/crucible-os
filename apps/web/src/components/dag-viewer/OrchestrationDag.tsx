"use client";

import { useMemo } from "react";
import { Background, Controls, type Edge, type Node, Position, ReactFlow } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import type { DagNodeStatus } from "@/types/crucible";

interface OrchestrationDagProps {
  nodeStates: Record<string, DagNodeStatus>;
}

const NODE_STYLE_BY_STATE: Record<DagNodeStatus, { border: string; bg: string; badge: string }> = {
  idle: { border: "#334155", bg: "#0F172A", badge: "IDLE" },
  running: { border: "#38BDF8", bg: "#0C2D48", badge: "RUNNING" },
  failed: { border: "#F43F5E", bg: "#3B1222", badge: "FAILED GATE" },
  done: { border: "#10B981", bg: "#0C2D24", badge: "COMPLETE" },
  certified: { border: "#10B981", bg: "#064E3B", badge: "CERTIFIED" },
};

export function OrchestrationDag({ nodeStates }: OrchestrationDagProps) {
  const nodes: Node[] = useMemo(() => {
    const defs = [
      { id: "target_v0", label: "Target Agent (v0)", sub: "Unhardened Sandbox", x: 10, y: 120 },
      { id: "forensic_triage", label: "Forensic Triage", sub: "Deterministic Oracles", x: 280, y: 30 },
      { id: "architect", label: "4-Layer Architect", sub: "Patch Bundle + Policy", x: 280, y: 210 },
      { id: "target_v1", label: "Target Agent (v1)", sub: "Compiled Middleware", x: 550, y: 120 },
    ];

    return defs.map((d) => {
      const st: DagNodeStatus = nodeStates[d.id] || "idle";
      const colors = NODE_STYLE_BY_STATE[st];
      return {
        id: d.id,
        position: { x: d.x, y: d.y },
        sourcePosition: Position.Right,
        targetPosition: Position.Left,
        data: {
          label: (
            <div className="w-full text-left">
              <div className="flex items-center justify-between gap-2 whitespace-nowrap">
                <span className="text-[11px] font-semibold text-slate-100">{d.label}</span>
                <span className="shrink-0 rounded bg-black/40 px-1.5 py-0.5 font-mono text-[9px] text-slate-300">
                  {colors.badge}
                </span>
              </div>
              <div className="mt-0.5 text-[10px] text-slate-400">{d.sub}</div>
            </div>
          ),
        },
        style: {
          width: 228,
          background: colors.bg,
          border: `1.5px solid ${colors.border}`,
          borderRadius: "10px",
          padding: "8px 10px",
          color: "#F8FAFC",
          boxShadow: st === "running" ? "0 0 18px rgba(56, 189, 248, 0.25)" : "none",
        },
      };
    });
  }, [nodeStates]);

  const edges: Edge[] = useMemo(
    () => [
      {
        id: "e-v0-triage",
        source: "target_v0",
        target: "forensic_triage",
        animated: nodeStates.target_v0 === "running" || nodeStates.forensic_triage === "running",
        style: { stroke: "#475569", strokeWidth: 2 },
      },
      {
        id: "e-triage-arch",
        source: "forensic_triage",
        target: "architect",
        animated: nodeStates.architect === "running",
        style: { stroke: "#38BDF8", strokeWidth: 2 },
      },
      {
        id: "e-arch-v1",
        source: "architect",
        target: "target_v1",
        animated: nodeStates.target_v1 === "running",
        style: { stroke: "#10B981", strokeWidth: 2 },
      },
    ],
    [nodeStates]
  );

  return (
    <div className="flex h-full min-h-[340px] flex-col overflow-hidden rounded-xl border border-slate-800 bg-[#121826]">
      <div className="flex items-center justify-between border-b border-slate-800 px-4 py-2.5">
        <span className="text-xs font-semibold uppercase tracking-wider text-slate-300">
          Live Closed-Loop Orchestration DAG
        </span>
        <span className="font-mono text-[11px] text-slate-400">
          Attack → Triage → 4-Layer Patch → Re-Verify
        </span>
      </div>
      <div className="flex-1">
        <ReactFlow
          nodes={nodes}
          edges={edges}
          fitView
          proOptions={{ hideAttribution: true }}
          nodesDraggable={false}
          nodesConnectable={false}
          elementsSelectable={false}
        >
          <Background color="#1E293B" gap={18} />
          <Controls showInteractive={false} />
        </ReactFlow>
      </div>
    </div>
  );
}
