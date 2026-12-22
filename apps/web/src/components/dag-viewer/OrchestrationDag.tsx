"use client";

import { useEffect, useMemo, useRef } from "react";
import {
  Background,
  Controls,
  type Edge,
  type Node,
  Position,
  ReactFlow,
  type ReactFlowInstance,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import type { DagNodeStatus } from "@/types/crucible";

interface OrchestrationDagProps {
  nodeStates: Record<string, DagNodeStatus>;
}

const NODE_STYLE_BY_STATE: Record<DagNodeStatus, { border: string; bg: string; badge: string }> = {
  idle: { border: "#334155", bg: "#0F172A", badge: "IDLE" },
  running: { border: "#38BDF8", bg: "#0C2D48", badge: "RUNNING" },
  failed: { border: "#F43F5E", bg: "#3B1222", badge: "FAILED GATE" },
  inconclusive: { border: "#F59E0B", bg: "#33230A", badge: "NOT GRADED" },
  done: { border: "#10B981", bg: "#0C2D24", badge: "COMPLETE" },
  certified: { border: "#10B981", bg: "#064E3B", badge: "CERTIFIED" },
};

const NODE_ORDER = ["target_v0", "forensic_triage", "architect", "adaptive", "target_v1"];

export function OrchestrationDag({ nodeStates }: OrchestrationDagProps) {
  const flowRef = useRef<ReactFlowInstance | null>(null);
  const canvasRef = useRef<HTMLDivElement>(null);

  // The panel grows to match the probe table after first render, so refit when it resizes.
  useEffect(() => {
    if (!canvasRef.current) return;
    const observer = new ResizeObserver(() => {
      requestAnimationFrame(() => void flowRef.current?.fitView({ padding: 0.25 }));
    });
    observer.observe(canvasRef.current);
    return () => observer.disconnect();
  }, []);

  const nodes: Node[] = useMemo(() => {
    const defs = [
      { id: "target_v0", label: "Target Agent (v0)", sub: "12 probes, no guardrails" },
      { id: "forensic_triage", label: "Forensic Triage", sub: "Deterministic oracles" },
      { id: "architect", label: "4-Layer Architect", sub: "Policy-template guardrails" },
      { id: "adaptive", label: "Adaptive Red Team", sub: "Unseen attacks → verified rules" },
      { id: "target_v1", label: "Target Agent (v1)", sub: "Same 12 probes, hardened" },
    ].map((d, i) => ({ ...d, x: 0, y: i * 104 }));

    return defs.map((d) => {
      const st: DagNodeStatus = nodeStates[d.id] || "idle";
      const colors = NODE_STYLE_BY_STATE[st];
      return {
        id: d.id,
        position: { x: d.x, y: d.y },
        sourcePosition: Position.Bottom,
        targetPosition: Position.Top,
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
          width: 270,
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
    () =>
      NODE_ORDER.slice(1).map((target, i) => ({
        id: `e-${target}`,
        source: NODE_ORDER[i],
        target,
        animated: nodeStates[target] === "running",
        style: { stroke: "#475569", strokeWidth: 2 },
      })),
    [nodeStates]
  );

  return (
    <div className="flex h-full min-h-[340px] flex-col overflow-hidden rounded-xl border border-slate-800 bg-[#121826]">
      <div className="flex items-center justify-between border-b border-slate-800 px-4 py-2.5">
        <span className="text-xs font-semibold uppercase tracking-wider text-slate-300">
          Live Closed-Loop Orchestration DAG
        </span>
        <span className="font-mono text-[11px] text-slate-400">
          Attack → Patch → Adapt → Re-Verify
        </span>
      </div>
      <div ref={canvasRef} className="flex-1">
        <ReactFlow
          nodes={nodes}
          edges={edges}
          fitView
          maxZoom={1}
          onInit={(instance) => {
            flowRef.current = instance;
          }}
          proOptions={{ hideAttribution: true }}
          nodesDraggable={false}
          nodesConnectable={false}
          elementsSelectable={false}
        >
          <Background bgColor="#121826" color="#1E293B" gap={18} />
          <Controls showInteractive={false} />
        </ReactFlow>
      </div>
    </div>
  );
}
