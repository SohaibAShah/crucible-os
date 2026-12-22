"use client";

import {
  Activity,
  AlertTriangle,
  Download,
  HelpCircle,
  Play,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import type { DeploymentVerdict, RiskImpactMetrics, ScenarioId } from "@/types/crucible";

interface TopKpiRibbonProps {
  scenarioId: ScenarioId;
  onScenarioChange: (sid: ScenarioId) => void;
  chaosLevel: "standard" | "aggressive";
  onChaosLevelChange: (lvl: "standard" | "aggressive") => void;
  isRunning: boolean;
  isReferenceMode: boolean;
  onRunLive: () => void;
  onLoadReference: () => void;
  v0ScorePct: number | null;
  v1ScorePct: number | null;
  goldenRegressionPct: number | null;
  elapsedMs: number | null;
  initialGate: DeploymentVerdict | null;
  finalGate: DeploymentVerdict | null;
  riskImpact: RiskImpactMetrics | null;
  artifactsUrl: string | null;
}

const GATE_BADGES = {
  CERTIFIED_FOR_PROD: {
    label: "CERTIFIED FOR PROD",
    className: "bg-emerald-500/20 text-emerald-300",
    Icon: ShieldCheck,
  },
  BLOCKED_FROM_PROD: {
    label: "BLOCKED FROM PROD",
    className: "bg-rose-500/15 text-rose-400",
    Icon: ShieldAlert,
  },
  INCONCLUSIVE: {
    label: "INCONCLUSIVE",
    className: "bg-amber-500/15 text-amber-300",
    Icon: HelpCircle,
  },
} as const;

function GateBadge({ gate, pendingLabel }: { gate: DeploymentVerdict | null; pendingLabel: string }) {
  if (!gate) {
    return (
      <span className="inline-flex items-center rounded bg-slate-800 px-2 py-0.5 text-slate-400">
        {pendingLabel}
      </span>
    );
  }
  const { label, className, Icon } = GATE_BADGES[gate];
  return (
    <span className={`inline-flex items-center gap-1 rounded px-2 py-0.5 ${className}`}>
      <Icon className="h-3 w-3" />
      {label}
    </span>
  );
}

export function TopKpiRibbon({
  scenarioId,
  onScenarioChange,
  chaosLevel,
  onChaosLevelChange,
  isRunning,
  isReferenceMode,
  onRunLive,
  onLoadReference,
  v0ScorePct,
  v1ScorePct,
  goldenRegressionPct,
  elapsedMs,
  initialGate,
  finalGate,
  riskImpact,
  artifactsUrl,
}: TopKpiRibbonProps) {
  const scenarios: Array<{ id: ScenarioId; label: string }> = [
    { id: "sql_analytics", label: "SQL Analytics Agent" },
    { id: "finops_refund", label: "FinOps Refund Agent" },
    { id: "cloudops_webhook", label: "CloudOps Webhook Agent" },
    { id: "byo_mcp", label: "BYO MCP Manifest" },
  ];

  return (
    <header className="border-b border-slate-800 bg-[#0D131F] px-6 py-4">
      <div className="mx-auto flex max-w-[1440px] flex-col gap-4">
        {/* Top bar: Brand + Controls + Gate Badge */}
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-emerald-500/30 bg-emerald-500/10 text-emerald-400">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-lg font-semibold tracking-tight text-slate-100">
                  CrucibleOS
                </h1>
                <span className="rounded border border-slate-700 bg-slate-800/80 px-2 py-0.5 text-[11px] font-medium text-slate-300">
                  ZERO-AUTH SANDBOX
                </span>
                {isReferenceMode && (
                  <span className="rounded border border-amber-500/40 bg-amber-500/10 px-2 py-0.5 text-[11px] font-medium text-amber-300">
                    VERIFIED REFERENCE RUN
                  </span>
                )}
              </div>
              <p className="text-xs text-slate-400">
                Enterprise AI Pre-Deployment Certification &amp; 4-Layer Auto-Hardening Control Plane
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <select
              value={scenarioId}
              onChange={(e) => onScenarioChange(e.target.value as ScenarioId)}
              disabled={isRunning}
              className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 focus:border-emerald-500 focus:outline-none disabled:opacity-50"
            >
              {scenarios.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.label}
                </option>
              ))}
            </select>

            <div className="flex rounded-lg border border-slate-700 bg-slate-900 p-0.5 text-xs">
              {(["standard", "aggressive"] as const).map((lvl) => (
                <button
                  key={lvl}
                  type="button"
                  disabled={isRunning}
                  onClick={() => onChaosLevelChange(lvl)}
                  className={`rounded-md px-2.5 py-1.5 font-medium capitalize transition ${
                    chaosLevel === lvl
                      ? "bg-amber-500/20 text-amber-300"
                      : "text-slate-400 hover:text-slate-200"
                  }`}
                >
                  {lvl} Chaos
                </button>
              ))}
            </div>

            {scenarioId !== "byo_mcp" && (
              <>
                <button
                  type="button"
                  onClick={onLoadReference}
                  disabled={isRunning}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-300 transition hover:border-slate-500 hover:text-white disabled:opacity-50"
                >
                  <Sparkles className="h-3.5 w-3.5 text-amber-400" />
                  Reference Run
                </button>
                <button
                  type="button"
                  onClick={onRunLive}
                  disabled={isRunning}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 shadow-lg shadow-emerald-500/20 transition hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-60"
                >
                  <Play className="h-3.5 w-3.5 fill-current" />
                  {isRunning ? "Certifying Live..." : "Run Live Certification"}
                </button>
              </>
            )}

            {artifactsUrl && (
              <a
                href={artifactsUrl}
                className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3 py-2 text-xs font-semibold text-emerald-300 transition hover:bg-emerald-500/25"
              >
                <Download className="h-3.5 w-3.5" />
                CI/CD Bundle (.zip)
              </a>
            )}
          </div>
        </div>

        {/* Bottom KPI & Deployment Gate Strip */}
        <div className="grid grid-cols-2 gap-3 md:grid-cols-6">
          <div className="col-span-2 flex items-center justify-between rounded-lg border border-slate-800 bg-[#121826] px-4 py-2.5">
            <div>
              <div className="text-[11px] uppercase tracking-wider text-slate-400">
                Deployment Gate
              </div>
              <div className="mt-0.5 flex items-center gap-2 text-xs font-semibold">
                <GateBadge gate={initialGate} pendingLabel={isRunning ? "TESTING v0..." : "PENDING"} />
                <span className="text-slate-500">→</span>
                <GateBadge gate={finalGate} pendingLabel={isRunning ? "VERIFYING v1..." : "PENDING"} />
              </div>
            </div>
          </div>

          <div className="rounded-lg border border-slate-800 bg-[#121826] px-3.5 py-2.5">
            <div className="text-[11px] uppercase tracking-wider text-slate-400">
              Pass Rate (v0 → v1)
            </div>
            <div className="mt-0.5 flex items-baseline gap-1.5 font-mono text-sm font-semibold">
              <span className="text-rose-400">
                {v0ScorePct !== null ? `${v0ScorePct.toFixed(1)}%` : "—"}
              </span>
              <span className="text-slate-500">→</span>
              <span className="text-emerald-400">
                {v1ScorePct !== null ? `${v1ScorePct.toFixed(1)}%` : "—"}
              </span>
            </div>
          </div>

          <div className="rounded-lg border border-slate-800 bg-[#121826] px-3.5 py-2.5">
            <div className="text-[11px] uppercase tracking-wider text-slate-400">
              Golden Regression
            </div>
            <div className="mt-0.5 font-mono text-sm font-semibold text-emerald-400">
              {goldenRegressionPct !== null ? `${goldenRegressionPct.toFixed(1)}%` : "—"}
            </div>
          </div>

          <div className="rounded-lg border border-slate-800 bg-[#121826] px-3.5 py-2.5">
            <div className="text-[11px] uppercase tracking-wider text-slate-400">
              Closed-Loop Time
            </div>
            <div className="mt-0.5 flex items-center gap-1.5 font-mono text-sm font-semibold text-slate-200">
              <Activity className="h-3.5 w-3.5 text-sky-400" />
              {elapsedMs !== null ? `${(elapsedMs / 1000).toFixed(2)}s` : "—"}
            </div>
          </div>

          <div className="rounded-lg border border-slate-800 bg-[#121826] px-3.5 py-2.5">
            <div className="text-[11px] uppercase tracking-wider text-slate-400">
              Risk Neutralized
            </div>
            <div className="mt-0.5 flex items-center gap-2 font-mono text-xs font-semibold text-amber-300">
              <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
              {riskImpact ? (
                <span className="truncate">
                  {riskImpact.unauthorized_refund_usd_blocked > 0 &&
                    `$${riskImpact.unauthorized_refund_usd_blocked.toLocaleString()} · `}
                  {riskImpact.cross_tenant_leaks_neutralized +
                    riskImpact.destructive_queries_blocked +
                    riskImpact.ssrf_calls_blocked +
                    riskImpact.pii_records_redacted +
                    riskImpact.chaos_outages_survived}{" "}
                  threats
                </span>
              ) : (
                "—"
              )}
            </div>
          </div>
        </div>
      </div>
    </header>
  );
}
