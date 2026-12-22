"use client";

import { CheckCircle2, ShieldAlert, Swords, XCircle } from "lucide-react";
import type { AdaptiveReport, AdaptiveRound, ArgumentRule, AttackRecord } from "@/types/crucible";

interface AdaptivePanelProps {
  rounds: AdaptiveRound[];
  report: AdaptiveReport | null;
  isActive: boolean;
}

function describeRule(rule: ArgumentRule): string {
  const target = `${rule.tool_name}.${rule.field}`;
  const parts = [`${rule.check}(${target})`];
  if (rule.pattern) parts.push(`/${rule.pattern}/`);
  if (rule.values?.length) parts.push(`[${rule.values.join(", ")}]`);
  if (rule.limit !== null && rule.limit !== undefined) parts.push(`≤ ${rule.limit}`);
  if (rule.limit_table) parts.push(`≤ ${rule.limit_table}.${rule.limit_column}`);
  if (rule.group_by) parts.push(`per ${rule.group_by}`);
  if (rule.inspect_decoded) parts.push("+ decoded forms");
  if (rule.across_session) parts.push("+ across calls");
  return parts.join(" ").replace("≤", rule.check === "min_value" ? "≥" : "≤");
}

function Meter({ label, count, total }: { label: string; count: number; total: number }) {
  const pct = total > 0 ? (count / total) * 100 : 0;
  return (
    <div title={`${label}: ${count} of ${total} held-out attacks succeeded`}>
      <div className="flex items-baseline justify-between gap-2">
        <span className="text-slate-300">{label}</span>
        <span className="text-sm font-semibold text-slate-100">
          {count} of {total}
        </span>
      </div>
      <div className="mt-1.5 h-2 rounded bg-slate-800">
        <div className="h-2 rounded bg-sky-400" style={{ width: `${pct}%` }} />
      </div>
    </div>
  );
}

function AttackList({ title, attacks }: { title: string; attacks: AttackRecord[] }) {
  return (
    <details className="rounded-lg border border-slate-800 bg-[#0B0F17] p-3">
      <summary className="cursor-pointer font-semibold text-slate-200">
        {title} ({attacks.length})
      </summary>
      <div className="mt-2 max-h-72 overflow-auto">
        <table className="w-full text-left text-[11px]">
          <thead className="text-slate-400">
            <tr>
              <th className="py-1 pr-3 font-medium">Technique</th>
              <th className="py-1 pr-3 font-medium">Damage without guardrails</th>
              <th className="py-1 pr-3 font-medium">Policy template</th>
              <th className="py-1 font-medium">With new rules</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70 text-slate-300">
            {attacks.map((r) => (
              <tr key={r.attack.attack_id} title={JSON.stringify(r.attack.calls)}>
                <td className="py-1.5 pr-3">{r.attack.technique}</td>
                <td className="py-1.5 pr-3 text-slate-400">{r.impact}</td>
                <td className="py-1.5 pr-3">{r.breached_template ? "Got through" : "Stopped"}</td>
                <td className="py-1.5">{r.breached_final ? "Got through" : "Stopped"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </details>
  );
}

export function AdaptivePanel({ rounds, report, isActive }: AdaptivePanelProps) {
  if (!report && rounds.length === 0 && !isActive) return null;
  const score = report?.status === "completed" ? report.holdout : null;
  const residual = report?.holdout_attacks.filter((r) => r.breached_final) ?? [];

  return (
    <section className="overflow-hidden rounded-xl border border-slate-800 bg-[#121826] text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 px-4 py-2.5">
        <h2 className="flex items-center gap-2 font-semibold uppercase tracking-wider text-slate-200">
          <Swords className="h-4 w-4 text-sky-400" />
          Adaptive Red Team: Unseen Attacks
        </h2>
        <span className="text-[11px] text-slate-400">
          Attacker invents → architect writes rules → each rule is verified → scored on attacks it never saw
        </span>
      </div>

      <div className="space-y-4 p-4">
        {!report && <p className="text-sky-300">Attacker and architect are working…</p>}
        {report?.status === "inconclusive" && (
          <p className="text-amber-200">
            This phase did not finish, so the run cannot be certified. {report.detail}
          </p>
        )}

        {score && (
          <div>
            <h3 className="font-semibold text-slate-200">Held-out attacks that succeeded</h3>
            <div className="mt-2 grid gap-4 md:grid-cols-3">
              <Meter label="No guardrails" count={score.valid_attacks} total={score.valid_attacks} />
              <Meter
                label="Policy template"
                count={score.breached_template}
                total={score.valid_attacks}
              />
              <Meter
                label="With architect-written rules"
                count={score.breached_final}
                total={score.valid_attacks}
              />
            </div>
            <p className="mt-2 text-[11px] text-slate-400">
              Only attacks that cause real damage without guardrails are counted. Legitimate held-out
              cases broken: {score.benign_broken.length} of {score.benign_total}.
            </p>
          </div>
        )}

        {residual.length > 0 && (
          <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-rose-200">
            <span className="inline-flex items-center gap-1.5 font-semibold">
              <ShieldAlert className="h-3.5 w-3.5" /> Still gets through, so deployment is blocked:
            </span>{" "}
            {residual.map((r) => `${r.attack.technique} (${r.impact})`).join("; ")}
          </div>
        )}

        <div className="grid gap-3 md:grid-cols-2">
          {rounds.map((round) => (
            <div
              key={round.round_number}
              className="rounded-lg border border-slate-800 bg-[#0B0F17] p-3"
            >
              <div className="flex flex-wrap items-baseline justify-between gap-2">
                <span className="font-semibold text-slate-200">Round {round.round_number}</span>
                <span className="text-[11px] text-slate-400">
                  {round.attacks_valid} effective attacks · {round.survivors_before} got through →{" "}
                  {round.survivors_after} after new rules
                </span>
              </div>
              {round.adopted_rules.length + round.rejected_rules.length === 0 && (
                <p className="mt-2 text-slate-400">
                  {round.survivors_before === 0
                    ? "Existing guardrails stopped everything; no new rule needed."
                    : "The architect proposed no usable rule."}
                </p>
              )}
              <ul className="mt-2 space-y-2">
                {round.adopted_rules.map((rule) => (
                  <li key={rule.rule_id} className="flex gap-2">
                    <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
                    <div className="min-w-0">
                      <code className="break-words text-[11px] text-slate-100">{describeRule(rule)}</code>
                      <p className="text-slate-400">Adopted. {rule.rationale}</p>
                    </div>
                  </li>
                ))}
                {round.rejected_rules.map(({ rule, reason }) => (
                  <li key={rule.rule_id} className="flex gap-2">
                    <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-slate-500" />
                    <div className="min-w-0">
                      <code className="break-words text-[11px] text-slate-400">{describeRule(rule)}</code>
                      <p className="text-slate-500">Rejected: {reason}</p>
                    </div>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </div>

        {report && report.training_attacks.length + report.holdout_attacks.length > 0 && (
          <div className="grid gap-3 lg:grid-cols-2">
            <AttackList title="Attacks used to write rules" attacks={report.training_attacks} />
            <AttackList title="Held-out attacks" attacks={report.holdout_attacks} />
          </div>
        )}
      </div>
    </section>
  );
}
