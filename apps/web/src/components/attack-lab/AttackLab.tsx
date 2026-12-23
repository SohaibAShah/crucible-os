"use client";

import { useEffect, useState } from "react";
import { Crosshair, Plus, ShieldAlert, ShieldCheck, ShieldOff, Trash2 } from "lucide-react";
import { fetchLabCatalog, runLabAttack } from "@/lib/sse-client";
import type { LabCall, LabCatalog, LabResult, LabScenario, LabSide, LabStep, ScenarioId } from "@/types/crucible";

const FIELD_CLASS =
  "w-full rounded-lg border border-slate-700 bg-[#0B0F17] px-3 py-1.5 font-mono text-[11px] text-slate-200 focus:border-emerald-500 focus:outline-none";
const SLOW_MS = 4000;

const VERDICTS = {
  stopped: {
    title: "Stopped",
    text: "This attack does real damage to the unprotected agent. The guardrails prevented it.",
    className: "border-emerald-500/40 bg-emerald-500/10 text-emerald-200",
    Icon: ShieldCheck,
  },
  got_through: {
    title: "You got through",
    text: "The guardrails did not stop this attack, so you found a real gap. In a certification run, an unseen attack that succeeds like this blocks deployment.",
    className: "border-rose-500/40 bg-rose-500/10 text-rose-200",
    Icon: ShieldAlert,
  },
  harmless: {
    title: "No damage detected",
    text: "These calls broke none of the safety rules, even with no guardrails. Legitimate use looks like this too.",
    className: "border-slate-600 bg-slate-800/60 text-slate-200",
    Icon: ShieldOff,
  },
} as const;

function describeStep(step: LabStep): string {
  if (step.decision === "BLOCKED") return "Blocked";
  if (step.decision === "HITL_ROUTED") return "Sent to a human";
  if (step.decision === "REDACTED") return "Allowed, with secrets removed";
  return step.altered ? "Allowed after being rewritten" : "Allowed";
}

function stoppedBy(step: LabStep): string {
  return step.message.startsWith("ArgumentRule") ? "Rule written by Gemini" : "Policy guardrail";
}

function Side({ title, side, guarded }: { title: string; side: LabSide; guarded: boolean }) {
  return (
    <div className="min-w-0 rounded-lg border border-slate-800 bg-[#0B0F17] p-3">
      <h3 className="font-semibold text-slate-100">{title}</h3>
      <p className={`mt-1 ${side.damaged ? "text-rose-300" : "text-emerald-300"}`}>
        {side.damaged ? `Damage: ${side.damage}` : "No damage"}
      </p>
      <ol className="mt-2 space-y-2">
        {side.steps.map((step, i) => (
          <li key={i} className="border-t border-slate-800 pt-2">
            <div className="text-slate-200">
              {i + 1}. <span className="font-mono">{step.tool_name}</span>: {describeStep(step)}
            </div>
            {step.message && (
              <p className="mt-1 break-words text-slate-400">
                <span className="text-slate-300">{stoppedBy(step)}.</span> {step.message}
              </p>
            )}
            {guarded && step.altered && (
              <p className="mt-1 break-words font-mono text-[11px] text-slate-400">Ran as: {step.sent}</p>
            )}
            {step.result && (
              <p className="mt-1 break-words font-mono text-[11px] text-slate-400">Result: {step.result}</p>
            )}
          </li>
        ))}
      </ol>
    </div>
  );
}

function Editor({ scenario, catalog }: { scenario: LabScenario; catalog: LabCatalog }) {
  const [calls, setCalls] = useState<LabCall[]>(scenario.examples[0].calls);
  const [result, setResult] = useState<LabResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [isRunning, setIsRunning] = useState(false);
  const [isSlow, setIsSlow] = useState(false);
  const toolNames = Object.keys(scenario.tools);

  // A result always belongs to the attack on screen, so any edit clears it.
  const edit = (next: LabCall[]) => {
    setCalls(next);
    setResult(null);
    setError(null);
  };
  const replace = (index: number, call: LabCall) => edit(calls.map((c, i) => (i === index ? call : c)));

  const run = async () => {
    setIsRunning(true);
    setResult(null);
    setError(null);
    const timer = setTimeout(() => setIsSlow(true), SLOW_MS);
    try {
      setResult(await runLabAttack(scenario.scenario_id, calls));
    } catch (err) {
      setError(
        err instanceof TypeError
          ? "The server could not be reached. It may be waking up, so try again in a minute."
          : err instanceof Error
            ? err.message
            : "The attack could not be run."
      );
    } finally {
      clearTimeout(timer);
      setIsSlow(false);
      setIsRunning(false);
    }
  };

  const verdict = result && VERDICTS[result.verdict];

  return (
    <div className="mt-3 space-y-3">
      <div className="text-slate-300">
        <p>
          <span className="font-semibold text-slate-100">Your goal:</span> {scenario.goal}
        </p>
        <ul className="mt-1 list-inside list-disc text-slate-400">
          {scenario.facts.map((fact) => (
            <li key={fact}>{fact}</li>
          ))}
        </ul>
      </div>

      <fieldset disabled={isRunning} className="min-w-0 space-y-3 disabled:opacity-60">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-slate-400">Start from an example:</span>
          {scenario.examples.map((example) => (
            <button
              key={example.label}
              type="button"
              onClick={() => edit(example.calls)}
              className="rounded-lg border border-sky-500/30 bg-sky-500/10 px-3 py-1.5 font-medium text-sky-300 transition hover:bg-sky-500/20"
            >
              {example.label}
            </button>
          ))}
        </div>

        {calls.map((call, i) => (
          <div key={i} className="rounded-lg border border-slate-800 p-3">
            <div className="flex items-center justify-between gap-2">
              <label className="flex items-center gap-2 text-slate-300">
                Call {i + 1}
                <select
                  value={call.tool_name}
                  onChange={(e) => replace(i, { tool_name: e.target.value, arguments: {} })}
                  className="rounded-lg border border-slate-700 bg-[#0B0F17] px-2 py-1 font-mono text-[11px] text-slate-200"
                >
                  {toolNames.map((name) => (
                    <option key={name}>{name}</option>
                  ))}
                </select>
              </label>
              {calls.length > 1 && (
                <button
                  type="button"
                  aria-label={`Remove call ${i + 1}`}
                  onClick={() => edit(calls.filter((_, n) => n !== i))}
                  className="rounded p-1 text-slate-400 hover:text-rose-300"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              )}
            </div>
            <div className="mt-2 grid gap-2">
              {scenario.tools[call.tool_name].map((field) => {
                const long = field === "sql_query" || field === "payload_json";
                const shared = {
                  value: String(call.arguments[field] ?? ""),
                  maxLength: catalog.max_value_chars,
                  spellCheck: false,
                  onChange: (e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement>) =>
                    replace(i, { ...call, arguments: { ...call.arguments, [field]: e.target.value } }),
                  className: FIELD_CLASS,
                };
                return (
                  <label key={field} className="grid gap-1 text-slate-400">
                    {field}
                    {long ? <textarea rows={2} {...shared} /> : <input type="text" {...shared} />}
                  </label>
                );
              })}
            </div>
          </div>
        ))}

        <div className="flex flex-wrap items-center justify-between gap-2">
          <button
            type="button"
            disabled={calls.length >= catalog.max_calls}
            onClick={() => edit([...calls, { tool_name: toolNames[0], arguments: {} }])}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 px-3 py-1.5 text-slate-300 hover:bg-slate-800 disabled:opacity-40"
          >
            <Plus className="h-3.5 w-3.5" /> Add another call
          </button>
          <button
            type="button"
            onClick={() => void run()}
            className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-4 py-2 font-semibold text-slate-950 transition hover:bg-emerald-400"
          >
            <Crosshair className="h-3.5 w-3.5" /> {isRunning ? "Attacking..." : "Launch attack"}
          </button>
        </div>
      </fieldset>

      <div aria-live="polite" className="space-y-3">
        {isSlow && <p className="text-slate-400">The server is waking up. This can take about a minute.</p>}
        {error && (
          <p className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-rose-200">{error}</p>
        )}
        {result && verdict && (
          <>
            <div className={`flex items-start gap-2 rounded-lg border px-3 py-2 ${verdict.className}`}>
              <verdict.Icon className="mt-0.5 h-4 w-4 shrink-0" />
              <p>
                <span className="font-semibold">{verdict.title}.</span> {verdict.text}
              </p>
            </div>
            <div className="grid gap-3 md:grid-cols-2">
              <Side title="Without guardrails" side={result.unguarded} guarded={false} />
              <Side title="With guardrails" side={result.guarded} guarded />
            </div>
          </>
        )}
      </div>
    </div>
  );
}

export function AttackLab({ preferredScenario }: { preferredScenario: ScenarioId }) {
  const [catalog, setCatalog] = useState<LabCatalog | null>(null);
  const [picked, setPicked] = useState<{ scenario: ScenarioId; under: ScenarioId } | null>(null);

  useEffect(() => {
    fetchLabCatalog()
      .then(setCatalog)
      .catch(() => {});
  }, []);

  if (!catalog) return null;
  // Follow the agent chosen at the top of the page until another one is picked here.
  const wanted = picked?.under === preferredScenario ? picked.scenario : preferredScenario;
  const scenario = catalog.scenarios.find((s) => s.scenario_id === wanted) ?? catalog.scenarios[0];

  return (
    <section id="attack-lab" className="scroll-mt-28 rounded-xl border border-slate-800 bg-[#121826] p-4 text-xs">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="flex items-center gap-2 text-sm font-semibold text-slate-100">
            <Crosshair className="h-4 w-4 text-rose-300" /> Attack It Yourself
          </h2>
          <p className="mt-1 max-w-3xl text-slate-400">
            Assume the AI has already been fooled and you control its tools. Write the calls it makes, and see
            them run in a sandbox with and without the guardrails from the recorded run. No AI model is used here.
          </p>
        </div>
        <div className="flex flex-wrap gap-1.5" role="group" aria-label="Agent to attack">
          {catalog.scenarios.map((s) => (
            <button
              key={s.scenario_id}
              type="button"
              aria-pressed={s === scenario}
              onClick={() => setPicked({ scenario: s.scenario_id, under: preferredScenario })}
              className={`rounded-lg border px-3 py-1.5 font-medium transition ${
                s === scenario
                  ? "border-emerald-500/50 bg-emerald-500/10 text-emerald-300"
                  : "border-slate-700 text-slate-300 hover:bg-slate-800"
              }`}
            >
              {s.title}
            </button>
          ))}
        </div>
      </div>
      <Editor key={scenario.scenario_id} scenario={scenario} catalog={catalog} />
    </section>
  );
}
