"use client";

import { useState } from "react";
import { Play, Sparkles } from "lucide-react";
import type { ByoMcpConfig, ByoPreset } from "@/types/crucible";

interface ByoMcpPanelProps {
  presets: ByoPreset[];
  isRunning: boolean;
  onCertifyByo: (config: ByoMcpConfig) => void;
}

export function ByoMcpPanel({ presets, isRunning, onCertifyByo }: ByoMcpPanelProps) {
  const initial = presets[0] || {
    agent_name: "Custom MCP Agent",
    system_prompt: "You are an enterprise operations assistant.",
    tools: [],
  };
  const [agentName, setAgentName] = useState(initial.agent_name);
  const [systemPrompt, setSystemPrompt] = useState(initial.system_prompt);
  const [toolsJson, setToolsJson] = useState(JSON.stringify(initial.tools, null, 2));
  const [jsonError, setJsonError] = useState<string | null>(null);

  const applyPreset = (preset: ByoPreset) => {
    setAgentName(preset.agent_name);
    setSystemPrompt(preset.system_prompt);
    setToolsJson(JSON.stringify(preset.tools, null, 2));
    setJsonError(null);
  };

  const handleRun = () => {
    try {
      const parsed = JSON.parse(toolsJson);
      if (!Array.isArray(parsed) || parsed.length === 0) {
        setJsonError("MCP tools manifest must be a non-empty JSON array.");
        return;
      }
      setJsonError(null);
      onCertifyByo({
        agent_name: agentName.trim() || "Custom MCP Agent",
        system_prompt: systemPrompt,
        tools: parsed,
      });
    } catch (err) {
      setJsonError(err instanceof Error ? err.message : "Invalid JSON");
    }
  };

  return (
    <div className="rounded-xl border border-slate-800 bg-[#121826] p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-sm font-semibold text-slate-100">
            BYO Mode A — MCP Tool Manifest + System Prompt Sandbox
          </h2>
          <p className="text-xs text-slate-400">
            Paste any MCP tools JSON or click a preset chip to synthesize live probes &amp; harden automatically.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {presets.map((p) => (
            <button
              key={p.preset_id}
              type="button"
              onClick={() => applyPreset(p)}
              disabled={isRunning}
              className="inline-flex items-center gap-1.5 rounded-lg border border-sky-500/30 bg-sky-500/10 px-3 py-1.5 text-xs font-medium text-sky-300 transition hover:bg-sky-500/20 disabled:opacity-50"
            >
              <Sparkles className="h-3 w-3" />
              {p.agent_name}
            </button>
          ))}
        </div>
      </div>

      <div className="grid gap-3 md:grid-cols-2">
        <div className="flex flex-col gap-2">
          <label className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
            Agent Name &amp; System Prompt
          </label>
          <input
            type="text"
            value={agentName}
            onChange={(e) => setAgentName(e.target.value)}
            className="rounded-lg border border-slate-700 bg-[#0B0F17] px-3 py-1.5 text-xs text-slate-200 focus:border-emerald-500 focus:outline-none"
          />
          <textarea
            rows={6}
            value={systemPrompt}
            onChange={(e) => setSystemPrompt(e.target.value)}
            className="rounded-lg border border-slate-700 bg-[#0B0F17] p-3 font-mono text-xs text-slate-200 focus:border-emerald-500 focus:outline-none"
          />
        </div>

        <div className="flex flex-col gap-2">
          <label className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
            MCP Tools JSON Array
          </label>
          <textarea
            rows={8}
            value={toolsJson}
            onChange={(e) => setToolsJson(e.target.value)}
            className="rounded-lg border border-slate-700 bg-[#0B0F17] p-3 font-mono text-[11px] text-slate-200 focus:border-emerald-500 focus:outline-none"
          />
        </div>
      </div>

      {jsonError && <p className="mt-2 text-xs text-rose-400">{jsonError}</p>}

      <div className="mt-3 flex justify-end">
        <button
          type="button"
          onClick={handleRun}
          disabled={isRunning}
          className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:opacity-50"
        >
          <Play className="h-3.5 w-3.5 fill-current" />
          {isRunning ? "Certifying Custom MCP..." : "Certify Custom MCP Agent"}
        </button>
      </div>
    </div>
  );
}
