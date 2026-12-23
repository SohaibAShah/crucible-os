import type {
  ByoMcpConfig,
  ByoPreset,
  CertificationResult,
  LabCall,
  LabCatalog,
  LabResult,
  ReferenceRunResponse,
  ScenarioId,
  ScenarioInfo,
} from "@/types/crucible";

export const API_BASE_URL =
  process.env.NEXT_PUBLIC_API_BASE_URL?.replace(/\/$/, "") || "http://localhost:8000";

/** Long enough for a running API to answer, short enough that a sleeping one is not noticed. */
const SNAPSHOT_FALLBACK_MS = 3000;

/**
 * Load JSON from the API, or from the copy shipped with the page if the API is slow or down.
 * The recorded data is the same in both places; the API request still wakes a sleeping backend.
 */
async function fetchWithSnapshot<T>(path: string, snapshot: string): Promise<T> {
  const load = async (url: string, init: RequestInit): Promise<T> => {
    const res = await fetch(url, init);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return res.json();
  };
  const live = load(`${API_BASE_URL}${path}`, { cache: "no-store" });
  const timeout = new Promise<never>((_, reject) =>
    setTimeout(() => reject(new Error("API is slow to respond")), SNAPSHOT_FALLBACK_MS)
  );
  try {
    return await Promise.race([live, timeout]);
  } catch {
    return load(`/snapshots/${snapshot}.json`, {}).catch(() => live);
  }
}

export async function fetchScenarios(): Promise<{
  scenarios: ScenarioInfo[];
  byo_presets: ByoPreset[];
}> {
  return fetchWithSnapshot("/api/v1/scenarios", "scenarios");
}

export async function startCertification(params: {
  scenario_id: ScenarioId;
  chaos_level: "standard" | "aggressive";
  byo_config?: ByoMcpConfig;
}): Promise<{
  run_id: string;
  stream_url: string;
  result_url: string;
  artifacts_url: string;
}> {
  const res = await fetch(`${API_BASE_URL}/api/v1/certifications`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(params),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
    throw new Error(err.detail || `Failed to start certification (${res.status})`);
  }
  return res.json();
}

export async function fetchCertificationResult(runId: string): Promise<CertificationResult> {
  const res = await fetch(`${API_BASE_URL}/api/v1/certifications/${runId}/result`, {
    cache: "no-store",
  });
  if (!res.ok) {
    throw new Error(`Result not ready (${res.status})`);
  }
  return res.json();
}

export async function fetchArtifactsPreview(
  runId: string
): Promise<{ run_id: string; files: Record<string, string> }> {
  const res = await fetch(`${API_BASE_URL}/api/v1/certifications/${runId}/artifacts-preview`, {
    cache: "no-store",
  });
  if (!res.ok) {
    throw new Error(`Artifact preview unavailable (${res.status})`);
  }
  return res.json();
}

export async function fetchReferenceRun(scenarioId: ScenarioId): Promise<ReferenceRunResponse> {
  return fetchWithSnapshot(`/api/v1/reference-runs/${scenarioId}`, scenarioId);
}

export async function fetchLabCatalog(): Promise<LabCatalog> {
  return fetchWithSnapshot("/api/v1/attack-lab", "attack_lab");
}

export async function runLabAttack(scenarioId: ScenarioId, calls: LabCall[]): Promise<LabResult> {
  const res = await fetch(`${API_BASE_URL}/api/v1/attack-lab`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ scenario_id: scenarioId, calls }),
  });
  if (!res.ok) {
    const detail = (await res.json().catch(() => null))?.detail;
    const text = typeof detail === "string" ? detail : detail?.[0]?.msg;
    throw new Error(text || `The attack could not be run (HTTP ${res.status}).`);
  }
  return res.json();
}

export function getArtifactsZipUrl(runId: string): string {
  return `${API_BASE_URL}/api/v1/certifications/${runId}/artifacts.zip`;
}

export function subscribeToRunStream(
  streamUrl: string,
  onEvent: (eventType: string, data: Record<string, unknown>, seqId: number, ts: string) => void,
  onFatalError: (err: Event) => void
): EventSource {
  const fullUrl = streamUrl.startsWith("http") ? streamUrl : `${API_BASE_URL}${streamUrl}`;
  const es = new EventSource(fullUrl);

  const eventNames = [
    "run.queued",
    "run.waiting",
    "run.started",
    "dag.node_state",
    "probe.started",
    "probe.tool_call",
    "probe.chaos_injected",
    "probe.verdict",
    "triage.clustered",
    "architect.patch_compiled",
    "adaptive.round",
    "adaptive.completed",
    "run.certified",
    "run.error",
  ];

  for (const name of eventNames) {
    es.addEventListener(name, (rawEvent) => {
      const msg = rawEvent as MessageEvent<string>;
      try {
        const parsed = JSON.parse(msg.data) as {
          seq_id?: number;
          timestamp_utc?: string;
          payload?: Record<string, unknown>;
        };
        onEvent(name, parsed.payload || {}, parsed.seq_id || 0, parsed.timestamp_utc || "");
      } catch {
        // Ignore malformed frame
      }
    });
  }

  // Allow native EventSource auto-reconnect with Last-Event-ID while CONNECTING;
  // only escalate fatal errors once CLOSED.
  es.onerror = (err) => {
    if (es.readyState === EventSource.CLOSED) {
      onFatalError(err);
    }
  };
  return es;
}
