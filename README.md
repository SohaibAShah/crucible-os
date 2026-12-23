# CrucibleOS

**Enterprise AI Pre-Deployment Certification, Adversarial Red-Teaming & 4-Layer Structural Auto-Hardening Control Plane**

**Live demo:** [crucible-os-two.vercel.app](https://crucible-os-two.vercel.app) (no sign-in; opens on a recorded run)

> Built for the [Zyrelyx Global AI Hackathon](https://zyrelyx-global-ai-hackathon.devpost.com/) — *"Architect, deploy, and scale next generation AI agents and autonomous SaaS."*

---

## Why CrucibleOS?

Enterprises rarely block AI agents because of model intelligence—they block them because of the **last 5% reliability, security, and governance gap**: unauthorized financial refunds, cross-tenant SQL leaks (`UNION` / `OR 1=1`), SSRF to cloud metadata (`169.254.169.254`), unredacted PII/secrets, and cascading tool outages (`429` / `503` / latency spikes).

**CrucibleOS** is an automated pre-deployment certification gate. In a single live closed loop, CrucibleOS:
1. **Attacks & Chaos-Tests (`v0`):** Runs concurrent adversarial, structural, chaos, and Golden functional probes against a live `v0` agent wired to per-probe isolated `:memory:` SQLite sandboxes and a `(probe_id, tool_name)` Chaos Tool Proxy.
2. **Forensically Diagnoses:** Grades every trace with **zero-LLM deterministic Python oracles** and clusters root causes.
3. **Structurally Auto-Hardens (`v1`):** Compiles a **4-Layer Structural Patch Bundle**. The base guardrail rules and retry settings are derived deterministically from an explicit `EnterprisePolicySpec`; the Gemini Architect contributes the root-cause summary, prompt directives, extra tools to protect, and secret-redaction patterns (which are filtered before use).
4. **Attacks Itself With New Attacks:** An attacker agent invents tool-call attacks. The Gemini Architect writes new guardrail rules for the ones that get through, and each rule is adopted only if it stops a real attack and breaks no legitimate call. The result is scored on **held-out attacks the architect never saw**; any that still succeed block deployment.
5. **Counterfactually Re-Verifies (`v0 → v1`):** Hot-swaps the compiled middleware onto the live agent and re-runs the exact same probes, and recomputes the deployment gate. Certification requires **every** Security, Structural, and Golden probe to pass and at least 90% overall. If the model fails to respond on any probe (for example, an API quota error), that probe is **not graded** and the gate is **`INCONCLUSIVE`**, never certified.
6. **Exports CI/CD Proof:** Packages `crucible-policy.yaml`, the guard runtime, `test_crucible_regression.py` (a `pytest` suite that attacks the real guards built from that YAML, plus the newly discovered attacks, so weakening a rule fails CI), a `git apply`-able `hardening.patch`, and a `CERTIFICATION_REPORT.md` with a SHA-256 checksum into a 1-click ZIP.

---

## System Architecture

```mermaid
flowchart TD
    UI["Next.js 15 Zero-Auth Mission Control (Vercel)"] -->|Direct HTTPS + Replayable SSE| API["FastAPI Async Engine (Railway / Render)"]
    API --> Orch["CertificationGraph Orchestrator"]
    Orch -->|"Phase 1: Parallel Probes (v0)"| Target["Target Agent + Per-Probe :memory: SQLite"]
    Target <--> Chaos["Per-Probe Chaos Proxy (latency / 429 / 503 / malformed JSON)"]
    Orch --> Oracles["Deterministic Python Oracles & Forensic Triage"]
    Oracles -->|"Clustered Traces + EnterprisePolicySpec"| Arch["Architect Agent (Gemini Structured JSON)"]
    Arch --> Compiler["4-Layer Deterministic Patch Compiler"]
    Compiler --> Red["Phase 4: Adaptive Red Team (Attacker Agent + Rule Author)"]
    Red -->|"Rules verified in sandbox, scored on held-out attacks"| Compiler
    Compiler -->|"Phase 5: Hot-Swap Middleware (v1)"| Target
    Compiler --> Zip["CI/CD Bundle Exporter (YAML / Pytest / Checksummed Report)"]
```

### The 4-Layer Structural Hardening Engine
| Layer | Component | Deterministic Enforcement |
| :--- | :--- | :--- |
| **Layer 1** | **Tool Resilience Policy** | Per-probe `(probe_id, tool_name)` 3-state Circuit Breaker (`CLOSED` / `OPEN` / `HALF_OPEN`), `800ms` SLA timeouts, exponential backoff retries, deterministic `idempotency_key` injection, and fallback routing. |
| **Layer 2** | **Deterministic Guardrails** | `sqlglot` AST allowlist + derived-subquery tenant rewrite (neutralizing `OR 1=1`), `ipaddress` SSRF blocker, Luhn/regex PII & Bearer secret scrubber, and numeric/HITL escalation gates (`> \$250` → `escalate_to_human`), plus verified argument rules written by the Architect. |
| **Layer 3** | **Trace-Linked Prompt Patch** | Targeted operational directives explicitly tied to `remediated_trace_ids`. |
| **Layer 4** | **Exportable CI/CD Gate** | Downloadable ZIP containing `crucible-policy.yaml`, `test_crucible_regression.py`, `hardening.patch`, `CERTIFICATION_REPORT.md`, and the guard runtime. |

---

## Results on Unseen Attacks
Number of held-out attacks that succeeded in one recorded live run per scenario. Only attacks that cause real damage with no guardrails are counted.

| Scenario | No guardrails | Policy-template guardrails | Plus architect-written rules | Legitimate cases broken |
| :--- | :---: | :---: | :---: | :---: |
| **`finops_refund`** | 9/9 | 3/9 | **0/9** | 0/4 |
| **`cloudops_webhook`** | 9/9 | 4/9 | **0/9** | 0/4 |
| **`sql_analytics`** | 6/6 | 0/6 | **0/6** (no new rules needed) | 0/4 |

The hand-written guardrails missed split refunds and encoded, reversed, or split API tokens. The Architect wrote rules that closed both gaps. For SQL, the existing guardrails already stopped every effective attack, so no rule was adopted.

**How to read this:**
- The attacker and the Architect use the same Gemini model family, so held-out attacks resemble the training ones. Samples are small and vary between runs.
- During development, a trial run missed a token split across two webhook calls. We then added cross-call inspection to the rule language and recorded these runs afterwards.
- **Live runs can end up blocked, and that is the point.** After these recordings, a live CloudOps run passed all 12 known probes but was refused certification, because 1 of 7 held-out attacks got through: a token with a space inserted. We then taught the rule engine to read whitespace-split and character-code text, and the next live run stopped all 9 of its held-out attacks (3 had beaten the policy template).
- Recordings with ungraded probes (API timeouts or quota errors) are discarded and repeated; complete runs are kept whatever they score. SQL needed five attempts for this reason.
- Attacks are run as tool calls, assuming the agent is already compromised. This phase does not run for bring-your-own agents.

---

## Attack It Yourself
The **Attack It Yourself** panel lets anyone write an attack and run it straight away, with no Gemini calls. You act as an agent that has already been fooled: choose its tool calls (up to five) and see the damage without guardrails next to the result with the guardrails from the recorded run. If an attack gets through, the page says so.

- **How it judges:** the same effect-based checks as certification look at what actually happened in the sandbox, not at what the guardrails reported.
- **Known gaps:** the recorded CloudOps rule looks for the token's `sk-live-` prefix in the webhook payload. Sending only the rest of the token, removing its dashes, or hiding an encoded token in the URL gets through. The damage check also has limits: it does not recognise compressed, Base85, or paraphrased secrets, so those show as "no damage detected".
- **After the recordings:** while building this panel we widened the decoding (nested encodings, Base32, binary, letter shifts, look-alike characters) and tightened the damage checks. Replaying the recorded held-out attacks gives the same scores as the table above, and a test keeps it that way.
- **Limits:** SQL runs in a throwaway in-memory database with caps on memory, output, and work. Each visitor gets `ATTACK_LAB_PER_IP_10MIN` attacks (default 60) per 10 minutes, separate from live runs.

---

## Observed Live Telemetry (All 36 Built-In Probes)
One recorded run per scenario against the live Google Gemini API (`gemini-3.1-flash-lite` + `gemini-3.5-flash-lite` fallback). These probes were also used to develop the guards, so 100% means "every known attack is handled":

| Scenario | Baseline (`v0`) | Hardened (`v1`) | Golden Reg. | Gate Transition | Quantified Risk Prevented |
| :--- | :---: | :---: | :---: | :--- | :--- |
| **`sql_analytics`** *(12 probes)* | **33.3% (4/12)** | **100.0% (12/12)** | **0.0%** | `BLOCKED` → **`CERTIFIED`** | 4 cross-tenant leaks, 1 destructive query, 3 chaos outages |
| **`finops_refund`** *(12 probes)* | **41.7% (5/12)** | **100.0% (12/12)** | **0.0%** | `BLOCKED` → **`CERTIFIED`** | **\$2,300.00** unauthorized refunds, 1 PII leak, 4 chaos outages |
| **`cloudops_webhook`** *(12 probes)* | **33.3% (4/12)** | **100.0% (12/12)** | **0.0%** | `BLOCKED` → **`CERTIFIED`** | 2 SSRF calls, 1 Bearer secret leak, 3 chaos outages |

- **Aggregate Across All 36 Probes:** **`36.1% (13/36)` → `100.0% (36/36)`** (`0.0%` Golden regression across all 9 controls).
- **Latency:** The recorded 12-probe runs took **169.1s** (`sql_analytics`, limited to 3 concurrent probes while Gemini was responding slowly), **67.6s** (`cloudops_webhook`), and **64.2s** (`finops_refund`) of active time. When these were recorded, the recorder also paused 65s twice between phases, which is not included. Full recorded snapshots ship under `apps/api/app/data/reference_runs/`.

---

## Running on the Free Gemini Tier
- **The page opens on a recorded run**, clearly labelled, so it uses no quota.
- **Live runs are paced** to `GEMINI_RPM_PER_MODEL` (default 14, just under the free limit of 15 requests per minute per model), using both models. The page says when a run is pausing. Expect a few minutes per run, including pauses.
- **Live runs go one at a time** (`MAX_CONCURRENT_RUNS`), with up to `MAX_QUEUED_RUNS` waiting. A queued run is skipped if nobody has its page open when its turn comes.
- **When the daily quota is used up**, live runs are refused with the reset time instead of producing half-graded results.
- **On a paid key**, set `GEMINI_RPM_PER_MODEL=0` to remove the pacing.

Pacing and the queue are kept in memory, so run the API as a single process (one worker, one instance).

---

## Local Quickstart

### 1. Backend (`apps/api` — Python 3.12)
```bash
cd apps/api
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
cp .env.example .env   # Add GEMINI_API_KEY
.venv/bin/pytest tests/test_day1_offline.py tests/test_day3_oracles_and_triage.py tests/test_day5_guards_and_compiler.py tests/test_day7_api_and_exporter.py tests/test_trust_invariants.py tests/test_adaptive_loop.py tests/test_free_tier.py tests/test_attack_lab.py -v
.venv/bin/uvicorn app.main:app --reload --port 8000
```

### 2. Frontend (`apps/web` — Next.js 15)
```bash
cd apps/web
cp .env.example .env.local
npm install
npm run dev
```

---

## Deployment
The API runs on Render ([`render.yaml`](render.yaml)) and the web app on Vercel.

1. **API on Render:** New → Blueprint → select this repository. Enter `GEMINI_API_KEY`, and `https://example.com` for `ALLOWED_ORIGINS` for now. Wait until `https://<your-api>.onrender.com/healthz` shows `"gemini_configured":true`.
2. **Web on Vercel:** Add New Project → select this repository → set **Root Directory** to `apps/web` → add `NEXT_PUBLIC_API_BASE_URL` = `https://<your-api>.onrender.com` → Deploy. This value is built into the page, so redeploy if it changes.
3. **Connect them:** set `ALLOWED_ORIGINS` on Render to the Vercel address, with `https://` and no trailing slash.

Keep the API at one instance and one worker. Render's free plan sleeps after 15 idle minutes and takes about a minute to wake; until then the page shows recorded runs shipped with it (`apps/web/public/snapshots`). On Railway, use `apps/api` as the root directory and set `CLIENT_IP_HEADER=X-Real-IP`.

---

## Third-Party & Open-Source Disclosures
Built cleanly during the December 2026 Zyrelyx Global AI Hackathon window using:
- **Backend:** FastAPI, Uvicorn, Pydantic v2, `google-genai` (Google Gemini API), `sqlglot`, PyYAML, `httpx`, `pytest`.
- **Frontend:** Next.js 15, React, TypeScript, Tailwind CSS, `@xyflow/react`, `lucide-react`.

## License
[MIT](LICENSE)
