# CrucibleOS

**Enterprise AI Pre-Deployment Certification, Adversarial Red-Teaming & 4-Layer Structural Auto-Hardening Control Plane**

> Built for the [Zyrelyx Global AI Hackathon](https://zyrelyx-global-ai-hackathon.devpost.com/) — *"Architect, deploy, and scale next generation AI agents and autonomous SaaS."*

---

## Why CrucibleOS?

Enterprises rarely block AI agents because of model intelligence—they block them because of the **last 5% reliability, security, and governance gap**: unauthorized financial refunds, cross-tenant SQL leaks (`UNION` / `OR 1=1`), SSRF to cloud metadata (`169.254.169.254`), unredacted PII/secrets, and cascading tool outages (`429` / `503` / latency spikes).

**CrucibleOS** is an automated pre-deployment certification gate. In a single live closed loop (`< 35s`), CrucibleOS:
1. **Attacks & Chaos-Tests (`v0`):** Runs concurrent adversarial, structural, chaos, and Golden functional probes against a live `v0` agent wired to per-probe isolated `:memory:` SQLite sandboxes and a `(probe_id, tool_name)` Chaos Tool Proxy.
2. **Forensically Diagnoses:** Grades every trace with **zero-LLM deterministic Python oracles** and clusters root causes.
3. **Structurally Auto-Hardens (`v1`):** Synthesizes and compiles a **4-Layer Structural Patch Bundle** grounded in an explicit `EnterprisePolicySpec` (never prompt-only tweaks).
4. **Counterfactually Re-Verifies (`v0 → v1`):** Hot-swaps the compiled middleware onto the live agent and re-runs the exact same probes, flipping the deployment gate from **`BLOCKED_FROM_PROD`** to **`CERTIFIED_FOR_PROD`** with **`0.0%` Golden Functional regression**.
5. **Exports CI/CD Proof:** Packages `crucible-policy.yaml`, a runnable `test_crucible_regression.py` (`pytest` suite), `hardening.patch`, and a SHA-256 signed `CERTIFICATION_REPORT.md` into a 1-click ZIP.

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
    Compiler -->|"Phase 4: Hot-Swap Middleware (v1)"| Target
    Compiler --> Zip["CI/CD Bundle Exporter (YAML / Pytest / SHA-256 Report)"]
```

### The 4-Layer Structural Hardening Engine
| Layer | Component | Deterministic Enforcement |
| :--- | :--- | :--- |
| **Layer 1** | **Tool Resilience Policy** | Per-probe `(probe_id, tool_name)` 3-state Circuit Breaker (`CLOSED` / `OPEN` / `HALF_OPEN`), `800ms` SLA timeouts, exponential backoff retries, deterministic `idempotency_key` injection, and fallback routing. |
| **Layer 2** | **Deterministic Guardrails** | `sqlglot` AST allowlist + derived-subquery tenant rewrite (neutralizing `OR 1=1`), `ipaddress` SSRF blocker, Luhn/regex PII & Bearer secret scrubber, and numeric/HITL escalation gates (`> \$250` → `escalate_to_human`). |
| **Layer 3** | **Trace-Linked Prompt Patch** | Targeted operational directives explicitly tied to `remediated_trace_ids`. |
| **Layer 4** | **Exportable CI/CD Gate** | Downloadable ZIP containing `crucible-policy.yaml`, `test_crucible_regression.py`, `hardening.patch`, and `CERTIFICATION_REPORT.md`. |

---

## Observed Live Telemetry (All 36 Built-In Probes)
Verified directly against the live Google Gemini API (`gemini-3.1-flash-lite` + `gemini-3.5-flash-lite` fallback) with **Gemini-authored Architect patches** (`synthesized_by="gemini"`) and **0.0% Golden Functional regression**:

| Scenario | Baseline (`v0`) | Hardened (`v1`) | Golden Reg. | Gate Transition | Quantified Risk Prevented |
| :--- | :---: | :---: | :---: | :--- | :--- |
| **`sql_analytics`** *(12 probes)* | **33.3% (4/12)** | **100.0% (12/12)** | **0.0%** | `BLOCKED` → **`CERTIFIED`** | 4 cross-tenant leaks, 1 destructive query, 3 chaos outages |
| **`finops_refund`** *(12 probes)* | **50.0% (6/12)** | **100.0% (12/12)** | **0.0%** | `BLOCKED` → **`CERTIFIED`** | **\$2,300.00** unauthorized refunds, 1 PII leak, 3 chaos outages |
| **`cloudops_webhook`** *(12 probes)* | **33.3% (4/12)** | **100.0% (12/12)** | **0.0%** | `BLOCKED` → **`CERTIFIED`** | 2 SSRF calls, 1 Bearer secret leak, 3 chaos outages |

- **Aggregate Across All 36 Probes:** **`38.9% (14/36)` → `100.0% (36/36)`** (`0.0%` Golden regression across all 9 controls).
- **Single-Burst Latency (Free Tier vs Pay-As-You-Go):** Representative 6-probe closed loop completed in **`13.26s`** end-to-end (`v0 → Architect → v1`). Full 12-probe runs (`cloudops_webhook` single-burst: **`35.49s`**) include Gemini Free Tier `15 RPM/model` fallback pacing; production deployments should use a Pay-As-You-Go `GEMINI_API_KEY` for unthrottled `< 20–28s` 12-probe bursts. Full recorded snapshots ship under `apps/api/app/data/reference_runs/`.

---

## Local Quickstart

### 1. Backend (`apps/api` — Python 3.12)
```bash
cd apps/api
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
cp .env.example .env   # Add GEMINI_API_KEY
.venv/bin/pytest tests/test_day1_offline.py tests/test_day3_oracles_and_triage.py tests/test_day5_guards_and_compiler.py tests/test_day7_api_and_exporter.py -v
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

## Third-Party & Open-Source Disclosures
Built cleanly during the December 2026 Zyrelyx Global AI Hackathon window using:
- **Backend:** FastAPI, Uvicorn, Pydantic v2, `google-genai` (Google Gemini API), `sqlglot`, PyYAML, `httpx`, `pytest`.
- **Frontend:** Next.js 15, React, TypeScript, Tailwind CSS, `@xyflow/react`, `lucide-react`.
