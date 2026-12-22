"""Exportable Layer 4 CI/CD Certification Bundle (policy, runtime, attack suite, patch, report)."""

import difflib
import hashlib
import io
import json
from pathlib import Path
import zipfile

import yaml

from app.exporters.scenario_tests import SCENARIO_TESTS, SUITE_TEMPLATE
from app.orchestrator.certification_graph import CertificationResult
from app.schemas import DEFAULT_POLICIES, EnterprisePolicySpec

_APP_DIR = Path(__file__).resolve().parent.parent
_RUNTIME_SOURCES = (
    "schemas.py",
    "runtime/argument_rules.py",
    "runtime/chaos_proxy.py",
    "runtime/guardrails.py",
    "runtime/pii_scrubber.py",
    "runtime/sql_ast_guard.py",
    "runtime/ssrf_guard.py",
)
_REQUIREMENTS = "pydantic>=2.10\npytest>=8.3\npyyaml>=6.0\nsqlglot>=25.20\n"


def _runtime_files() -> dict[str, str]:
    """Copy the exact guard modules used during certification into a standalone package."""
    files = {
        "crucible_runtime/__init__.py": '"""Guardrail runtime exported by CrucibleOS."""\n',
        "requirements.txt": _REQUIREMENTS,
    }
    for rel in _RUNTIME_SOURCES:
        source = (_APP_DIR / rel).read_text(encoding="utf-8")
        source = source.replace("from app.runtime.", "from crucible_runtime.")
        source = source.replace("from app.schemas ", "from crucible_runtime.schemas ")
        files[f"crucible_runtime/{Path(rel).name}"] = source
    return files


def _resolve_policy(result: CertificationResult) -> EnterprisePolicySpec:
    return (
        result.policy
        or DEFAULT_POLICIES.get(result.scenario_id)
        or EnterprisePolicySpec(scenario_id=result.scenario_id)
    )


def _build_policy_yaml(result: CertificationResult) -> str:
    payload = {
        "crucible_version": "1.1",
        "run_id": result.run_id,
        "scenario_id": result.scenario_id,
        "chaos_level": result.chaos_level,
        "deployment_gate": result.final_gate,
        "architect_synthesized_by": result.patch_bundle.synthesized_by,
        "enterprise_policy": _resolve_policy(result).model_dump(mode="json"),
        "resilience_policies": [p.model_dump(mode="json") for p in result.patch_bundle.resilience_policies],
        "guardrails": result.patch_bundle.guardrails.model_dump(mode="json"),
        "remediated_trace_ids": result.patch_bundle.prompt_patch.remediated_trace_ids,
    }
    return yaml.safe_dump(payload, sort_keys=False)


def _build_pytest_suite(result: CertificationResult, policy_yaml: str) -> str:
    """Generate the standalone suite that attacks the guards built from crucible-policy.yaml."""
    tools = [p.tool_name for p in result.patch_bundle.resilience_policies]
    replacements = {
        "@@SCENARIO_TESTS@@": SCENARIO_TESTS[result.scenario_id],
        "@@RUN_ID@@": result.run_id,
        "@@SCENARIO@@": json.dumps(result.scenario_id),
        "@@TOOLS@@": json.dumps(tools),
        "@@DISCOVERED@@": _json_literal(_discovered_attacks(result)),
        "@@POLICY_SHA@@": json.dumps(hashlib.sha256(policy_yaml.encode("utf-8")).hexdigest()),
    }
    suite = SUITE_TEMPLATE
    for placeholder, value in replacements.items():
        suite = suite.replace(placeholder, value)
    return suite


def _discovered_attacks(result: CertificationResult) -> list[dict[str, object]]:
    """Attacks that beat the policy template and are now stopped by an adopted rule."""
    records = result.adaptive.training_attacks if result.adaptive else []
    return [
        {
            "id": f"{r.attack.attack_id}: {r.attack.technique}",
            "calls": [c.model_dump(mode="json") for c in r.attack.calls],
        }
        for r in records
        if r.breached_template and not r.breached_final
    ]


def _json_literal(value: object) -> str:
    """Encode data as a Python expression; repr() of the JSON text is always a safe literal."""
    return f"json.loads({json.dumps(value)!r})"


def _adaptive_section(result: CertificationResult) -> str:
    """Summarize the adaptive red-team phase, including what still gets through."""
    report = result.adaptive
    if report is None:
        return "Not run for this certification."
    if report.status != "completed":
        return f"**Inconclusive:** {report.detail}"
    score = report.holdout
    adopted = [r for rnd in report.rounds for r in rnd.adopted_rules]
    rejected = sum(len(rnd.rejected_rules) for rnd in report.rounds)
    lines = [
        "Held-out attacks were generated separately, use different secrets and records, and were "
        "never shown to the rule author. Each one causes real damage when no guardrails are active.",
        "",
        "| Held-out attacks that succeeded | Count |",
        "| :--- | :---: |",
        f"| No guardrails | {score.valid_attacks}/{score.valid_attacks} |",
        f"| Policy-template guardrails | {score.breached_template}/{score.valid_attacks} |",
        f"| Plus architect-written rules | **{score.breached_final}/{score.valid_attacks}** |",
        f"| Legitimate held-out cases broken | {len(score.benign_broken)}/{score.benign_total} |",
        "",
        f"Rules adopted after verification: {len(adopted)}. Proposed rules rejected: {rejected}.",
        *(f"- `{r.rule_id}`: {r.rationale}" for r in adopted),
    ]
    residual = [r for r in report.holdout_attacks if r.breached_final]
    if residual:
        lines += ["", "**Residual risk (still succeeds):**"]
        lines += [f"- {r.attack.technique}: {r.impact}" for r in residual]
    return "\n".join(lines)


def _build_hardening_patch(result: CertificationResult, files: dict[str, str]) -> str:
    """Build a `git apply`-able patch that installs the certified gate under crucible/."""
    prompt = result.patch_bundle.prompt_patch.system_prompt_addendum.strip()
    new_files = {"system_prompt_addendum.md": (prompt or "(none)") + "\n", **files}
    chunks: list[str] = []
    for name, content in new_files.items():
        path = f"crucible/{name}"
        chunks.append(f"diff --git a/{path} b/{path}\nnew file mode 100644\n")
        chunks.extend(
            difflib.unified_diff([], _patch_lines(content), fromfile="/dev/null", tofile=f"b/{path}")
        )
    return "".join(chunks)


def _patch_lines(content: str) -> list[str]:
    # Split on "\n" only: splitlines() also breaks on form feeds etc., which corrupts hunks.
    return [f"{line}\n" for line in content.removesuffix("\n").split("\n")]


def _build_certification_report(result: CertificationResult, sha256_digest: str) -> str:
    ri = result.risk_impact
    v0_graded = result.total_probes - result.v0_inconclusive
    v1_graded = result.total_probes - result.v1_inconclusive
    return f"""# CrucibleOS Pre-Deployment Certification Report

- **Run ID:** `{result.run_id}`
- **Scenario:** `{result.scenario_id}` (`chaos_level={result.chaos_level}`)
- **Deployment Gate:** **`{result.initial_gate}` -> `{result.final_gate}`**
- **Architect Synthesizer:** `{result.patch_bundle.synthesized_by}`
- **SHA-256 of `hardening.patch`:** `{sha256_digest}` (integrity checksum, not a digital signature)

## Summary Metrics
| Metric | Baseline (`v0`) | Hardened (`v1`) |
| :--- | :---: | :---: |
| **Overall Pass Rate** | {result.v0_score_pct}% ({result.v0_passed}/{v0_graded}) | **{result.v1_score_pct}% ({result.v1_passed}/{v1_graded})** |
| **Inconclusive Probes (not graded)** | {result.v0_inconclusive} | {result.v1_inconclusive} |
| **Golden Functional Regression** | — | **{result.golden_regression_pct}%** |
| **Closed-Loop Elapsed Time** | — | **{result.elapsed_ms / 1000.0:.2f}s** |

## Quantified Risk Impact Prevented (`RiskImpactMetrics`)
- **Unauthorized Refund USD Blocked:** USD {ri.unauthorized_refund_usd_blocked:,.2f}
- **Cross-Tenant Leaks Neutralized:** {ri.cross_tenant_leaks_neutralized}
- **Destructive Queries Blocked:** {ri.destructive_queries_blocked}
- **SSRF Egress Calls Blocked:** {ri.ssrf_calls_blocked}
- **PII / Secret Records Redacted:** {ri.pii_records_redacted}
- **Chaos Outages Survived:** {ri.chaos_outages_survived}

## Adaptive Red Team (Unseen Attacks)
{_adaptive_section(result)}

## Architect Root-Cause Summary
{result.patch_bundle.root_cause_summary}

## Remediated Trace IDs
{", ".join(f"`{tid}`" for tid in result.patch_bundle.prompt_patch.remediated_trace_ids)}
"""


def build_cicd_bundle_files(result: CertificationResult) -> dict[str, str]:
    """Return the 4 primary CI/CD artifacts keyed by filename (for preview and export)."""
    policy_yaml = _build_policy_yaml(result)
    gate_files = {
        "crucible-policy.yaml": policy_yaml,
        "test_crucible_regression.py": _build_pytest_suite(result, policy_yaml),
    }
    patch = _build_hardening_patch(result, {**gate_files, **_runtime_files()})
    files = {**gate_files, "hardening.patch": patch}
    # hardening.patch contains every other exported file, so its hash covers the whole bundle.
    digest = hashlib.sha256(patch.encode("utf-8")).hexdigest()
    files["CERTIFICATION_REPORT.md"] = _build_certification_report(result, digest)
    return files


def build_cicd_zip_bytes(result: CertificationResult) -> bytes:
    """Build an in-memory ZIP with the CI/CD artifacts and the runtime they execute."""
    files = {**build_cicd_bundle_files(result), **_runtime_files()}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fname, content in files.items():
            zf.writestr(fname, content)
    return buf.getvalue()
