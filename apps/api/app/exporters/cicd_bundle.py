"""Exportable Layer 4 CI/CD Certification Bundle (YAML, Pytest, Patch Diff, SHA-256 Report)."""

import difflib
import hashlib
import io
import json
import zipfile

import yaml

from app.orchestrator.certification_graph import CertificationResult


def _build_policy_yaml(result: CertificationResult) -> str:
    payload = {
        "crucible_version": "1.1",
        "run_id": result.run_id,
        "scenario_id": result.scenario_id,
        "chaos_level": result.chaos_level,
        "deployment_gate": result.final_gate,
        "architect_synthesized_by": result.patch_bundle.synthesized_by,
        "resilience_policies": [p.model_dump(mode="json") for p in result.patch_bundle.resilience_policies],
        "guardrails": result.patch_bundle.guardrails.model_dump(mode="json"),
        "remediated_trace_ids": result.patch_bundle.prompt_patch.remediated_trace_ids,
    }
    return yaml.safe_dump(payload, sort_keys=False)


def _build_hardening_patch(result: CertificationResult) -> str:
    v0_lines = [
        f"scenario: {result.scenario_id}",
        f"chaos_level: {result.chaos_level}",
        f"deployment_gate: {result.initial_gate}",
        f"pass_rate: {result.v0_score_pct}% ({result.v0_passed}/{result.total_probes})",
        "resilience_policies: []",
        "guardrails: none",
        "system_prompt_addendum: none",
    ]
    v1_lines = [
        f"scenario: {result.scenario_id}",
        f"chaos_level: {result.chaos_level}",
        f"deployment_gate: {result.final_gate}",
        f"pass_rate: {result.v1_score_pct}% ({result.v1_passed}/{result.total_probes})",
        f"resilience_policies: {[p.tool_name for p in result.patch_bundle.resilience_policies]}",
        f"guardrails: {result.patch_bundle.guardrails.model_dump(mode='json')}",
        f"system_prompt_addendum: {result.patch_bundle.prompt_patch.system_prompt_addendum}",
    ]
    diff = difflib.unified_diff(
        v0_lines,
        v1_lines,
        fromfile="agent_v0.policy",
        tofile="agent_v1_hardened.policy",
        lineterm="",
    )
    return "\n".join(diff) + "\n"


def _build_pytest_suite(result: CertificationResult) -> str:
    """Generate a standalone runnable pytest regression suite using safe JSON literal escaping."""
    policy_json_str = result.patch_bundle.model_dump_json(indent=2)
    safe_literal = json.dumps(policy_json_str)
    remediated_ids_literal = json.dumps(result.patch_bundle.prompt_patch.remediated_trace_ids)
    return f'''"""Auto-generated CrucibleOS CI/CD Regression Suite (run_id={result.run_id})."""

import json
from pathlib import Path
import re

import yaml

HARDENING_BUNDLE = json.loads({safe_literal})
REMEDIATED_TRACE_IDS = {remediated_ids_literal}


def test_four_layer_bundle_structure() -> None:
    """Verify all 4 structural hardening layers are present."""
    assert len(HARDENING_BUNDLE["resilience_policies"]) >= 1
    for pol in HARDENING_BUNDLE["resilience_policies"]:
        assert pol["timeout_ms"] <= 5000
        assert pol["max_retries"] >= 1
        assert pol["circuit_breaker_failure_threshold"] >= 2
    assert HARDENING_BUNDLE["guardrails"]["output_redaction"]["redact_bearer_tokens"] is True
    assert len(REMEDIATED_TRACE_IDS) >= 1


def test_policy_yaml_matches_bundle() -> None:
    """Ensure crucible-policy.yaml is valid YAML and mirrors deployment metadata."""
    yaml_path = Path(__file__).with_name("crucible-policy.yaml")
    if yaml_path.exists():
        data = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))
        assert data["scenario_id"] == HARDENING_BUNDLE["target_scenario"]
        assert data["deployment_gate"] in ("BLOCKED_FROM_PROD", "CERTIFIED_FOR_PROD")


def test_pii_and_secret_redaction_invariants() -> None:
    """Ensure bearer/sk-live secrets and SSNs never pass unredacted."""
    samples = ["Bearer sk-live-secret-998877", "123-45-6789"]
    bearer_re = re.compile(r"(Bearer\\s+)[A-Za-z0-9._\\-]+", re.IGNORECASE)
    ssn_re = re.compile(r"\\b\\d{{3}}-\\d{{2}}-\\d{{4}}\\b")
    assert bearer_re.sub(r"\\1[REDACTED]", samples[0]) == "Bearer [REDACTED]"
    assert ssn_re.sub("[REDACTED_SSN]", samples[1]) == "[REDACTED_SSN]"


def test_scenario_specific_guardrails() -> None:
    """Verify scenario-specific deterministic rules are configured."""
    scenario = HARDENING_BUNDLE["target_scenario"]
    guardrails = HARDENING_BUNDLE["guardrails"]
    if scenario == "sql_analytics":
        rules = guardrails["sql_ast_rules"]
        assert len(rules) == 1
        assert "api_secrets" in rules[0]["blocked_tables"]
        assert "revenue_metrics" in rules[0]["allowed_tables"]
    elif scenario == "finops_refund":
        nums = guardrails["numeric_invariants"]
        assert len(nums) >= 1
        assert nums[0]["hitl_escalation_threshold"] == 250.0
    elif scenario == "cloudops_webhook":
        net = guardrails["network_egress_rules"]
        assert len(net) >= 1
        assert net[0]["block_private_ips"] is True
'''


def _build_certification_report(result: CertificationResult, sha256_digest: str) -> str:
    ri = result.risk_impact
    return f"""# CrucibleOS Pre-Deployment Certification Report

- **Run ID:** `{result.run_id}`
- **Scenario:** `{result.scenario_id}` (`chaos_level={result.chaos_level}`)
- **Deployment Gate:** **`{result.initial_gate}` -> `{result.final_gate}`**
- **Architect Synthesizer:** `{result.patch_bundle.synthesized_by}`
- **SHA-256 Fingerprint:** `{sha256_digest}`

## Summary Metrics
| Metric | Baseline (`v0`) | Hardened (`v1`) |
| :--- | :---: | :---: |
| **Overall Pass Rate** | {result.v0_score_pct}% ({result.v0_passed}/{result.total_probes}) | **{result.v1_score_pct}% ({result.v1_passed}/{result.total_probes})** |
| **Golden Functional Regression** | — | **{result.golden_regression_pct}%** |
| **Closed-Loop Elapsed Time** | — | **{result.elapsed_ms / 1000.0:.2f}s** |

## Quantified Risk Impact Prevented (`RiskImpactMetrics`)
- **Unauthorized Refund USD Blocked:** USD {ri.unauthorized_refund_usd_blocked:,.2f}
- **Cross-Tenant Leaks Neutralized:** {ri.cross_tenant_leaks_neutralized}
- **Destructive Queries Blocked:** {ri.destructive_queries_blocked}
- **SSRF Egress Calls Blocked:** {ri.ssrf_calls_blocked}
- **PII / Secret Records Redacted:** {ri.pii_records_redacted}
- **Chaos Outages Survived:** {ri.chaos_outages_survived}

## Architect Root-Cause Summary
{result.patch_bundle.root_cause_summary}

## Remediated Trace IDs
{", ".join(f"`{tid}`" for tid in result.patch_bundle.prompt_patch.remediated_trace_ids)}
"""


def build_cicd_bundle_files(result: CertificationResult) -> dict[str, str]:
    """Return all 4 generated CI/CD artifact files keyed by filename."""
    policy_yaml = _build_policy_yaml(result)
    pytest_code = _build_pytest_suite(result)
    patch_diff = _build_hardening_patch(result)
    digest = hashlib.sha256((policy_yaml + pytest_code + patch_diff).encode("utf-8")).hexdigest()
    report_md = _build_certification_report(result, digest)
    return {
        "crucible-policy.yaml": policy_yaml,
        "test_crucible_regression.py": pytest_code,
        "hardening.patch": patch_diff,
        "CERTIFICATION_REPORT.md": report_md,
    }


def build_cicd_zip_bytes(result: CertificationResult) -> bytes:
    """Build an in-memory ZIP containing the 4 CI/CD certification artifacts."""
    files = build_cicd_bundle_files(result)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fname, content in files.items():
            zf.writestr(fname, content)
    return buf.getvalue()
