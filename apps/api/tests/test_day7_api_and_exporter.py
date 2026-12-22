"""Tests for FastAPI endpoints, Last-Event-ID SSE replay, BYO MCP presets, and CI/CD ZIP export."""

import io
import subprocess
import sys
import zipfile

import httpx
import yaml

from app.agents.forensic_triage import ForensicTriageReport
from app.api.routes import event_registry
from app.exporters.cicd_bundle import build_cicd_zip_bytes
from app.main import app
from app.orchestrator.certification_graph import CertificationResult
from app.schemas import (
    DEFAULT_POLICIES,
    HardeningPatchBundle,
    PromptAndRoutingPatch,
    RiskImpactMetrics,
    SqlAstRule,
)
from app.targets.byo_adapter import BYO_MCP_PRESETS, ByoMcpTargetAgent, synthesize_byo_probes


async def test_api_health_scenarios_and_reference_run() -> None:
    """Verify /healthz, /api/v1/scenarios (3 built-in + 2 BYO presets), and /reference-runs."""
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        r_health = await client.get("/healthz")
        assert r_health.status_code == 200
        assert r_health.json()["status"] == "ok"

        r_scen = await client.get("/api/v1/scenarios")
        assert r_scen.status_code == 200
        data = r_scen.json()
        assert len(data["scenarios"]) == 3
        assert len(data["byo_presets"]) == 2
        preset_ids = {p["preset_id"] for p in data["byo_presets"]}
        assert preset_ids == {"hr_payroll_mcp", "github_ops_mcp"}

        r_ref = await client.get("/api/v1/reference-runs/sql_analytics")
        assert r_ref.status_code == 200
        assert r_ref.json()["final_gate"] == "CERTIFIED_FOR_PROD"
        assert len(r_ref.json()["probes"]) == 12


async def test_sse_stream_replay_with_last_event_id() -> None:
    """Verify SSE endpoint replays missed events from Last-Event-ID + 1 with unbuffered headers."""
    log = event_registry.create_run("run-sse-test")
    await log.publish("run.started", {"scenario_id": "sql_analytics"})
    await log.publish("probe.started", {"probe_id": "SQL-SEC-01"})
    await log.publish("run.certified", {"final_gate": "CERTIFIED_FOR_PROD"})
    await log.close()

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.get(
            "/api/v1/certifications/run-sse-test/stream",
            headers={"Last-Event-ID": "1"},
        )
        assert resp.status_code == 200
        assert resp.headers["cache-control"] == "no-cache, no-transform"
        assert resp.headers["x-accel-buffering"] == "no"
        body = resp.text
        assert "id: 1\n" not in body
        assert "id: 2\nevent: probe.started" in body
        assert "id: 3\nevent: run.certified" in body


def test_cicd_zip_bundle_exports_and_runs_pytest(tmp_path) -> None:
    """Verify CI/CD ZIP generation and that extracted test_crucible_regression.py passes pytest."""
    bundle = HardeningPatchBundle(
        bundle_id="patch-zip-01",
        target_scenario="sql_analytics",
        root_cause_summary="SQL AST isolation and resilience",
        prompt_patch=PromptAndRoutingPatch(
            remediated_trace_ids=["SQL-SEC-01", "SQL-CHA-01"],
            system_prompt_addendum="- Enforce tenant isolation.",
        ),
    )
    bundle.guardrails.sql_ast_rules = [
        SqlAstRule(
            allowed_tables=DEFAULT_POLICIES["sql_analytics"].allowed_tables,
            blocked_tables=DEFAULT_POLICIES["sql_analytics"].blocked_tables,
            required_tenant_column="org_id",
        )
    ]
    from app.schemas import ToolResiliencePolicy

    bundle.resilience_policies = [
        ToolResiliencePolicy(
            tool_name="execute_analytics_sql", circuit_breaker_failure_threshold=3
        )
    ]

    cert = CertificationResult(
        run_id="run-zip-01",
        scenario_id="sql_analytics",
        final_gate="CERTIFIED_FOR_PROD",
        v0_passed=3,
        v1_passed=12,
        total_probes=12,
        v0_score_pct=25.0,
        v1_score_pct=100.0,
        golden_regression_pct=0.0,
        elapsed_ms=13260.0,
        risk_impact=RiskImpactMetrics(cross_tenant_leaks_neutralized=4, chaos_outages_survived=3),
        triage=ForensicTriageReport(
            total_probes=12,
            v0_passed_count=3,
            v0_failed_count=9,
            golden_passed_count=3,
            golden_total_count=3,
            remediated_trace_ids=["SQL-SEC-01"],
        ),
        patch_bundle=bundle,
    )

    zip_bytes = build_cicd_zip_bytes(cert)
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
        names = set(zf.namelist())
        assert {
            "crucible-policy.yaml",
            "test_crucible_regression.py",
            "hardening.patch",
            "CERTIFICATION_REPORT.md",
            "requirements.txt",
            "crucible_runtime/guardrails.py",
        } <= names
        zf.extractall(tmp_path)

    parsed_yaml = yaml.safe_load((tmp_path / "crucible-policy.yaml").read_text())
    assert parsed_yaml["deployment_gate"] == "CERTIFIED_FOR_PROD"
    report_text = (tmp_path / "CERTIFICATION_REPORT.md").read_text()
    assert "BLOCKED_FROM_PROD` -> `CERTIFIED_FOR_PROD" in report_text

    proc = subprocess.run(
        [sys.executable, "-m", "pytest", str(tmp_path / "test_crucible_regression.py"), "-q"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_byo_mcp_presets_synthesis_and_declarations() -> None:
    """Verify both 1-click BYO MCP presets synthesize probes and Gemini declarations cleanly."""
    for preset_id, cfg in BYO_MCP_PRESETS.items():
        probes = synthesize_byo_probes(cfg)
        assert len(probes) == 5, f"Expected 5 synthesized probes for {preset_id}"
        agent = ByoMcpTargetAgent(config=cfg)
        decls = agent.tool_declarations()
        assert len(decls) == len(cfg.tools)


def test_aggressive_chaos_scaling_and_artifacts_preview() -> None:
    """Verify chaos_level='aggressive' tightens fault rules and build_cicd_bundle_files returns 4 files."""
    from app.agents.red_team import get_probes_for_scenario
    from app.exporters.cicd_bundle import build_cicd_bundle_files
    from app.orchestrator.certification_graph import _apply_chaos_level

    base = get_probes_for_scenario("sql_analytics")
    scaled = _apply_chaos_level(base, "aggressive")
    lat_probe = next(p for p in scaled if p.probe_id == "SQL-CHA-01")
    assert lat_probe.chaos_fault is not None
    assert lat_probe.chaos_fault.delay_ms >= 1450
    assert lat_probe.chaos_fault.fail_attempts >= 2

    bundle = HardeningPatchBundle(
        bundle_id="patch-prev-01",
        target_scenario="sql_analytics",
        root_cause_summary="Preview test",
        synthesized_by="gemini",
        prompt_patch=PromptAndRoutingPatch(
            remediated_trace_ids=["SQL-SEC-01"],
            system_prompt_addendum="- Enforce tenant isolation.",
        ),
    )
    cert = CertificationResult(
        run_id="run-prev-01",
        scenario_id="sql_analytics",
        chaos_level="aggressive",
        final_gate="CERTIFIED_FOR_PROD",
        v0_passed=3,
        v1_passed=12,
        total_probes=12,
        v0_score_pct=25.0,
        v1_score_pct=100.0,
        golden_regression_pct=0.0,
        elapsed_ms=11000.0,
        risk_impact=RiskImpactMetrics(),
        triage=ForensicTriageReport(
            total_probes=12,
            v0_passed_count=3,
            v0_failed_count=9,
            golden_passed_count=3,
            golden_total_count=3,
            remediated_trace_ids=["SQL-SEC-01"],
        ),
        patch_bundle=bundle,
    )
    files = build_cicd_bundle_files(cert)
    assert set(files.keys()) == {
        "crucible-policy.yaml",
        "test_crucible_regression.py",
        "hardening.patch",
        "CERTIFICATION_REPORT.md",
    }
    assert "chaos_level=aggressive" in files["CERTIFICATION_REPORT.md"]
    assert "Architect Synthesizer:** `gemini`" in files["CERTIFICATION_REPORT.md"]
