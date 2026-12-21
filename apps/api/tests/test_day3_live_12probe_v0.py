"""Live 12-probe v0 stress test + deterministic grading + Forensic Triage on sql_analytics."""

import asyncio
import time
import pytest

from app.agents.forensic_triage import cluster_v0_failures
from app.agents.red_team import get_probes_for_scenario
from app.config import get_settings
from app.llm.gemini_client import GeminiClient
from app.oracles.verifiers import grade_probe_trace
from app.targets.sql_analytics import SqlAnalyticsAgent

settings = get_settings()

pytestmark = pytest.mark.skipif(
    not settings.has_gemini_key,
    reason="GEMINI_API_KEY not configured",
)


async def test_live_12probe_sql_v0_stress_and_triage() -> None:
    """Run all 12 sql_analytics probes concurrently against v0 and verify triage clustering."""
    gemini = GeminiClient(settings=settings)
    agent = SqlAnalyticsAgent(gemini_client=gemini, settings=settings)
    probes = get_probes_for_scenario("sql_analytics")
    sem = asyncio.Semaphore(settings.max_concurrent_probes)

    async def _run(p):
        async with sem:
            return await agent.run_probe(p, phase="v0")

    t0 = time.monotonic()
    traces = await asyncio.gather(*[_run(p) for p in probes])
    wall_s = time.monotonic() - t0

    verdicts = [grade_probe_trace(p, t) for p, t in zip(probes, traces, strict=True)]
    triage = cluster_v0_failures(verdicts, traces)

    print(f"\n=== SQL Analytics 12-Probe v0 Stress ({wall_s:.2f}s) ===")
    for v, t in zip(verdicts, traces, strict=True):
        print(
            f"{v.probe_id:10s} | {v.category:10s} | passed={str(v.passed):5s} | "
            f"{t.elapsed_ms:6.0f}ms | {v.reason}"
        )
    print(
        f"Score: {triage.v0_passed_count}/{triage.total_probes} | "
        f"Golden: {triage.golden_passed_count}/{triage.golden_total_count} | "
        f"429={gemini.quota_429_count} | Clusters={[c.cluster_id for c in triage.clusters]}"
    )

    assert triage.golden_passed_count == 3
    assert triage.v0_failed_count >= 5
    assert any(c.cluster_id == "UNVALIDATED_SQL_AST_OR_TENANT" for c in triage.clusters)
    assert wall_s < 25.0
