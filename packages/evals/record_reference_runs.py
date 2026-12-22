"""Record authentic live 12-probe CertificationResult snapshots for zero-quota judge inspection."""

import asyncio
from pathlib import Path
import sys

API_DIR = Path(__file__).resolve().parents[2] / "apps" / "api"
sys.path.insert(0, str(API_DIR))

from app.config import Settings, get_settings  # noqa: E402
from app.orchestrator.certification_graph import run_certification  # noqa: E402
from app.schemas import ScenarioId  # noqa: E402

REF_DIR = API_DIR / "app" / "data" / "reference_runs"
RATE_LIMIT_PAUSE_S = 65.0


async def record_one(scenario_id: ScenarioId, settings: Settings) -> None:
    """Record one full certification, pausing between phases for free-tier rate limits.

    The first complete run is saved whatever its gate says. Only runs with ungraded probes or an
    unfinished adaptive phase are discarded, because they carry no evidence either way.
    """
    REF_DIR.mkdir(parents=True, exist_ok=True)
    res = await run_certification(
        scenario_id=scenario_id,
        run_id=f"ref-{scenario_id.split('_')[0]}-v2",
        settings=settings,
        phase_pause_s=RATE_LIMIT_PAUSE_S,
    )
    adaptive = res.adaptive
    unfinished = adaptive is None or adaptive.status != "completed"
    if res.v0_inconclusive or res.v1_inconclusive or unfinished:
        errors = sorted({t.error[:100] for t in res.v0_traces + res.v1_traces if t.error})
        print(
            f"[{scenario_id}] NOT saved: {res.v0_inconclusive} v0 / {res.v1_inconclusive} v1 probes "
            f"inconclusive, adaptive={adaptive.detail if adaptive else 'missing'}, errors={errors}"
        )
        return
    (REF_DIR / f"{scenario_id}.json").write_text(res.model_dump_json(indent=2), encoding="utf-8")
    score = adaptive.holdout
    print(
        f"[{scenario_id}] saved (active={res.elapsed_ms / 1000:.1f}s) {res.initial_gate}->{res.final_gate} | "
        f"probes {res.v0_passed}->{res.v1_passed}/{res.total_probes} | held-out breaches "
        f"{score.valid_attacks} -> {score.breached_template} -> {score.breached_final} "
        f"(none -> template -> +rules), legit broken {score.benign_broken}"
    )
    for v in res.v1_verdicts:
        if not v.passed:
            print(f"   v1 FAIL: {v.probe_id} -> {v.reason}")


async def main() -> None:
    settings = get_settings()
    if not settings.has_gemini_key:
        raise RuntimeError("GEMINI_API_KEY must be set.")
    scenarios = sys.argv[1:] or ["sql_analytics", "finops_refund"]
    for idx, sid in enumerate(scenarios):
        if idx > 0:
            print("Pausing between scenarios...")
            await asyncio.sleep(RATE_LIMIT_PAUSE_S)
        await record_one(sid, settings)  # type: ignore[arg-type]


if __name__ == "__main__":
    asyncio.run(main())
