"""Empirical benchmark runner for CrucibleOS across enterprise scenarios."""

import argparse
import asyncio
import json
from pathlib import Path
import statistics
import sys

API_DIR = Path(__file__).resolve().parents[2] / "apps" / "api"
sys.path.insert(0, str(API_DIR))

from app.config import get_settings  # noqa: E402
from app.orchestrator.certification_graph import run_certification  # noqa: E402
from app.schemas import ScenarioId  # noqa: E402


async def run_suite(scenarios: list[ScenarioId], trials: int) -> dict:
    """Execute live certification trials and aggregate pass-rate, regression, and latency."""
    settings = get_settings()
    if not settings.has_gemini_key:
        raise RuntimeError("GEMINI_API_KEY must be set to run live benchmarks.")

    summary: dict[str, dict] = {}
    for sid in scenarios:
        v0_scores: list[float] = []
        v1_scores: list[float] = []
        regressions: list[float] = []
        latencies_s: list[float] = []

        for trial_idx in range(trials):
            res = await run_certification(scenario_id=sid, settings=settings)
            v0_scores.append(res.v0_score_pct)
            v1_scores.append(res.v1_score_pct)
            regressions.append(res.golden_regression_pct)
            latencies_s.append(res.elapsed_ms / 1000.0)
            print(
                f"[{sid}] trial {trial_idx + 1}/{trials}: "
                f"v0={res.v0_score_pct}% -> v1={res.v1_score_pct}% "
                f"(Golden reg={res.golden_regression_pct}%, {res.elapsed_ms / 1000.0:.2f}s)"
            )

        summary[sid] = {
            "trials": trials,
            "avg_v0_score_pct": round(statistics.mean(v0_scores), 1),
            "avg_v1_score_pct": round(statistics.mean(v1_scores), 1),
            "avg_golden_regression_pct": round(statistics.mean(regressions), 1),
            "p50_latency_s": round(statistics.median(latencies_s), 2),
            "max_latency_s": round(max(latencies_s), 2),
        }

    out_dir = Path(__file__).resolve().parent / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / "latest_benchmark.json"
    out_file.write_text(json.dumps(summary, indent=2))
    print(f"\nSaved benchmark results to {out_file}")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Run CrucibleOS empirical benchmarks.")
    parser.add_argument(
        "--scenarios",
        nargs="+",
        default=["sql_analytics", "finops_refund", "cloudops_webhook"],
        choices=["sql_analytics", "finops_refund", "cloudops_webhook"],
    )
    parser.add_argument("--trials", type=int, default=1)
    args = parser.parse_args()
    asyncio.run(run_suite(args.scenarios, args.trials))


if __name__ == "__main__":
    main()
