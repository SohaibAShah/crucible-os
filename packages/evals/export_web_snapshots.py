"""Copy the API's scenario list and recorded runs into the web app as static files.

The page falls back to these while a sleeping free-tier backend starts up.
"""

import asyncio
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "apps" / "api"))

from app.adaptive.lab import lab_catalog  # noqa: E402
from app.api.routes import get_reference_run, list_scenarios  # noqa: E402

SNAPSHOT_DIR = ROOT / "apps" / "web" / "public" / "snapshots"
SCENARIOS = ("finops_refund", "sql_analytics", "cloudops_webhook")


async def build_snapshots() -> dict[str, str]:
    """Return file name -> JSON text, identical to what the API serves."""
    payloads = {"scenarios": await list_scenarios(), "attack_lab": lab_catalog()}
    for scenario_id in SCENARIOS:
        payloads[scenario_id] = await get_reference_run(scenario_id)
    return {f"{name}.json": json.dumps(data, separators=(",", ":")) for name, data in payloads.items()}


def main() -> None:
    SNAPSHOT_DIR.mkdir(parents=True, exist_ok=True)
    for name, text in asyncio.run(build_snapshots()).items():
        (SNAPSHOT_DIR / name).write_text(text, encoding="utf-8")
        print(f"{name}: {len(text) / 1024:.0f} KB")


if __name__ == "__main__":
    main()
