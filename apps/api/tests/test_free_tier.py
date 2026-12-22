"""Offline tests for Gemini pacing, daily-quota handling, and the live-run queue."""

import asyncio
import importlib.util
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from app.api import routes
from app.config import Settings
from app.llm import gemini_client, pacer as pacer_module
from app.llm.gemini_client import GeminiClient
from app.llm.pacer import DailyQuotaExhausted, ModelPacer
from app.main import app
from app.orchestrator.certification_graph import run_certification
from app.orchestrator.event_bus import ReplayableRunEventLog
from app.orchestrator.run_queue import RunQueue

SETTINGS = Settings(gemini_primary_model="a", gemini_fallback_model="b", gemini_overflow_model="")


def _client(handler, pacer: ModelPacer | None = None) -> GeminiClient:
    async def generate_content(*, model, **_):
        return handler(model)

    fake = SimpleNamespace(aio=SimpleNamespace(models=SimpleNamespace(generate_content=generate_content)))
    return GeminiClient(settings=SETTINGS, client=fake, pacer=pacer)


def _ok(_model):
    return SimpleNamespace(candidates=[], text="ok", function_calls=None)


# --- Pacing ---------------------------------------------------------------------------------------


async def test_pacer_never_exceeds_the_limit_in_any_window(monkeypatch) -> None:
    monkeypatch.setattr(pacer_module, "WINDOW_S", 0.3)
    pacer = ModelPacer(rpm=3)
    loop = asyncio.get_running_loop()
    grants: list[tuple[str, float]] = []
    waits: list[float] = []

    async def on_wait(seconds: float) -> None:
        waits.append(seconds)

    async def one() -> None:
        model = await pacer.acquire(["a", "b"], on_wait)
        grants.append((model, loop.time()))

    await asyncio.gather(*(one() for _ in range(15)))
    assert waits, "callers are told why they are waiting"
    for name in ("a", "b"):
        times = sorted(t for m, t in grants if m == name)
        assert all(later - earlier >= 0.29 for earlier, later in zip(times, times[3:]))


async def test_pacing_can_be_disabled_for_paid_keys() -> None:
    pacer = ModelPacer(rpm=0)
    granted = [await asyncio.wait_for(pacer.acquire(["a"]), 0.1) for _ in range(100)]
    assert len(granted) == 100


async def test_per_minute_429_moves_to_the_other_model() -> None:
    def handler(model):
        if model == "a":
            raise RuntimeError("429 RESOURCE_EXHAUSTED PerMinute. Please retry in 30s")
        return _ok(model)

    client = _client(handler)
    assert (await client.generate(contents="x", system_instruction="")).model_used == "b"
    calls_to_a = client.quota_429_count
    assert (await client.generate(contents="x", system_instruction="")).model_used == "b"
    assert client.quota_429_count == calls_to_a, "a rate-limited model is left alone until it recovers"


async def test_daily_quota_fails_fast_with_a_clear_message() -> None:
    calls = []

    def handler(model):
        calls.append(model)
        raise RuntimeError("429 RESOURCE_EXHAUSTED GenerateRequestsPerDayPerProjectPerModel-FreeTier")

    client = _client(handler)
    for _ in range(2):
        with pytest.raises(DailyQuotaExhausted, match="resets around"):
            await asyncio.wait_for(client.generate(contents="x", system_instruction=""), 5)
    assert calls == ["a", "b"], "no more requests are sent once the quota is known to be gone"
    assert client.daily_quota_exhausted


async def test_one_model_out_of_daily_quota_still_leaves_the_other(monkeypatch) -> None:
    monkeypatch.setattr(gemini_client, "RETRY_PASS_DELAY_S", 0.0)
    pacer = ModelPacer(rpm=0)
    pacer.mark_daily_exhausted("a")
    seen = []

    def handler(model):
        seen.append(model)
        if len(seen) == 1:
            raise TimeoutError
        return _ok(model)

    client = _client(handler, pacer)
    assert not client.daily_quota_exhausted
    assert (await client.generate(contents="x", system_instruction="")).model_used == "b"
    assert seen == ["b", "b"]


async def test_run_stops_when_quota_is_gone_and_leaves_the_log_open_for_the_error() -> None:
    pacer = ModelPacer(rpm=0)
    for model in ("a", "b"):
        pacer.mark_daily_exhausted(model)
    log = ReplayableRunEventLog("r")
    with pytest.raises(DailyQuotaExhausted):
        await run_certification(
            scenario_id="sql_analytics", event_log=log, gemini=_client(_ok, pacer), settings=SETTINGS
        )
    assert not log.closed
    assert not any(e.event_type == "triage.clustered" for e in log.events)


# --- Queue ----------------------------------------------------------------------------------------


async def test_queue_runs_one_at_a_time_in_order() -> None:
    queue = RunQueue(max_active=1, max_waiting=2)
    order: list[str] = []
    positions: dict[str, list[int]] = {"r1": [], "r2": [], "r3": []}
    active = 0

    async def run(name: str) -> None:
        nonlocal active

        async def on_position(position: int) -> None:
            positions[name].append(position)

        async with queue.slot(name, on_position) as waited:
            assert waited is (name != "r1")
            active += 1
            assert active == 1
            order.append(name)
            await asyncio.sleep(0.02)
            active -= 1
            if name == "r1":
                raise ValueError("a failed run must release its slot")

    tasks = [asyncio.create_task(run(n)) for n in positions]
    await asyncio.sleep(0.01)
    assert queue.is_full
    await asyncio.gather(*tasks, return_exceptions=True)
    assert order == ["r1", "r2", "r3"]
    assert positions == {"r1": [], "r2": [1], "r3": [2, 1]}
    assert not queue.is_full


async def test_cancelled_waiter_leaves_the_queue() -> None:
    queue = RunQueue(max_active=1)

    async def ignore(_position: int) -> None:
        return None

    async with queue.slot("r1", ignore):
        async def waiter() -> None:
            async with queue.slot("r2", ignore):
                pass

        task = asyncio.create_task(waiter())
        await asyncio.sleep(0.01)
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
    async with asyncio.timeout(1):
        async with queue.slot("r3", ignore) as waited:
            assert not waited


async def test_subscriber_count_tracks_open_streams() -> None:
    log = ReplayableRunEventLog("r")
    await log.publish("x")
    stream = log.subscribe()
    await anext(stream)
    assert log.subscriber_count == 1
    await stream.aclose()
    assert log.subscriber_count == 0


# --- API ------------------------------------------------------------------------------------------


@pytest.fixture
def api(monkeypatch):
    """The real app with a stubbed certification run and fresh queue state."""
    release = asyncio.Event()

    async def fake_run(**kwargs):
        await kwargs["event_log"].publish("run.started", {})
        await release.wait()
        raise DailyQuotaExhausted("quota gone")

    fresh = ModelPacer(rpm=0)
    monkeypatch.setattr(gemini_client, "shared_pacer", lambda _rpm: fresh)
    monkeypatch.setattr(routes, "run_certification", fake_run)
    monkeypatch.setattr(routes, "run_queue", RunQueue(max_active=1, max_waiting=1))
    monkeypatch.setattr(routes, "_ABANDONED_GRACE_S", 0.0)
    monkeypatch.setattr(routes, "_check_rate_limit", lambda _ip: None)
    client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")
    return SimpleNamespace(client=client, release=release, pacer=fresh)


async def _start(api) -> httpx.Response:
    response = await api.client.post("/api/v1/certifications", json={"scenario_id": "sql_analytics"})
    await asyncio.sleep(0.02)
    return response


async def test_api_queues_then_refuses_and_skips_abandoned_runs(api) -> None:
    first, second, third = [await _start(api) for _ in range(3)]
    assert (first.status_code, second.status_code, third.status_code) == (202, 202, 503)

    waiting = routes.event_registry.get_run(second.json()["run_id"])
    assert [(e.event_type, e.payload) for e in waiting.events] == [("run.queued", {"position": 1})]

    api.release.set()
    await asyncio.sleep(0.05)
    finished = routes.event_registry.get_run(first.json()["run_id"])
    assert finished.events[-1].payload["error"] == "quota gone"
    assert "nobody was watching" in waiting.events[-1].payload["error"]


async def test_api_refuses_live_runs_without_daily_quota(api) -> None:
    for model in (routes._settings.gemini_primary_model, routes._settings.gemini_fallback_model):
        api.pacer.mark_daily_exhausted(model)
    response = await _start(api)
    assert response.status_code == 503
    assert "reference runs still work" in response.json()["detail"]


# --- Hosting --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("header", "value", "expected"),
    [
        ("", "203.0.113.9", "10.0.0.1"),  # header ignored unless the host is configured to set it
        ("CF-Connecting-IP", "203.0.113.9", "203.0.113.9"),
        ("CF-Connecting-IP", "not-an-ip", "10.0.0.1"),
        ("CF-Connecting-IP", "", "10.0.0.1"),
        ("CF-Connecting-IP", "2001:db8:1:2:3::4", "2001:db8:1:2::/64"),
    ],
)
def test_visitor_address_behind_a_proxy(monkeypatch, header, value, expected) -> None:
    monkeypatch.setattr(routes, "_settings", Settings(client_ip_header=header))
    request = SimpleNamespace(
        headers=httpx.Headers({"CF-Connecting-IP": value}), client=SimpleNamespace(host="10.0.0.1")
    )
    assert routes._client_ip(request) == expected


async def test_web_snapshots_match_the_api() -> None:
    root = Path(__file__).resolve().parents[3]
    spec = importlib.util.spec_from_file_location(
        "export_web_snapshots", root / "packages" / "evals" / "export_web_snapshots.py"
    )
    exporter = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(exporter)
    for name, text in (await exporter.build_snapshots()).items():
        shipped = (exporter.SNAPSHOT_DIR / name).read_text(encoding="utf-8")
        assert shipped == text, f"{name} is stale; run packages/evals/export_web_snapshots.py"
