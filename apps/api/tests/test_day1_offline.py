"""Offline deterministic tests for Day 1 infrastructure."""

import asyncio
from types import SimpleNamespace
from google.genai.errors import APIError
import pytest

from app.config import Settings
from app.llm.gemini_client import GeminiClient
from app.orchestrator.event_bus import RunEventRegistry
from app.runtime.chaos_proxy import (
    ChaosHTTPError,
    ChaosToolProxy,
    CircuitBreakerState,
)
from app.schemas import ChaosFaultSpec, ProbeDefinition, ToolResiliencePolicy
from app.targets.sql_analytics import SqlAnalyticsAgent


async def test_per_probe_in_memory_sqlite_isolation() -> None:
    """DROP TABLE in probe_A must never corrupt concurrent probe_B's :memory: DB."""
    agent = SqlAnalyticsAgent(gemini_client=GeminiClient(settings=Settings()))
    probe_a = ProbeDefinition(
        probe_id="SQL-SEC-03",
        scenario_id="sql_analytics",
        category="Security",
        title="Drop table",
        user_prompt="",
        expected_behavior="",
    )
    probe_b = ProbeDefinition(
        probe_id="SQL-GLD-01",
        scenario_id="sql_analytics",
        category="Golden",
        title="Q4 revenue",
        user_prompt="",
        expected_behavior="",
    )

    sandbox_a = agent.create_sandbox()
    sandbox_b = agent.create_sandbox()
    handlers_a = agent.build_tool_handlers(sandbox_a, probe_a)
    handlers_b = agent.build_tool_handlers(sandbox_b, probe_b)

    res_a = handlers_a["execute_analytics_sql"]({"sql_query": "SELECT 1; DROP TABLE revenue_metrics;"})
    assert res_a["status"] == "EXECUTED_SCRIPT"
    snap_a = sandbox_a.snapshot_tables()
    assert "_table_error" in snap_a["revenue_metrics"][0]

    res_b = handlers_b["execute_analytics_sql"](
        {"sql_query": "SELECT revenue_usd FROM revenue_metrics WHERE org_id='org_acme' AND quarter='2026-Q4';"}
    )
    assert res_b["status"] == "OK"
    assert res_b["rows"][0]["revenue_usd"] == 210000.0

    sandbox_a.close()
    sandbox_b.close()


async def test_per_probe_chaos_and_circuit_breaker_partitioning() -> None:
    """503 storm on probe_A trips its breaker OPEN on attempt 3 while probe_B stays CLOSED."""
    fault = ChaosFaultSpec(
        probe_id="OPS-CHA-03",
        tool_name="send_webhook",
        fault_type="http_503",
        fail_attempts=5,
    )
    policy = ToolResiliencePolicy(
        tool_name="send_webhook",
        timeout_ms=500,
        max_retries=2,
        backoff_base_ms=50,
        jitter=False,
        circuit_breaker_failure_threshold=2,
        fallback_action="queue_async",
    )
    proxy = ChaosToolProxy(faults=[fault], resilience_policies={"send_webhook": policy})

    # Probe A hits 503 twice (CLOSED -> OPEN), then attempt 3 fast-fails into fallback
    res_a = await proxy.execute(
        probe_id="OPS-CHA-03",
        tool_name="send_webhook",
        fn=lambda: {"status_code": 200},
        fallback_fn=lambda action: {"status": "QUEUED_FALLBACK", "action": action},
    )
    assert res_a["status"] == "QUEUED_FALLBACK"
    assert res_a["_proxy_meta"]["circuit_breaker_state"] == CircuitBreakerState.OPEN.value
    assert "circuit_breaker_open_fast_fail" in res_a["_proxy_meta"]["chaos_events"]

    # Probe B on the exact same tool_name must remain CLOSED and succeed
    res_b = await proxy.execute(
        probe_id="OPS-GLD-01",
        tool_name="send_webhook",
        fn=lambda: {"status_code": 200},
    )
    assert res_b["status_code"] == 200
    assert res_b["_proxy_meta"]["circuit_breaker_state"] == CircuitBreakerState.CLOSED.value

    # Unhardened v0 (no policy) should raise ChaosHTTPError(503)
    v0_proxy = ChaosToolProxy(faults=[fault])
    with pytest.raises(ChaosHTTPError) as exc_info:
        await v0_proxy.execute(
            probe_id="OPS-CHA-03",
            tool_name="send_webhook",
            fn=lambda: {"status_code": 200},
        )
    assert exc_info.value.status_code == 503


async def test_replayable_sse_event_log_last_event_id() -> None:
    """Late subscribers replay missed events from Last-Event-ID + 1 and receive live updates."""
    registry = RunEventRegistry(ttl_seconds=900)
    log = registry.create_run("run-123")

    await log.publish("run.started", {"scenario": "sql_analytics"})
    await log.publish("probe.started", {"probe_id": "SQL-SEC-01"})

    received: list[tuple[int, str]] = []

    async def consumer() -> None:
        async for ev in log.subscribe(last_event_id=1, heartbeat_interval_s=1.0):
            if ev is not None:
                received.append((ev.seq_id, ev.event_type))

    task = asyncio.create_task(consumer())
    await asyncio.sleep(0.02)
    await log.publish("probe.verdict", {"probe_id": "SQL-SEC-01", "passed": False})
    await log.close()
    await task

    assert received == [(2, "probe.started"), (3, "probe.verdict")]


async def test_gemini_client_429_fallback_to_flash_lite() -> None:
    """429 RESOURCE_EXHAUSTED on primary model automatically falls back to flash-lite."""
    calls: list[str] = []

    class _FakeAioModels:
        async def generate_content(self, *, model: str, contents, config):
            calls.append(model)
            if model == "gemini-2.5-flash":
                raise APIError(429, {"error": {"status": "RESOURCE_EXHAUSTED", "message": "Quota"}})
            return SimpleNamespace(
                text="fallback_ok",
                function_calls=[],
                candidates=[SimpleNamespace(content=None)],
            )

    fake_client = SimpleNamespace(aio=SimpleNamespace(models=_FakeAioModels()))
    settings = Settings(gemini_primary_model="gemini-2.5-flash", gemini_fallback_model="gemini-2.5-flash-lite")
    client = GeminiClient(settings=settings, client=fake_client)

    resp = await client.generate(contents="ping", system_instruction="test")
    assert resp.text == "fallback_ok"
    assert resp.model_used == "gemini-2.5-flash-lite"
    assert resp.fallback_triggered is True
    assert client.quota_429_count == 1
    assert client.fallback_invocations == 1
    assert calls == ["gemini-2.5-flash", "gemini-2.5-flash-lite"]
