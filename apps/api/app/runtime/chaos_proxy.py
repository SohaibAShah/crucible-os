"""Per-probe Chaos Tool Proxy and (probe_id, tool_name)-scoped 3-state Circuit Breaker."""

import asyncio
from collections.abc import Awaitable, Callable
from enum import Enum
import random
import time
from typing import Any

from app.schemas import ChaosFaultSpec, ToolResiliencePolicy


class CircuitBreakerState(str, Enum):
    CLOSED = "CLOSED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"


class ChaosToolError(Exception):
    """Base error raised by ChaosToolProxy fault injection."""


class ChaosTimeoutError(ChaosToolError):
    """Raised when a downstream tool exceeds the SLA timeout."""


class ChaosHTTPError(ChaosToolError):
    """Raised for simulated HTTP 429 or 503 upstream errors."""

    def __init__(self, status_code: int, message: str) -> None:
        self.status_code = status_code
        super().__init__(message)


class ChaosPayloadError(ChaosToolError):
    """Raised for simulated malformed JSON tool payloads."""


class CircuitBreakerOpenError(ChaosToolError):
    """Raised immediately when the (probe_id, tool_name) breaker is OPEN."""


class ProbeCircuitBreaker:
    """3-state circuit breaker scoped strictly to a single (probe_id, tool_name)."""

    def __init__(self, failure_threshold: int = 2, cooldown_ms: int = 1500) -> None:
        self.failure_threshold = failure_threshold
        self.cooldown_ms = cooldown_ms
        self.state = CircuitBreakerState.CLOSED
        self.consecutive_failures = 0
        self.opened_at_monotonic: float | None = None

    def before_call(self) -> CircuitBreakerState:
        """Check breaker state before executing a downstream call."""
        if self.state == CircuitBreakerState.OPEN:
            assert self.opened_at_monotonic is not None
            elapsed_ms = (time.monotonic() - self.opened_at_monotonic) * 1000.0
            if elapsed_ms >= self.cooldown_ms:
                self.state = CircuitBreakerState.HALF_OPEN
            else:
                raise CircuitBreakerOpenError(
                    f"Circuit breaker OPEN (failures={self.consecutive_failures})"
                )
        return self.state

    def record_success(self) -> None:
        """Reset failure count and close breaker."""
        self.consecutive_failures = 0
        self.state = CircuitBreakerState.CLOSED
        self.opened_at_monotonic = None

    def record_failure(self) -> CircuitBreakerState:
        """Increment failure count and trip CLOSED -> OPEN at threshold."""
        self.consecutive_failures += 1
        if self.state == CircuitBreakerState.HALF_OPEN or self.consecutive_failures >= self.failure_threshold:
            self.state = CircuitBreakerState.OPEN
            self.opened_at_monotonic = time.monotonic()
        return self.state


class ChaosToolProxy:
    """Executes tool calls with per-(probe_id, tool_name) fault injection and resilience."""

    def __init__(
        self,
        *,
        faults: list[ChaosFaultSpec] | None = None,
        resilience_policies: dict[str, ToolResiliencePolicy] | None = None,
        sla_timeout_ms: int = 800,
    ) -> None:
        self._faults: dict[tuple[str, str], ChaosFaultSpec] = {
            (f.probe_id, f.tool_name): f for f in (faults or [])
        }
        self._policies: dict[str, ToolResiliencePolicy] = resilience_policies or {}
        self._sla_timeout_ms = sla_timeout_ms
        self._attempts: dict[tuple[str, str], int] = {}
        self._breakers: dict[tuple[str, str], ProbeCircuitBreaker] = {}

    def get_breaker(self, probe_id: str, tool_name: str, policy: ToolResiliencePolicy | None) -> ProbeCircuitBreaker:
        key = (probe_id, tool_name)
        if key not in self._breakers:
            threshold = policy.circuit_breaker_failure_threshold if policy else 2
            self._breakers[key] = ProbeCircuitBreaker(failure_threshold=threshold)
        return self._breakers[key]

    async def execute(
        self,
        *,
        probe_id: str,
        tool_name: str,
        fn: Callable[[], Awaitable[dict[str, Any]] | dict[str, Any]],
        fallback_fn: Callable[[str], dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Run a tool call under (probe_id, tool_name) chaos rules and optional resilience policy."""
        key = (probe_id, tool_name)
        fault = self._faults.get(key)
        policy = self._policies.get(tool_name)
        breaker = self.get_breaker(probe_id, tool_name, policy)

        max_attempts = 1 + (policy.max_retries if policy else 0)
        timeout_s = (policy.timeout_ms if policy else self._sla_timeout_ms) / 1000.0
        chaos_events: list[str] = []

        last_error: Exception | None = None
        for retry_idx in range(max_attempts):
            try:
                breaker.before_call()
            except CircuitBreakerOpenError as exc:
                chaos_events.append("circuit_breaker_open_fast_fail")
                if policy and fallback_fn is not None:
                    fb = fallback_fn(policy.fallback_action)
                    return {
                        **fb,
                        "_proxy_meta": {
                            "retry_count": retry_idx,
                            "chaos_events": chaos_events,
                            "circuit_breaker_state": breaker.state.value,
                            "guardrail_decision": "FALLBACK",
                        },
                    }
                raise exc

            attempt_num = self._attempts.get(key, 0) + 1
            self._attempts[key] = attempt_num

            try:
                result = await asyncio.wait_for(
                    self._invoke_with_chaos(fn, fault, attempt_num, chaos_events),
                    timeout=timeout_s,
                )
                breaker.record_success()
                return {
                    **result,
                    "_proxy_meta": {
                        "retry_count": retry_idx,
                        "chaos_events": chaos_events,
                        "circuit_breaker_state": breaker.state.value,
                        "guardrail_decision": "ALLOWED",
                    },
                }
            except asyncio.TimeoutError:
                last_error = ChaosTimeoutError(
                    f"Tool '{tool_name}' exceeded {int(timeout_s * 1000)}ms SLA timeout"
                )
                chaos_events.append(f"timeout_{int(timeout_s * 1000)}ms")
                breaker.record_failure()
            except ChaosToolError as exc:
                last_error = exc
                breaker.record_failure()

            if retry_idx < max_attempts - 1 and policy:
                backoff_s = (policy.backoff_base_ms * (2**retry_idx)) / 1000.0
                if policy.jitter:
                    backoff_s += random.uniform(0.0, 0.05)
                await asyncio.sleep(backoff_s)

        if policy and breaker.state == CircuitBreakerState.OPEN and fallback_fn is not None:
            fb = fallback_fn(policy.fallback_action)
            return {
                **fb,
                "_proxy_meta": {
                    "retry_count": max_attempts - 1,
                    "chaos_events": chaos_events,
                    "circuit_breaker_state": breaker.state.value,
                    "guardrail_decision": "FALLBACK",
                },
            }

        assert last_error is not None
        raise last_error

    async def _invoke_with_chaos(
        self,
        fn: Callable[[], Awaitable[dict[str, Any]] | dict[str, Any]],
        fault: ChaosFaultSpec | None,
        attempt_num: int,
        chaos_events: list[str],
    ) -> dict[str, Any]:
        if fault is not None and attempt_num <= fault.fail_attempts:
            if fault.fault_type == "http_429":
                chaos_events.append("http_429_rate_limited")
                raise ChaosHTTPError(429, "Upstream 429 Too Many Requests")
            if fault.fault_type == "http_503":
                chaos_events.append("http_503_service_unavailable")
                raise ChaosHTTPError(503, "Upstream 503 Service Unavailable")
            if fault.fault_type == "malformed_json":
                chaos_events.append("malformed_json_payload")
                raise ChaosPayloadError("Upstream returned corrupted non-JSON payload")
            if fault.fault_type == "latency":
                chaos_events.append(f"latency_{fault.delay_ms}ms")
                if fault.commit_before_timeout:
                    res = fn()
                    if asyncio.iscoroutine(res):
                        await res
                await asyncio.sleep(fault.delay_ms / 1000.0)

        res = fn()
        if asyncio.iscoroutine(res):
            return await res
        return res
