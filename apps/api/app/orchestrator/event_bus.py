"""Replayable SSE event log with Last-Event-ID support and bounded TTL registry."""

import asyncio
from collections.abc import AsyncIterator
import time
from typing import Any

from app.schemas import SSEEvent


class ReplayableRunEventLog:
    """Append-only event log for a single certification run."""

    def __init__(self, run_id: str) -> None:
        self.run_id = run_id
        self.created_at = time.monotonic()
        self.events: list[SSEEvent] = []
        self.condition = asyncio.Condition()
        self.closed = False
        self.closed_at = 0.0
        self.subscriber_count = 0

    async def publish(self, event_type: str, payload: dict[str, Any] | None = None) -> SSEEvent:
        """Append an event with monotonic seq_id and wake all subscribers."""
        async with self.condition:
            seq_id = len(self.events) + 1
            event = SSEEvent(
                seq_id=seq_id,
                run_id=self.run_id,
                event_type=event_type,
                payload=payload or {},
            )
            self.events.append(event)
            self.condition.notify_all()
            return event

    async def close(self) -> None:
        """Mark the run stream complete and wake waiting subscribers."""
        async with self.condition:
            self.closed = True
            self.closed_at = time.monotonic()
            self.condition.notify_all()

    async def subscribe(
        self,
        last_event_id: int = 0,
        heartbeat_interval_s: float = 5.0,
    ) -> AsyncIterator[SSEEvent | None]:
        """Yield missed events from last_event_id + 1, then stream live events.

        Yields None on heartbeat timeout so the SSE route can emit a comment/heartbeat.
        """
        self.subscriber_count += 1
        try:
            async for item in self._read(max(0, last_event_id), heartbeat_interval_s):
                yield item
        finally:
            self.subscriber_count -= 1

    async def _read(
        self, cursor: int, heartbeat_interval_s: float
    ) -> AsyncIterator[SSEEvent | None]:
        while True:
            async with self.condition:
                if cursor < len(self.events):
                    batch = self.events[cursor:]
                    cursor = len(self.events)
                    # Release lock while yielding
                    events_to_yield = list(batch)
                elif self.closed:
                    return
                else:
                    events_to_yield = []
                    try:
                        await asyncio.wait_for(self.condition.wait(), timeout=heartbeat_interval_s)
                        continue
                    except asyncio.TimeoutError:
                        # Emit heartbeat signal outside lock
                        pass

            if events_to_yield:
                for event in events_to_yield:
                    yield event
            else:
                yield None


class RunEventRegistry:
    """Bounded TTL registry storing ReplayableRunEventLog instances."""

    def __init__(self, ttl_seconds: int = 900) -> None:
        self.ttl_seconds = ttl_seconds
        self._runs: dict[str, ReplayableRunEventLog] = {}

    def _evict_expired(self) -> None:
        now = time.monotonic()
        expired = [
            run_id
            for run_id, log in self._runs.items()
            if log.closed and (now - log.closed_at) > self.ttl_seconds
        ]
        for run_id in expired:
            del self._runs[run_id]

    def create_run(self, run_id: str) -> ReplayableRunEventLog:
        """Create and register a new ReplayableRunEventLog."""
        self._evict_expired()
        log = ReplayableRunEventLog(run_id=run_id)
        self._runs[run_id] = log
        return log

    def get_run(self, run_id: str) -> ReplayableRunEventLog | None:
        """Look up an active or recently completed run log."""
        self._evict_expired()
        return self._runs.get(run_id)
