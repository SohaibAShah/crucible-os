"""Keeps Gemini calls within per-minute limits and remembers when a daily quota is used up."""

import asyncio
from collections import defaultdict, deque
from collections.abc import Awaitable, Callable
from datetime import datetime, timedelta, timezone
from functools import lru_cache
import time
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

OnWait = Callable[[float], Awaitable[None]]

WINDOW_S = 61.0
# Re-check a used-up daily quota this often, so enabling billing takes effect without a restart.
DAILY_RECHECK_S = 1800.0


class DailyQuotaExhausted(RuntimeError):
    """Every configured model has used up its daily quota."""


def next_quota_reset() -> datetime:
    """Gemini daily quotas reset at midnight Pacific time."""
    try:
        pacific = ZoneInfo("America/Los_Angeles")
    except ZoneInfoNotFoundError:  # slim containers may ship without tzdata
        pacific = timezone(timedelta(hours=-8))
    tomorrow = datetime.now(pacific).date() + timedelta(days=1)
    return datetime(tomorrow.year, tomorrow.month, tomorrow.day, tzinfo=pacific).astimezone(timezone.utc)


def quota_message() -> str:
    """User-facing explanation of a used-up daily quota."""
    return (
        "Gemini's daily quota for live runs is used up. It resets around "
        f"{next_quota_reset():%H:%M} UTC. Recorded reference runs still work."
    )


class ModelPacer:
    """Sliding-window limiter per model; ``rpm`` <= 0 disables pacing but not quota tracking."""

    def __init__(self, rpm: int) -> None:
        self.rpm = rpm
        self._calls: dict[str, deque[float]] = defaultdict(deque)
        self._blocked_until: dict[str, float] = {}
        self._daily_until: dict[str, float] = {}

    def block(self, model: str, seconds: float) -> None:
        """Avoid a model for a while, e.g. after it returned a per-minute 429."""
        until = time.monotonic() + seconds
        self._blocked_until[model] = max(until, self._blocked_until.get(model, 0.0))

    def mark_daily_exhausted(self, model: str) -> None:
        """Record that a model reported its per-day quota as used up."""
        until_reset = (next_quota_reset() - datetime.now(timezone.utc)).total_seconds()
        self._daily_until[model] = time.monotonic() + min(until_reset, DAILY_RECHECK_S)

    def exhausted(self, models: list[str]) -> bool:
        """Whether every given model is out of daily quota."""
        now = time.monotonic()
        return all(self._daily_until.get(m, 0.0) > now for m in models)

    def _wait_s(self, model: str, now: float) -> float:
        wait = max(self._blocked_until.get(model, 0.0) - now, 0.0)
        if self.rpm > 0:
            calls = self._calls[model]
            while calls and now - calls[0] >= WINDOW_S:
                calls.popleft()
            if len(calls) >= self.rpm:
                wait = max(wait, calls[0] + WINDOW_S - now)
        return wait

    async def acquire(self, models: list[str], on_wait: OnWait | None = None) -> str:
        """Return the first model with capacity, waiting for the soonest one if none has any."""
        while True:
            if self.exhausted(models):
                raise DailyQuotaExhausted(quota_message())
            now = time.monotonic()
            usable = [m for m in models if self._daily_until.get(m, 0.0) <= now]
            waits = [self._wait_s(m, now) for m in usable]
            shortest = min(waits)
            if shortest <= 0:
                model = usable[waits.index(shortest)]
                self._calls[model].append(now)
                return model
            if on_wait is not None:
                await on_wait(shortest)
            await asyncio.sleep(shortest)


@lru_cache(maxsize=None)
def shared_pacer(rpm: int) -> ModelPacer:
    """One pacer per process: limits apply to the API key, not to a single run."""
    return ModelPacer(rpm)
