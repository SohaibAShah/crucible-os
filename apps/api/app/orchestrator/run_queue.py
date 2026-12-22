"""First-come, first-served queue so concurrent visitors do not break each other's runs."""

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager


class RunQueue:
    """Admits ``max_active`` runs at a time and reports queue positions."""

    def __init__(self, max_active: int = 1, max_waiting: int = 5) -> None:
        self.max_active = max(1, max_active)
        self.max_waiting = max_waiting
        self._active = 0
        self._waiting: list[str] = []
        self._changed = asyncio.Condition()

    @property
    def is_full(self) -> bool:
        """Whether a new run would exceed the waiting limit."""
        return self._active >= self.max_active and len(self._waiting) >= self.max_waiting

    @asynccontextmanager
    async def slot(
        self, run_id: str, on_position: Callable[[int], Awaitable[None]]
    ) -> AsyncIterator[bool]:
        """Hold a slot; yields whether the run had to wait. Position 1 means next in line."""
        waited = False
        last_position = 0
        self._waiting.append(run_id)
        try:
            while True:
                async with self._changed:
                    position = self._waiting.index(run_id) + 1
                    if position == 1 and self._active < self.max_active:
                        self._waiting.remove(run_id)
                        self._active += 1
                        self._changed.notify_all()
                        break
                    if position == last_position:
                        await self._changed.wait()
                        continue
                waited, last_position = True, position
                await on_position(position)
        except BaseException:
            async with self._changed:
                if run_id in self._waiting:
                    self._waiting.remove(run_id)
                self._changed.notify_all()
            raise
        try:
            yield waited
        finally:
            async with self._changed:
                self._active -= 1
                self._changed.notify_all()
