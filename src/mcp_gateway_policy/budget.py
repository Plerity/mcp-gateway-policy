"""A time budget for looking at one result.

Screening and redaction run regular expressions over text that a downstream server controls. Auditing each
pattern for slow inputs was tried twice and missed some both times, so the bound does not depend on the patterns:
each search runs with the time that is left of one budget, and the matching engine (the ``regex`` package)
stops the match when that time is gone. A result that needs longer is refused and is not passed on unchecked when the budget runs out.

The one-second budget has two parts, and a result is refused when either runs out. Each search is given the time left
as the `regex` package's `timeout`, which counts processor time summed over the threads of the gateway process, so
searches that run at the same moment share it. Before each search a wall-clock deadline of one second, counted from
the start of the result's turn, is also checked, so a result whose next search would start after a second of real
time has passed is refused; a search that has started is stopped only by the engine's limit, so the last search can
finish after the deadline, on a busy machine as the measured case shows.
Results checked at the same moment can be refused although each passes alone, and the real time of one result is not
bounded by the second plus the linear work around the searches; the README ("What this does not do") gives what was
measured.

The checks run on a worker thread and the matching engine releases the interpreter lock while it matches, so the
gateway keeps serving other clients while one result is being checked. Only ``INSPECT_SLOTS`` results are checked at
once (and only ``INSPECT_SLOTS_PER_CLIENT`` for one client), and a result's budget starts when it gets its turn, so a
burst of ordinary results queues instead of being refused for waiting, and one client's burst is not queued in front
of another client's call. A turn is given back when the check that holds it has ended (finished, failed, or cancelled
before it started), so a call that the client abandons keeps its turn until its check is over.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable

# Seconds allowed for screening plus redaction of one result. Ordinary results of the largest permitted size take
# a small fraction of this (README, "Limits").
TIME_BUDGET_S = 1.0

# How many results are checked at the same moment, in all and for one client. The checks share one interpreter lock
# for everything that is not a search, so more at once would only make each take longer; a result's budget starts
# when it gets its turn. One client's burst waits behind that client's own earlier results, not in front of another
# client's call.
INSPECT_SLOTS = 4
INSPECT_SLOTS_PER_CLIENT = 2


class BudgetExceeded(Exception):
    """The time budget for checking one result ran out. ``phase`` is ``screening`` or ``redaction``."""

    def __init__(self, phase: str) -> None:
        super().__init__(f"the time budget ran out during {phase}")
        self.phase = phase


class Deadline:
    """One budget, shared by every search made while checking a result."""

    def __init__(self, seconds: float = TIME_BUDGET_S) -> None:
        self.seconds = seconds
        self._end = time.monotonic() + seconds

    def remaining(self, phase: str) -> float:
        """Seconds left, for a search's ``timeout``; raises when none are."""
        left = self._end - time.monotonic()
        if left <= 0:
            raise BudgetExceeded(phase)
        return left


class Slots:
    """Turns for checking results: at most ``total`` at once, and at most ``per_client`` for one client."""

    def __init__(self, total: int, per_client: int) -> None:
        self._total = asyncio.Semaphore(max(1, total))
        self._per_client = max(1, min(per_client, total))
        self._clients: dict[str, asyncio.Semaphore] = {}

    async def acquire(self, client: str) -> Callable[[], None]:
        """Wait for a turn and return the function that gives it back (call it from the event loop thread)."""
        sem = self._clients.get(client)
        if sem is None:
            sem = self._clients[client] = asyncio.Semaphore(self._per_client)
        await sem.acquire()  # wait behind this client's own results first, holding nothing that another client needs
        try:
            await self._total.acquire()
        except BaseException:
            sem.release()
            raise

        def release() -> None:
            self._total.release()
            sem.release()

        return release
