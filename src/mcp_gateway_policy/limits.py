"""Per-client and per-tool rate limits, and a per-client budget.

Sliding window: a call is refused when ``calls_per_window`` calls (or the
per-tool figure for that tool) already happened in the last ``window_seconds``.
The budget is a lifetime total for the gateway process (calls and result
bytes); it resets when the gateway restarts. State is in memory, so with more
than one gateway process each process counts alone.
"""

from __future__ import annotations

import time
from collections import defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass

from .policy import Limits


@dataclass(frozen=True)
class LimitDecision:
    ok: bool
    reason: str | None = None
    retry_after: float | None = None


class Limiter:
    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._client_hits: dict[str, deque[float]] = defaultdict(deque)
        self._tool_hits: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self._calls: dict[str, int] = defaultdict(int)
        self._bytes: dict[str, int] = defaultdict(int)

    @staticmethod
    def _trim(q: deque[float], now: float, window: float) -> None:
        while q and now - q[0] >= window:
            q.popleft()

    def admit(self, client_id: str, tool: str, limits: Limits) -> LimitDecision:
        """Check every limit; record the call only if all pass."""
        now = self._clock()
        if limits.budget_calls is not None and self._calls[client_id] >= limits.budget_calls:
            return LimitDecision(False, "budget_calls_exhausted")
        if limits.budget_result_bytes is not None and self._bytes[client_id] >= limits.budget_result_bytes:
            return LimitDecision(False, "budget_bytes_exhausted")
        cq = self._client_hits[client_id]
        tq = self._tool_hits[(client_id, tool)]
        self._trim(cq, now, limits.window_seconds)
        self._trim(tq, now, limits.window_seconds)
        if limits.calls_per_window is not None and len(cq) >= limits.calls_per_window:
            return LimitDecision(False, "rate_limit_client", max(0.0, limits.window_seconds - (now - cq[0])))
        per_tool = limits.per_tool.get(tool)
        if per_tool is not None and len(tq) >= per_tool:
            return LimitDecision(False, "rate_limit_tool", max(0.0, limits.window_seconds - (now - tq[0])))
        cq.append(now)
        tq.append(now)
        self._calls[client_id] += 1
        return LimitDecision(True)

    def add_result_bytes(self, client_id: str, n: int) -> None:
        self._bytes[client_id] += n
