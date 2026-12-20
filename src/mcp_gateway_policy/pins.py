"""Tool-description pins.

``pin`` connects to each downstream server, lists its tools, and records a
hash of every tool's name, title, description, input schema, output schema and
annotations (and the reviewed definition itself, so a later change can be shown as a
diff) next to who approved it and when. At run time the gateway refuses a
tool whose current definition hashes differently (the "rug pull": a description
that was reviewed once and then changed), and refuses a tool that was never
pinned.

What this does not cover: a downstream server that behaves differently from its
description with the description unchanged, and the window between rechecks
when ``pinning.recheck`` is ``ttl``.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class Pin:
    tool: str
    sha256: str
    approved_by: str
    approved_at: str
    definition: dict[str, Any] | None = None  # the reviewed definition itself, so a later change can be shown as a diff


class PinStore:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._pins: dict[str, Pin] = {}
        self._mtime_ns: int | None = None
        self._load()

    def _load(self) -> None:
        self._pins = {}
        if self.path.exists():
            self._mtime_ns = self.path.stat().st_mtime_ns
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            for tool, p in raw.get("pins", {}).items():
                self._pins[tool] = Pin(tool, p["sha256"], p["approved_by"], p["approved_at"], p.get("definition"))

    def _refresh(self) -> None:
        """Pick up a pin file rewritten by the ``pin`` command while the gateway runs."""
        try:
            m = self.path.stat().st_mtime_ns
        except FileNotFoundError:
            return
        if m != self._mtime_ns:
            self._load()

    def get(self, tool: str) -> Pin | None:
        self._refresh()
        return self._pins.get(tool)

    def tools(self) -> list[str]:
        self._refresh()
        return sorted(self._pins)

    def set(self, tool: str, sha256: str, approved_by: str, definition: dict[str, Any] | None = None) -> Pin:
        pin = Pin(tool, sha256, approved_by, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), definition)
        self._pins[tool] = pin
        return pin

    def remove(self, tool: str) -> None:
        self._pins.pop(tool, None)

    def save(self) -> None:
        body: dict[str, Any] = {
            "version": 1,
            "pins": {
                t: {"sha256": p.sha256, "approved_by": p.approved_by, "approved_at": p.approved_at,
                    **({"definition": p.definition} if p.definition is not None else {})}
                for t, p in sorted(self._pins.items())
            },
        }
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        fd = os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(json.dumps(body, indent=1) + "\n")
        os.replace(tmp, self.path)
