"""Append-only decision log: JSON lines, each linked to the one before by a hash.

Each line holds ``seq``, ``ts``, ``prev`` (the previous line's ``hash``), the
event fields, and ``hash`` = SHA-256 over the canonical JSON of the line without
its ``hash`` field. Editing, deleting or reordering a line in the middle breaks
the chain at that line; ``verify`` reports every line that fails.

What goes into a line is bounded and escaped, because some of it is chosen by a
client (a tool name, a client id): every string is cut to ``MAX_FIELD_CHARS``
(with a note of how much was cut), lists and mappings are cut to
``MAX_ITEMS`` entries, and the line is written as ASCII JSON, so it can never
contain a raw line or paragraph separator. Lines end at ``\\n`` only.

If a line cannot be written (the disk is full, the file is read-only, the file's
last line is unreadable) ``append`` raises ``DecisionLogError`` and the gateway
refuses the call: a decision that cannot be recorded is not taken.

Limits, stated plainly: truncating the *end* of the file is not detectable from
the file alone (record the head hash somewhere else if that matters), and
anyone who can rewrite the whole file can rebuild a consistent chain. The log
is tamper-evident for edits in the middle, not tamper-proof.

The log never stores tool arguments or results: only digests, sizes and counts.
Several processes (the gateway and the approver CLI) may append to one file; an
exclusive ``flock`` serialises the read-tail-then-append step.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import math
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .canon import canonical_json

GENESIS = "0" * 64
MAX_FIELD_CHARS = 256
MAX_ITEMS = 32
_CHUNK = 65536


class DecisionLogError(RuntimeError):
    """The decision log could not be read or written."""


def _line_hash(entry: dict[str, Any]) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(canonical_json(body)).hexdigest()


def _utc_now() -> str:
    t = time.time()
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + f".{int((t % 1) * 1000):03d}Z"


def bound(value: Any, depth: int = 0) -> Any:
    """Cut a value to a size that is safe to write: strings, list lengths, mapping sizes and depth."""
    if isinstance(value, str):
        if len(value) <= MAX_FIELD_CHARS:
            return value
        return value[:MAX_FIELD_CHARS] + f"...[+{len(value) - MAX_FIELD_CHARS} chars]"
    if isinstance(value, (list, tuple)):
        if depth >= 3:
            return f"[{len(value)} items]"
        return [bound(v, depth + 1) for v in list(value)[:MAX_ITEMS]]
    if isinstance(value, dict):
        if depth >= 3:
            return f"{{{len(value)} keys}}"
        return {str(bound(str(k), depth + 1)): bound(v, depth + 1) for k, v in list(value.items())[:MAX_ITEMS]}
    if isinstance(value, float) and not math.isfinite(value):
        return str(value)
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return bound(str(value), depth + 1)


class DecisionLog:
    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if not self.path.exists():
            fd = os.open(self.path, os.O_CREAT | os.O_WRONLY | os.O_APPEND, 0o600)
            os.close(fd)

    def _tail(self, f: Any) -> tuple[int, str]:
        """Sequence number and hash of the last line, however long that line is."""
        size = f.seek(0, os.SEEK_END)
        if size == 0:
            return 0, GENESIS
        f.seek(max(0, size - 2))
        tail = f.read(2)
        if not tail.endswith(b"\n"):  # a write that stopped one byte short would otherwise be joined to the next line
            raise DecisionLogError("the decision log does not end with a newline")
        if tail == b"\n\n":  # a blank line would make ``verify`` fail at it for good while appends went on after it
            raise DecisionLogError("the decision log ends with a blank line")
        end = size
        buf = b""
        while end > 0:
            start = max(0, end - _CHUNK)
            f.seek(start)
            buf = f.read(end - start) + buf
            end = start
            body = buf.rstrip(b"\n")
            if b"\n" in body or end == 0:
                break
        last = buf.rstrip(b"\n").rsplit(b"\n", 1)[-1]
        try:
            entry = json.loads(last)
            return int(entry["seq"]), str(entry["hash"])
        except (ValueError, KeyError, TypeError) as exc:
            raise DecisionLogError("the last line of the decision log is not a log entry") from exc

    def append(self, event: str, **fields: Any) -> dict[str, Any]:
        try:
            # Opened with a private mode every time, so a file removed while the gateway runs is recreated private.
            with os.fdopen(os.open(self.path, os.O_CREAT | os.O_RDWR | os.O_APPEND, 0o600), "a+b") as f:
                fcntl.flock(f, fcntl.LOCK_EX)
                try:
                    seq, prev = self._tail(f)
                    entry: dict[str, Any] = {"seq": seq + 1, "ts": _utc_now(), "event": event, "prev": prev}
                    entry.update({k: bound(v) for k, v in fields.items() if v is not None})
                    entry["hash"] = _line_hash(entry)
                    f.seek(0, os.SEEK_END)
                    f.write(json.dumps(entry, sort_keys=True, ensure_ascii=True).encode() + b"\n")
                    f.flush()
                finally:
                    fcntl.flock(f, fcntl.LOCK_UN)
        except (OSError, ValueError, TypeError) as exc:
            raise DecisionLogError(f"cannot write the decision log: {type(exc).__name__}") from exc
        return entry

    def entries(self) -> list[dict[str, Any]]:
        return [json.loads(line) for line in self.path.read_text(encoding="utf-8").split("\n") if line.strip()]


@dataclass(frozen=True)
class Verification:
    ok: bool
    lines: int
    head: str
    errors: list[tuple[int, str]] = field(default_factory=list)

    @property
    def error(self) -> str | None:
        return self.errors[0][1] if self.errors else None

    @property
    def bad_line(self) -> int | None:
        return self.errors[0][0] if self.errors else None


def verify(path: str | os.PathLike[str]) -> Verification:
    """Walk the chain from the first line and report every line that fails.

    After a failing line the walk continues from what that line itself claims (its own ``hash`` and
    ``seq``), so one edit is reported once and a second, separate edit later is still found.
    """
    raw = Path(path).read_bytes().decode("utf-8", errors="replace")
    lines = raw.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    prev = GENESIS
    expected = 1
    errors: list[tuple[int, str]] = []
    for n, text in enumerate(lines, start=1):
        try:
            entry = json.loads(text)
        except ValueError:
            if n == len(lines) and not raw.endswith("\n"):
                errors.append((n, "last line is incomplete (the file does not end with a newline); cut the file back to the last newline to resume"))
            else:
                errors.append((n, "line is not JSON"))
            expected += 1
            continue
        if not isinstance(entry, dict):
            errors.append((n, "line is not a log entry"))
            expected += 1
            continue
        problems: list[str] = []
        if n == len(lines) and not raw.endswith("\n"):
            problems.append("last line is incomplete (the file does not end with a newline); cut the file back to the last newline to resume")
        if entry.get("seq") != expected:
            problems.append(f"sequence is {entry.get('seq')!r}, expected {expected}")
        if entry.get("prev") != prev:
            problems.append("prev does not match the previous line's hash")
        try:
            content_ok = entry.get("hash") == _line_hash(entry)
        except (ValueError, TypeError):
            content_ok = False
        if not content_ok:
            problems.append("hash does not match the line's content")
        if problems:
            errors.append((n, "; ".join(problems)))
        claimed = entry.get("hash")
        prev = claimed if isinstance(claimed, str) else prev
        seq = entry.get("seq")
        expected = seq + 1 if isinstance(seq, int) else expected + 1
    return Verification(not errors, len(lines), prev, errors)
