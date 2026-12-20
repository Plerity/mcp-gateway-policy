"""Staged writes: pending requests, approvals, and one-time use.

A write call from a ``staged_write`` client does not reach the downstream
server. It becomes a row here, carrying the client, the tool, the arguments and
a digest over (client, tool, arguments). A person decides through the approver
CLI; the decision row records who, when and the digest they were shown.

A call runs only if a row with the *same digest* is ``approved``, unexpired and
unused; running it marks the row ``used`` in one atomic update, so an approval
is good for exactly one execution. Change one argument and the digest changes:
the call is a new request, and an approval presented for the old digest is
refused.

Storage is one SQLite file (WAL). The arguments are stored so the approver can
read what they are approving; treat the file as sensitive.
"""

from __future__ import annotations

import json
import os
import secrets
import sqlite3
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .canon import args_digest

SCHEMA = """
create table if not exists approvals (
    id          text primary key,
    client_id   text not null,
    tool        text not null,
    digest      text not null,
    arguments   text not null,
    state       text not null check (state in ('pending','approved','rejected','used')),
    created_at  real not null,
    expires_at  real not null,
    decided_by  text,
    decided_at  real,
    decided_digest text,
    used_at     real
);
create index if not exists approvals_lookup on approvals (client_id, tool, digest);
"""


@dataclass(frozen=True)
class Approval:
    id: str
    client_id: str
    tool: str
    digest: str
    arguments: dict[str, Any]
    state: str
    created_at: float
    expires_at: float
    decided_by: str | None
    decided_at: float | None
    decided_digest: str | None
    used_at: float | None

    def expired(self, now: float) -> bool:
        return now >= self.expires_at


def _row(r: sqlite3.Row) -> Approval:
    return Approval(
        id=r["id"],
        client_id=r["client_id"],
        tool=r["tool"],
        digest=r["digest"],
        arguments=json.loads(r["arguments"]),
        state=r["state"],
        created_at=r["created_at"],
        expires_at=r["expires_at"],
        decided_by=r["decided_by"],
        decided_at=r["decided_at"],
        decided_digest=r["decided_digest"],
        used_at=r["used_at"],
    )


class ApprovalStore:
    def __init__(self, path: str | Path, clock: Callable[[], float] = time.time) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._clock = clock
        # Create the file private *before* SQLite opens it: the write-ahead and shared-memory files take the
        # database file's permissions when they are created, and they hold the same argument text.
        os.close(os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600))
        self._db = sqlite3.connect(self.path, isolation_level=None, timeout=10)
        self._db.row_factory = sqlite3.Row
        self._db.execute("pragma journal_mode=wal")
        self._db.executescript(SCHEMA)
        for suffix in ("", "-wal", "-shm"):
            side = self.path.with_name(self.path.name + suffix)
            if side.exists():
                side.chmod(0o600)

    def close(self) -> None:
        self._db.close()

    # --- gateway side -------------------------------------------------

    def stage(self, client_id: str, tool: str, arguments: dict[str, Any], ttl: float) -> Approval:
        """Create a pending request, or return the live one for the same digest."""
        digest = args_digest(client_id, tool, arguments)
        now = self._clock()
        existing = self.find(client_id, tool, digest)
        if existing is not None and existing.state == "pending" and not existing.expired(now):
            return existing
        rid = "apr_" + secrets.token_hex(6)
        self._db.execute(
            "insert into approvals (id, client_id, tool, digest, arguments, state, created_at, expires_at)"
            " values (?,?,?,?,?,'pending',?,?)",
            (rid, client_id, tool, digest, json.dumps(arguments, sort_keys=True), now, now + ttl),
        )
        got = self.get(rid)
        assert got is not None
        return got

    def find(self, client_id: str, tool: str, digest: str) -> Approval | None:
        """The most useful row for this digest: an approved unused one first, else the newest."""
        rows = self._db.execute(
            "select * from approvals where client_id=? and tool=? and digest=? order by created_at desc",
            (client_id, tool, digest),
        ).fetchall()
        now = self._clock()
        approved = [_row(r) for r in rows if r["state"] == "approved" and now < r["expires_at"]]
        if approved:
            return approved[0]
        return _row(rows[0]) if rows else None

    def get(self, rid: str) -> Approval | None:
        r = self._db.execute("select * from approvals where id=?", (rid,)).fetchone()
        return _row(r) if r else None

    def consume(self, rid: str, digest: str) -> bool:
        """Atomically move ``approved`` to ``used``; false if it was not approved, unexpired and matching."""
        now = self._clock()
        cur = self._db.execute(
            "update approvals set state='used', used_at=? where id=? and state='approved'"
            " and digest=? and expires_at>?",
            (now, rid, digest, now),
        )
        return cur.rowcount == 1

    # --- approver side ------------------------------------------------

    def pending(self) -> list[Approval]:
        now = self._clock()
        rows = self._db.execute("select * from approvals where state='pending' order by created_at").fetchall()
        return [a for a in map(_row, rows) if not a.expired(now)]

    def decide(self, rid: str, *, approve: bool, by: str, shown_digest: str) -> Approval:
        """Record a decision. ``shown_digest`` is the digest the approver was shown; it must still match."""
        if not by.strip():
            raise ValueError("an approval needs a name in 'by'")
        a = self.get(rid)
        if a is None:
            raise KeyError(rid)
        if a.state != "pending":
            raise ValueError(f"request {rid} is {a.state}, not pending")
        if a.expired(self._clock()):
            raise ValueError(f"request {rid} has expired")
        if a.digest != shown_digest:
            raise ValueError("the digest shown to the approver does not match the stored request")
        self._db.execute(
            "update approvals set state=?, decided_by=?, decided_at=?, decided_digest=? where id=? and state='pending'",
            ("approved" if approve else "rejected", by.strip(), self._clock(), shown_digest, rid),
        )
        out = self.get(rid)
        assert out is not None
        return out
