"""Canonical JSON and the digests built on it.

Two digests carry the security properties of the gateway:

* the *argument digest* binds an approval to one client, one tool and one exact
  argument object, so an approval cannot be replayed with a changed argument;
* the *definition hash* pins a downstream tool's name, description and schemas,
  so a changed description is noticed.

Canonical form: UTF-8 JSON, keys sorted, no insignificant whitespace, no NaN.
Python's JSON encoder keeps ``5`` and ``5.0`` apart, and ``5`` and ``"5"``, so
those count as different arguments (the conservative direction: the caller is
asked for a fresh approval). Key order does not matter.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

# Fields of a tool definition that a model reads or that shape its arguments.
# Icons and _meta are left out on purpose: they do not reach the model's prompt.
DEFINITION_FIELDS = ("name", "title", "description", "inputSchema", "outputSchema", "annotations")


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def sha256_digest(value: Any) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(value)).hexdigest()


def args_digest(client_id: str, tool: str, arguments: dict[str, Any] | None) -> str:
    return sha256_digest({"client": client_id, "tool": tool, "arguments": arguments or {}})


def definition_hash(tool: dict[str, Any]) -> str:
    """Hash a tool definition given in wire form (camelCase keys)."""
    return sha256_digest(definition_view(tool))


def definition_view(tool: dict[str, Any]) -> dict[str, Any]:
    """The part of a wire-form tool definition that the pin covers (and the only part the gateway offers)."""
    return {k: tool[k] for k in DEFINITION_FIELDS if tool.get(k) is not None}
