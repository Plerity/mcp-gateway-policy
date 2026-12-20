"""The declarative policy file.

One YAML file describes the gateway, its downstream servers, how every tool is
classified, and one entry per client identity. Everything not named is denied:
a tool with no ``kind`` is neither listed nor callable, a client with no entry
sees nothing. Unknown keys are errors, and so is a key written twice in one
mapping (YAML would otherwise keep the last one silently), so a misspelt or
repeated rule cannot quietly turn into "no rule" or a different rule. Client,
server and tool names must be strings (write ``"yes"`` in quotes, not ``yes``).

``defaults`` are the starting point for every client. A client's own ``limits``,
``redaction`` or ``screening`` section is merged onto the default field by
field: a field the client names replaces the default for that field; a field it
does not name keeps the default. Two fields combine instead of replacing:
``redaction.drop_fields`` is the union of both lists and ``limits.per_tool``
merges tool by tool, so a client section can add to a default and cannot
silently remove one.

Tiers (per client):

* ``read``          read tools only, called directly
* ``staged_write``  read tools directly; write tools only through an approval
* ``write``         read and write tools, called directly

``allow`` and ``deny`` (fnmatch patterns over ``server.tool`` names) narrow a
tier further; ``deny`` wins.
"""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import yaml

Tier = Literal["read", "staged_write", "write"]
TIERS: tuple[str, ...] = ("read", "staged_write", "write")


class PolicyError(ValueError):
    """The policy file is malformed."""


class _UniqueKeyLoader(yaml.SafeLoader):
    """``yaml.safe_load`` that refuses a key written twice in one mapping (merge keys ``<<`` are exempt)."""

    def construct_mapping(self, node: Any, deep: bool = False) -> dict[Any, Any]:
        if isinstance(node, yaml.MappingNode):
            seen: set[Any] = set()
            for key_node, _value_node in node.value:
                if key_node.tag == "tag:yaml.org,2002:merge":
                    continue
                key = self.construct_object(key_node, deep=True)
                try:
                    dup = key in seen
                except TypeError:
                    raise PolicyError(f"line {key_node.start_mark.line + 1}: a mapping key must be a plain value") from None
                if dup:
                    raise PolicyError(f"line {key_node.start_mark.line + 1}: key {key!r} appears twice in one mapping")
                seen.add(key)
        return super().construct_mapping(node, deep)


def _only(d: dict[str, Any], allowed: set[str], where: str) -> None:
    extra = set(d) - allowed
    if extra:
        raise PolicyError(f"{where}: unknown key(s) {sorted(map(str, extra))}")


def _req_dict(v: Any, where: str) -> dict[str, Any]:
    if v is None:
        return {}
    if not isinstance(v, dict):
        raise PolicyError(f"{where}: expected a mapping")
    return v


def _pos_int(v: Any, where: str, *, allow_none: bool = True) -> int | None:
    if v is None and allow_none:
        return None
    if isinstance(v, bool) or not isinstance(v, int) or v <= 0:
        raise PolicyError(f"{where}: expected a positive integer")
    return v


@dataclass(frozen=True)
class Limits:
    calls_per_window: int | None = None
    window_seconds: float = 60.0
    per_tool: dict[str, int] = field(default_factory=dict)
    budget_calls: int | None = None
    budget_result_bytes: int | None = None

    @classmethod
    def parse(cls, raw: Any, where: str) -> Limits:
        d = _req_dict(raw, where)
        _only(d, {"calls_per_window", "window_seconds", "per_tool", "budget_calls", "budget_result_bytes"}, where)
        window = d.get("window_seconds", 60)
        if isinstance(window, bool) or not isinstance(window, (int, float)) or window <= 0:
            raise PolicyError(f"{where}.window_seconds: expected a positive number")
        per_tool = {str(k): int(_pos_int(v, f"{where}.per_tool.{k}", allow_none=False) or 0) for k, v in _req_dict(d.get("per_tool"), where).items()}
        return cls(
            calls_per_window=_pos_int(d.get("calls_per_window"), f"{where}.calls_per_window"),
            window_seconds=float(window),
            per_tool=per_tool,
            budget_calls=_pos_int(d.get("budget_calls"), f"{where}.budget_calls"),
            budget_result_bytes=_pos_int(d.get("budget_result_bytes"), f"{where}.budget_result_bytes"),
        )


@dataclass(frozen=True)
class Redaction:
    mask_emails: bool = True
    drop_fields: frozenset[str] = frozenset()
    max_result_bytes: int | None = 65536
    on_oversize: Literal["refuse", "truncate"] = "refuse"

    @classmethod
    def parse(cls, raw: Any, where: str) -> Redaction:
        d = _req_dict(raw, where)
        _only(d, {"mask_emails", "drop_fields", "max_result_bytes", "on_oversize"}, where)
        on_oversize = d.get("on_oversize", "refuse")
        if on_oversize not in ("refuse", "truncate"):
            raise PolicyError(f"{where}.on_oversize: expected 'refuse' or 'truncate'")
        fields = d.get("drop_fields", [])
        if not isinstance(fields, list) or not all(isinstance(x, str) for x in fields):
            raise PolicyError(f"{where}.drop_fields: expected a list of field names")
        mask = d.get("mask_emails", True)
        if not isinstance(mask, bool):
            raise PolicyError(f"{where}.mask_emails: expected true or false")
        return cls(
            mask_emails=mask,
            drop_fields=frozenset(fields),
            max_result_bytes=_pos_int(d["max_result_bytes"], f"{where}.max_result_bytes") if "max_result_bytes" in d else 65536,
            on_oversize=on_oversize,
        )


@dataclass(frozen=True)
class Screening:
    mode: Literal["off", "flag", "quarantine"] = "quarantine"

    @classmethod
    def parse(cls, raw: Any, where: str) -> Screening:
        d = _req_dict(raw, where)
        _only(d, {"mode"}, where)
        mode = d.get("mode", "quarantine")
        if mode not in ("off", "flag", "quarantine"):
            raise PolicyError(f"{where}.mode: expected off, flag or quarantine")
        return cls(mode=mode)


@dataclass(frozen=True)
class Pinning:
    recheck: Literal["every_call", "ttl"] = "every_call"
    ttl_seconds: float = 5.0

    @classmethod
    def parse(cls, raw: Any, where: str) -> Pinning:
        d = _req_dict(raw, where)
        _only(d, {"recheck", "ttl_seconds"}, where)
        recheck = d.get("recheck", "every_call")
        if recheck not in ("every_call", "ttl"):
            raise PolicyError(f"{where}.recheck: expected every_call or ttl")
        ttl = d.get("ttl_seconds", 5.0)
        if isinstance(ttl, bool) or not isinstance(ttl, (int, float)) or ttl < 0:
            raise PolicyError(f"{where}.ttl_seconds: expected a non-negative number")
        return cls(recheck=recheck, ttl_seconds=float(ttl))


@dataclass(frozen=True)
class ServerRef:
    name: str
    url: str
    audience: str
    client_id: str | None = None
    credential_env: str | None = None
    token_endpoint: str | None = None
    scope: str | None = None


@dataclass(frozen=True)
class ToolRule:
    name: str
    kind: Literal["read", "write"]


@dataclass(frozen=True)
class ClientPolicy:
    client_id: str
    tier: Tier
    allow: tuple[str, ...] = ("*",)
    deny: tuple[str, ...] = ()
    limits: Limits = field(default_factory=Limits)
    redaction: Redaction = field(default_factory=Redaction)
    screening: Screening = field(default_factory=Screening)


@dataclass(frozen=True)
class GatewaySettings:
    resource: str
    issuer: str
    jwks_uri: str | None = None
    required_scope: str = "gateway:use"
    approval_ttl_seconds: float = 900.0
    clock_skew_seconds: float = 5.0  # tolerated difference between the authorization server's clock and this one


@dataclass(frozen=True)
class Policy:
    gateway: GatewaySettings
    servers: dict[str, ServerRef]
    tools: dict[str, ToolRule]
    clients: dict[str, ClientPolicy]
    pinning: Pinning

    def client(self, client_id: str) -> ClientPolicy | None:
        return self.clients.get(client_id)

    def mode_for(self, cp: ClientPolicy, tool: str) -> Literal["direct", "staged"] | None:
        """How ``cp`` may use ``tool``: directly, only through an approval, or not at all."""
        rule = self.tools.get(tool)
        if rule is None:
            return None
        if any(fnmatch.fnmatchcase(tool, p) for p in cp.deny):
            return None
        if not any(fnmatch.fnmatchcase(tool, p) for p in cp.allow):
            return None
        if rule.kind == "read":
            return "direct"
        if cp.tier == "write":
            return "direct"
        if cp.tier == "staged_write":
            return "staged"
        return None


def _merged(default: Any, own: Any, where: str) -> dict[str, Any]:
    """A client's section laid over the default section, field by field (see the module docstring)."""
    out = dict(_req_dict(default, where))
    mine = _req_dict(own, where)
    for key, value in mine.items():
        if value is None and out.get(key) is not None:
            raise PolicyError(f"{where}.{key}: a blank value would silently remove the default; write the value you want")
        if key == "drop_fields" and isinstance(out.get(key), list) and isinstance(value, list):
            out[key] = list(dict.fromkeys([*out[key], *value]))
        elif key == "per_tool" and isinstance(out.get(key), dict) and isinstance(value, dict):
            out[key] = {**out[key], **value}
        else:
            out[key] = value
    return out


def _parse_client(cid: str, raw: Any, defaults: dict[str, Any]) -> ClientPolicy:
    where = f"clients.{cid}"
    d = _req_dict(raw, where)
    _only(d, {"tier", "allow", "deny", "limits", "redaction", "screening"}, where)
    tier = d.get("tier")
    if tier not in TIERS:
        raise PolicyError(f"{where}.tier: expected one of {list(TIERS)}")

    def patterns(key: str, default: list[str]) -> tuple[str, ...]:
        v = d.get(key, default)
        if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
            raise PolicyError(f"{where}.{key}: expected a list of patterns")
        return tuple(v)

    return ClientPolicy(
        client_id=cid,
        tier=tier,
        allow=patterns("allow", ["*"]),
        deny=patterns("deny", []),
        limits=Limits.parse(_merged(defaults.get("limits"), d.get("limits"), f"{where}.limits"), f"{where}.limits"),
        redaction=Redaction.parse(_merged(defaults.get("redaction"), d.get("redaction"), f"{where}.redaction"), f"{where}.redaction"),
        screening=Screening.parse(_merged(defaults.get("screening"), d.get("screening"), f"{where}.screening"), f"{where}.screening"),
    )


def parse_policy(raw: Any) -> Policy:
    top = _req_dict(raw, "policy")
    _only(top, {"version", "gateway", "servers", "tools", "defaults", "clients"}, "policy")
    version = top.get("version")
    if isinstance(version, bool) or version != 1:
        raise PolicyError("policy.version: expected 1")

    g = _req_dict(top.get("gateway"), "gateway")
    _only(g, {"resource", "issuer", "jwks_uri", "required_scope", "approval_ttl_seconds", "clock_skew_seconds"}, "gateway")
    for key in ("resource", "issuer"):
        if not isinstance(g.get(key), str) or not g[key]:
            raise PolicyError(f"gateway.{key}: required")
    ttl = g.get("approval_ttl_seconds", 900)
    if isinstance(ttl, bool) or not isinstance(ttl, (int, float)) or ttl <= 0:
        raise PolicyError("gateway.approval_ttl_seconds: expected a positive number")
    skew = g.get("clock_skew_seconds", 5)
    if isinstance(skew, bool) or not isinstance(skew, (int, float)) or not 0 <= skew <= 300:
        raise PolicyError("gateway.clock_skew_seconds: expected a number from 0 to 300")
    gateway = GatewaySettings(
        resource=g["resource"],
        issuer=g["issuer"],
        jwks_uri=g.get("jwks_uri"),
        required_scope=g.get("required_scope", "gateway:use"),
        approval_ttl_seconds=float(ttl),
        clock_skew_seconds=float(skew),
    )

    servers: dict[str, ServerRef] = {}
    for name, sraw in _req_dict(top.get("servers"), "servers").items():
        if not isinstance(name, str):
            raise PolicyError(f"servers.{name!r}: a server name must be a string (put it in quotes)")
        sd = _req_dict(sraw, f"servers.{name}")
        _only(sd, {"url", "audience", "client_id", "credential_env", "token_endpoint", "scope"}, f"servers.{name}")
        if "." in name or not name:
            raise PolicyError(f"servers.{name}: server names may not contain '.'")
        if not sd.get("url"):
            raise PolicyError(f"servers.{name}.url: required")
        servers[name] = ServerRef(
            name=name,
            url=sd["url"],
            audience=sd.get("audience", sd["url"]),
            client_id=sd.get("client_id"),
            credential_env=sd.get("credential_env"),
            token_endpoint=sd.get("token_endpoint"),
            scope=sd.get("scope"),
        )

    tools: dict[str, ToolRule] = {}
    for tname, traw in _req_dict(top.get("tools"), "tools").items():
        if not isinstance(tname, str):
            raise PolicyError(f"tools.{tname!r}: a tool name must be a string (put it in quotes)")
        td = _req_dict(traw, f"tools.{tname}")
        _only(td, {"kind"}, f"tools.{tname}")
        server, _, bare = tname.partition(".")
        if server not in servers or not bare:
            raise PolicyError(f"tools.{tname}: expected '<server>.<tool>' with a declared server")
        if td.get("kind") not in ("read", "write"):
            raise PolicyError(f"tools.{tname}.kind: expected read or write")
        tools[tname] = ToolRule(tname, td["kind"])

    defaults = _req_dict(top.get("defaults"), "defaults")
    _only(defaults, {"limits", "redaction", "screening", "pinning"}, "defaults")

    clients: dict[str, ClientPolicy] = {}
    for cid, craw in _req_dict(top.get("clients"), "clients").items():
        if not isinstance(cid, str):
            raise PolicyError(f"clients.{cid!r}: a client name must be a string (put it in quotes)")
        clients[cid] = _parse_client(cid, craw, defaults)
    return Policy(
        gateway=gateway,
        servers=servers,
        tools=tools,
        clients=clients,
        pinning=Pinning.parse(defaults.get("pinning"), "defaults.pinning"),
    )


def load_policy(path: str | Path) -> Policy:
    try:
        raw = yaml.load(Path(path).read_text(encoding="utf-8"), Loader=_UniqueKeyLoader)  # noqa: S506 (a SafeLoader subclass)
    except yaml.YAMLError as exc:
        raise PolicyError(f"{path}: not valid YAML ({type(exc).__name__})") from exc
    return parse_policy(raw)
