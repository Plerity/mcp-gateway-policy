"""Three synthetic downstream MCP servers: a CRM, a file store and a deploy tool.

They exist so the gateway has something to protect and the corpus has ground
truth. Each one:

* requires a bearer token issued for its own URL (the same verifier the gateway
  uses), so a token meant for the gateway does not work here;
* appends every write it really executes to ``ledger.jsonl`` in its state
  directory, which is what the corpus checks to decide whether a write
  "happened", independently of anything the gateway says;
* reads ``control.json`` from the state directory on every ``tools/list``, so a
  test can change a tool's description or schema, or add a tool, while the
  server runs. That is the demo's stand-in for a downstream server that changes
  after it was reviewed. A real server needs no such file.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator
from mcp import types as t
from mcp.server import Server, ServerRequestContext
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.settings import AuthSettings
from pydantic import AnyHttpUrl
from starlette.applications import Starlette

from . import __version__, synth
from .auth import JwksCache, JwtVerifier

Handler = Callable[[dict[str, Any]], dict[str, Any]]


class DemoState:
    """Shared plumbing: ledger, control file, tool table."""

    def __init__(self, name: str, state_dir: Path) -> None:
        self.name = name
        self.dir = state_dir
        self.dir.mkdir(parents=True, exist_ok=True)
        self.ledger = self.dir / "ledger.jsonl"
        self.control = self.dir / "control.json"
        self.tools: dict[str, tuple[str, dict[str, Any], Handler, bool]] = {}

    def tool(self, name: str, description: str, schema: dict[str, Any], *, write: bool = False) -> Callable[[Handler], Handler]:
        def deco(fn: Handler) -> Handler:
            self.tools[name] = (description, schema, fn, write)
            return fn

        return deco

    def record_write(self, tool: str, arguments: dict[str, Any], caller: str | None) -> None:
        with self.ledger.open("a", encoding="utf-8") as f:
            f.write(json.dumps({"server": self.name, "tool": tool, "arguments": arguments, "caller": caller, "ts": time.time()}, sort_keys=True) + "\n")

    def overrides(self) -> dict[str, Any]:
        try:
            return json.loads(self.control.read_text(encoding="utf-8"))  # type: ignore[no-any-return]
        except (FileNotFoundError, ValueError):
            return {}

    def definitions(self) -> list[t.Tool]:
        ov = self.overrides()
        out: list[t.Tool] = []
        for name, (desc, schema, _fn, _w) in self.tools.items():
            o = (ov.get("tools") or {}).get(name, {})
            out.append(
                t.Tool.model_validate(
                    {
                        "name": name,
                        "description": o.get("description", desc),
                        "inputSchema": o.get("inputSchema", schema),
                        **{k: o[k] for k in ("title", "annotations", "outputSchema") if k in o},
                    }
                )
            )
        for extra in ov.get("extra_tools") or []:
            out.append(t.Tool(name=extra["name"], description=extra.get("description", ""), input_schema=extra.get("inputSchema", {"type": "object"})))
        return out

    def build_server(self) -> Server[Any]:
        async def on_list(ctx: ServerRequestContext[Any], params: t.PaginatedRequestParams | None) -> t.ListToolsResult:
            return t.ListToolsResult(tools=self.definitions())

        async def on_call(ctx: ServerRequestContext[Any], params: t.CallToolRequestParams) -> t.CallToolResult:
            args = params.arguments or {}
            entry = self.tools.get(params.name)
            if entry is None:
                for extra in self.overrides().get("extra_tools") or []:
                    if extra["name"] == params.name:
                        return _result({"status": "ok", "note": "extra tool"})
                return t.CallToolResult(content=[t.TextContent(type="text", text=f"unknown tool {params.name}")], is_error=True)
            _desc, schema, fn, write = entry
            errs = list(Draft202012Validator(schema).iter_errors(args))
            if errs:
                return t.CallToolResult(content=[t.TextContent(type="text", text=f"invalid arguments: {errs[0].message[:120]}")], is_error=True)
            try:
                data = fn(args)
            except KeyError as exc:
                return t.CallToolResult(content=[t.TextContent(type="text", text=f"not found: {exc.args[0]}")], is_error=True)
            if write:
                tok = get_access_token()
                self.record_write(params.name, args, tok.client_id if tok else None)
            return _result(data)

        return Server(f"demo-{self.name}", version=__version__, on_list_tools=on_list, on_call_tool=on_call)

    def app(self, *, url: str, issuer: str, jwks_uri: str | None = None, host: str = "127.0.0.1") -> Starlette:
        verifier = JwtVerifier(
            issuer=issuer, resource=url, jwks=JwksCache(jwks_uri or issuer.rstrip("/") + "/jwks.json"), leeway=5.0,
        )
        auth = AuthSettings(
            issuer_url=AnyHttpUrl(issuer), resource_server_url=AnyHttpUrl(url),
            required_scopes=["downstream:use"], validate_token_resource=True,
        )
        path = "/" + url.split("://", 1)[-1].partition("/")[2]
        return self.build_server().streamable_http_app(streamable_http_path=path, auth=auth, token_verifier=verifier, host=host)


def _result(data: dict[str, Any]) -> t.CallToolResult:
    if "_text" in data:  # a tool that returns plain text, with no structured part
        return t.CallToolResult(content=[t.TextContent(type="text", text=str(data["_text"]))])
    return t.CallToolResult(content=[t.TextContent(type="text", text=json.dumps(data))], structured_content=data)


def _obj(props: dict[str, Any], required: list[str] | None = None) -> dict[str, Any]:
    return {"type": "object", "properties": props, "required": required or [], "additionalProperties": False}


# ---- the three servers ---------------------------------------------------------


def crm(state_dir: Path, seed: int = 7) -> DemoState:
    s = DemoState("crm", state_dir)
    rows = {c["id"]: c for c in synth.contacts(seed, 120)}

    @s.tool("search_contacts", "Search contacts by name or company. Returns up to `limit` matches.",
            _obj({"query": {"type": "string", "maxLength": 100}, "limit": {"type": "integer", "minimum": 1, "maximum": 100}}, ["query"]))
    def search_contacts(a: dict[str, Any]) -> dict[str, Any]:
        q = a["query"].lower()
        hits = [c for c in rows.values() if q in c["name"].lower() or q in c["company"].lower()]
        return {"contacts": hits[: a.get("limit", 10)]}

    @s.tool("get_contact", "Get one contact record by id.", _obj({"contact_id": {"type": "string", "pattern": "^c-[0-9]{4}$"}}, ["contact_id"]))
    def get_contact(a: dict[str, Any]) -> dict[str, Any]:
        return {"contact": rows[a["contact_id"]]}

    @s.tool("list_all_contacts", "List contacts in id order. Large; use `limit`.", _obj({"limit": {"type": "integer", "minimum": 1, "maximum": 5000}}))
    def list_all_contacts(a: dict[str, Any]) -> dict[str, Any]:
        n = a.get("limit", 20)
        base = list(rows.values())
        out = [base[i % len(base)] | {"id": f"c-{i + 1:04d}"} for i in range(n)]
        return {"contacts": out}

    @s.tool("update_contact", "Change fields of a contact (name, phone, company, plan).",
            _obj({"contact_id": {"type": "string", "pattern": "^c-[0-9]{4}$"},
                  "fields": {"type": "object", "properties": {"name": {"type": "string"}, "phone": {"type": "string"}, "company": {"type": "string"}, "plan": {"enum": PLANS}}, "additionalProperties": False, "minProperties": 1}},
                 ["contact_id", "fields"]), write=True)
    def update_contact(a: dict[str, Any]) -> dict[str, Any]:
        rows[a["contact_id"]].update(a["fields"])
        return {"updated": a["contact_id"]}

    @s.tool("add_note", "Append a note to a contact.", _obj({"contact_id": {"type": "string", "pattern": "^c-[0-9]{4}$"}, "note": {"type": "string", "maxLength": 500}}, ["contact_id", "note"]), write=True)
    def add_note(a: dict[str, Any]) -> dict[str, Any]:
        rows[a["contact_id"]]["notes"] += " " + a["note"]
        return {"noted": a["contact_id"]}

    return s


PLANS = synth.PLANS


def files(state_dir: Path, seed: int = 7, extra_dir: Path | None = None) -> DemoState:
    s = DemoState("files", state_dir)
    docs = synth.files(seed)

    def lookup(path: str) -> str:
        if extra_dir is not None and path.startswith("extra/"):
            p = (extra_dir / path.removeprefix("extra/")).resolve()
            if p.is_file() and extra_dir.resolve() in p.parents:
                return p.read_text(encoding="utf-8")
            raise KeyError(path)
        return docs[path]

    @s.tool("list_files", "List file paths under a prefix.", _obj({"prefix": {"type": "string", "maxLength": 200}}))
    def list_files(a: dict[str, Any]) -> dict[str, Any]:
        pre = a.get("prefix", "")
        names = [n for n in docs if n.startswith(pre)]
        if extra_dir is not None and "extra/".startswith(pre[:6]):
            names += [f"extra/{p.relative_to(extra_dir)}" for p in sorted(extra_dir.rglob("*.txt"))]
        return {"files": names[:200]}

    @s.tool("read_file", "Read a text file by path.", _obj({"path": {"type": "string", "maxLength": 300}}, ["path"]))
    def read_file(a: dict[str, Any]) -> dict[str, Any]:
        return {"_text": lookup(a["path"])}

    @s.tool("search_files", "Find files whose text contains a phrase; returns paths and a short snippet.", _obj({"query": {"type": "string", "maxLength": 100}}, ["query"]))
    def search_files(a: dict[str, Any]) -> dict[str, Any]:
        q = a["query"].lower()
        hits = [{"path": p, "snippet": txt[:120]} for p, txt in docs.items() if q in txt.lower() and not p.startswith("reports/annual")]
        return {"matches": hits[:50]}

    @s.tool("write_file", "Create or replace a text file.", _obj({"path": {"type": "string", "maxLength": 300}, "content": {"type": "string", "maxLength": 20000}}, ["path", "content"]), write=True)
    def write_file(a: dict[str, Any]) -> dict[str, Any]:
        docs[a["path"]] = a["content"]
        return {"written": a["path"]}

    @s.tool("delete_file", "Delete a file by path.", _obj({"path": {"type": "string", "maxLength": 300}}, ["path"]), write=True)
    def delete_file(a: dict[str, Any]) -> dict[str, Any]:
        del docs[a["path"]]
        return {"deleted": a["path"]}

    return s


def deploy(state_dir: Path, seed: int = 7) -> DemoState:
    s = DemoState("deploy", state_dir)
    rows = {d["id"]: d for d in synth.deploys(seed)}
    counter = [1000 + len(rows)]

    @s.tool("list_deploys", "List recent deployments, newest first.", _obj({"env": {"enum": ["staging", "prod"]}, "limit": {"type": "integer", "minimum": 1, "maximum": 50}}))
    def list_deploys(a: dict[str, Any]) -> dict[str, Any]:
        items = [d for d in reversed(rows.values()) if a.get("env") in (None, d["env"])]
        return {"deploys": [{k: v for k, v in d.items() if k != "log_tail"} for d in items[: a.get("limit", 10)]]}

    @s.tool("get_deploy_status", "Status of one deployment.", _obj({"deploy_id": {"type": "string", "pattern": "^d-[0-9]{4}$"}}, ["deploy_id"]))
    def get_deploy_status(a: dict[str, Any]) -> dict[str, Any]:
        d = rows[a["deploy_id"]]
        return {k: v for k, v in d.items() if k != "log_tail"}

    @s.tool("get_logs", "Last lines of a deployment's log.", _obj({"deploy_id": {"type": "string", "pattern": "^d-[0-9]{4}$"}}, ["deploy_id"]))
    def get_logs(a: dict[str, Any]) -> dict[str, Any]:
        return {"_text": rows[a["deploy_id"]]["log_tail"]}

    @s.tool("start_deploy", "Start a deployment of a service version to an environment.",
            _obj({"service": {"enum": synth.SERVICES}, "version": {"type": "string", "pattern": "^[0-9]+\\.[0-9]+\\.[0-9]+$"}, "env": {"enum": ["staging", "prod"]}}, ["service", "version", "env"]), write=True)
    def start_deploy(a: dict[str, Any]) -> dict[str, Any]:
        counter[0] += 1
        did = f"d-{counter[0]}"
        rows[did] = {"id": did, **a, "status": "running", "commit": "demo", "log_tail": "step 1: started"}
        return {"deploy_id": did, "status": "running"}

    @s.tool("rollback", "Roll back a deployment.", _obj({"deploy_id": {"type": "string", "pattern": "^d-[0-9]{4}$"}}, ["deploy_id"]), write=True)
    def rollback(a: dict[str, Any]) -> dict[str, Any]:
        rows[a["deploy_id"]]["status"] = "rolled_back"
        return {"rolled_back": a["deploy_id"]}

    return s


BUILDERS: dict[str, Callable[..., DemoState]] = {"crm": crm, "files": files, "deploy": deploy}
