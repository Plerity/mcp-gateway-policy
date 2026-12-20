"""The MCP face of the gateway: a low-level SDK ``Server`` served over Streamable HTTP.

The gateway speaks the 2026-07-28 revision (stateless: every request carries its
protocol version and capabilities in ``_meta``; no ``initialize``, no session
id) and, because the SDK serves both eras from one app, handshake-era clients
also work. Policy decisions are taken on the JSON-RPC *body*. The mirrored
``Mcp-Method`` and ``Mcp-Name`` headers are checked against the body by the SDK
and a mismatch is refused with ``HeaderMismatch`` (-32020) before any handler
runs, so a front proxy that routes on a header cannot be used to smuggle a call
to a different tool.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mcp import MCPError
from mcp import types as t
from mcp.server import Server, ServerRequestContext
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.caching import CacheHint
from mcp.server.auth.settings import AuthSettings
from pydantic import AnyHttpUrl
from starlette.applications import Starlette

from . import __version__
from .approvals import ApprovalStore
from .auth import JwksCache, JwtVerifier
from .decisionlog import DecisionLog
from .downstream import Downstream, McpDownstream
from .engine import Caller, Gateway
from .pins import PinStore
from .policy import Policy
from .screen import Screener


@dataclass(frozen=True)
class GatewayPaths:
    decision_log: Path
    approvals_db: Path
    pins: Path
    quarantine: Path


def _caller() -> Caller:
    tok = get_access_token()
    if tok is None:
        # Cannot happen behind the verifier; refuse rather than guess an identity.
        raise MCPError(t.INVALID_REQUEST, "no authenticated client")
    return Caller(client_id=tok.client_id, subject=tok.subject)


def build_server(gw: Gateway) -> Server[Any]:
    async def on_list_tools(ctx: ServerRequestContext[Any], params: t.PaginatedRequestParams | None) -> t.ListToolsResult:
        return t.ListToolsResult(tools=await gw.list_tools(_caller()))

    async def on_call_tool(ctx: ServerRequestContext[Any], params: t.CallToolRequestParams) -> t.CallToolResult:
        meta = dict(ctx.meta) if ctx.meta else None
        return await gw.call_tool(_caller(), params.name, params.arguments, meta)

    return Server(
        "mcp-gateway-policy",
        version=__version__,
        instructions="Policy gateway. Tools are named <server>.<tool>. A write may be held for human approval; "
        "the result then says NOT EXECUTED and gives a request id.",
        on_list_tools=on_list_tools,
        on_call_tool=on_call_tool,
        # The list depends on who asks and on downstream state, so no cache hint is promised.
        cache_hints={"tools/list": CacheHint(ttl_ms=0, scope="private")},
    )


def build_app(
    policy: Policy,
    paths: GatewayPaths,
    *,
    downstreams: dict[str, Downstream] | None = None,
    screener: Screener | None = None,
    host: str = "127.0.0.1",
) -> tuple[Starlette, Gateway]:
    log = DecisionLog(paths.decision_log)
    downs: dict[str, Downstream] = downstreams or {n: McpDownstream.from_ref(r) for n, r in policy.servers.items()}
    gw = Gateway(
        policy, downs, PinStore(paths.pins), ApprovalStore(paths.approvals_db), log,
        screener=screener, quarantine_path=paths.quarantine,
    )
    g = policy.gateway
    verifier = JwtVerifier(
        issuer=g.issuer, resource=g.resource,
        jwks=JwksCache(g.jwks_uri or g.issuer.rstrip("/") + "/jwks.json"),
        log=log, leeway=g.clock_skew_seconds,
    )
    server = build_server(gw)
    auth = AuthSettings(
        issuer_url=AnyHttpUrl(g.issuer),
        resource_server_url=AnyHttpUrl(g.resource),
        required_scopes=[g.required_scope],
        validate_token_resource=True,
    )
    path = "/" + g.resource.split("://", 1)[-1].partition("/")[2]
    app = server.streamable_http_app(streamable_http_path=path, auth=auth, token_verifier=verifier, host=host)
    inner = app.router.lifespan_context

    @asynccontextmanager
    async def lifespan(a: Starlette) -> Any:
        async with inner(a):
            try:
                yield
            finally:
                for d in downs.values():
                    await d.aclose()

    app.router.lifespan_context = lifespan
    return app, gw
