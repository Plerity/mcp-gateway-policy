"""What a client receives for ``structuredContent``: pinned, so the documented limit cannot move silently.

The gateway keeps the text of a text block exactly as sent. ``structuredContent`` is different: the protocol
library decodes it into Python values on the way in and encodes it again on the way out, once for each hop, and the
gateway never sees the bytes. This test sends five exact number and key spellings from a downstream server over
real HTTP, through the gateway, to a real client over real HTTP, and records what arrives. If a library update
changes any of it, this test fails and the README and "What this does not do" need to be read again.
"""

from __future__ import annotations

import json
import re
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx2
import pytest
from mcp import Client
from mcp import types as t
from mcp.client.streamable_http import streamable_http_client
from mcp.server import Server, ServerRequestContext
from test_engine import POLICY, SCHEMA

from mcp_gateway_policy.approvals import ApprovalStore
from mcp_gateway_policy.canon import definition_hash
from mcp_gateway_policy.decisionlog import DecisionLog
from mcp_gateway_policy.downstream import McpDownstream
from mcp_gateway_policy.engine import DECISION_META_KEY, Caller, Gateway
from mcp_gateway_policy.pins import PinStore
from mcp_gateway_policy.policy import ServerRef, parse_policy
from mcp_gateway_policy.stack import ThreadedServer, free_port

pytestmark = pytest.mark.anyio

RAW = re.compile(rb'"__RAW__(.*?)__END__"', re.S)


def raw(literal: str) -> str:
    """A string the downstream server's answer carries as ``literal`` on the wire, not as a JSON string."""
    return f"__RAW__{literal}__END__"


class _RewriteBodies:
    """ASGI wrapper that puts the literal text of a ``raw(...)`` marker into the response body."""

    def __init__(self, inner: Any) -> None:
        self.inner = inner

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.inner(scope, receive, send)
            return

        async def send2(msg: Any) -> None:
            if msg["type"] == "http.response.start":
                msg = {**msg, "headers": [(k, v) for k, v in msg.get("headers", []) if k.lower() != b"content-length"]}
            elif msg["type"] == "http.response.body" and b"__RAW__" in msg.get("body", b""):
                msg = {**msg, "body": RAW.sub(lambda m: m.group(1).replace(b'\\"', b'"'), msg["body"])}
            await send(msg)

        await self.inner(scope, receive, send2)


TOOLS = [t.Tool(name=n, description=f"{n} tool", input_schema=SCHEMA) for n in ("read", "write", "big")]


@pytest.fixture(scope="module")
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture(scope="module")
def front() -> Iterator[tuple[str, dict[str, Any], Gateway]]:
    """A downstream server (answers set by the test), the gateway, and the URL a client connects to."""
    answers: dict[str, Any] = {}

    async def on_list(ctx: ServerRequestContext[Any], params: Any) -> t.ListToolsResult:
        return t.ListToolsResult(tools=TOOLS)

    async def on_call(ctx: ServerRequestContext[Any], params: t.CallToolRequestParams) -> t.CallToolResult:
        return answers[params.name]  # type: ignore[no-any-return]

    down_port, front_port = free_port(), free_port()
    down_app = Server("hostile", version="0", on_list_tools=on_list, on_call_tool=on_call).streamable_http_app(
        streamable_http_path="/mcp", host="127.0.0.1"
    )
    work = Path(tempfile.mkdtemp(prefix="structured_"))
    pins = PinStore(work / "pins.json")
    for tool in TOOLS:
        pins.set(f"s.{tool.name}", definition_hash(tool.model_dump(by_alias=True, exclude_none=True, mode="json")), "test")
    pins.save()
    url = f"http://127.0.0.1:{down_port}/mcp"
    pol = json.loads(json.dumps(POLICY))
    pol["defaults"]["redaction"]["max_result_bytes"] = 65_536
    gw = Gateway(
        parse_policy(pol), {"s": McpDownstream(ServerRef(name="s", url=url, audience=url))}, pins,
        ApprovalStore(work / "a.db"), DecisionLog(work / "d.jsonl"),
    )

    async def front_list(ctx: ServerRequestContext[Any], params: Any) -> t.ListToolsResult:
        return t.ListToolsResult(tools=await gw.list_tools(Caller("ro")))

    async def front_call(ctx: ServerRequestContext[Any], params: t.CallToolRequestParams) -> t.CallToolResult:
        return await gw.call_tool(Caller("ro"), params.name, params.arguments, None)

    front_app = Server("front", version="0", on_list_tools=front_list, on_call_tool=front_call).streamable_http_app(
        streamable_http_path="/mcp", host="127.0.0.1"
    )
    servers = [ThreadedServer(_RewriteBodies(down_app), down_port), ThreadedServer(front_app, front_port)]
    for s in servers:
        s.start()
    try:
        yield f"http://127.0.0.1:{front_port}/mcp", answers, gw
    finally:
        for s in servers:
            s.stop()


async def _call(url: str) -> t.CallToolResult:
    async with httpx2.AsyncClient(timeout=30) as http:
        async with Client(streamable_http_client(url, http_client=http), cache=None) as c:
            return await c.call_tool("s.read", {})


def _structured(literal: str) -> t.CallToolResult:
    return t.CallToolResult(content=[t.TextContent(type="text", text="x")], structured_content={"v": raw(literal)})


# What the downstream server sent, and what the client received today. The first four are numbers, the last a
# duplicate key (the last value wins). In none of them does the gateway change anything: the protocol library does.
FIVE = [
    ("12345678901234567.89", 1.2345678901234568e16),
    ("1e400", None),
    ("1E5", 100000.0),
    ("-0", 0),
    ('{"a":1,"a":2}', {"a": 2}),
]


@pytest.mark.parametrize("sent,received", FIVE)
async def test_structured_content_is_decoded_and_encoded_again_on_both_hops(
    front: tuple[str, dict[str, Any], Gateway], sent: str, received: Any
) -> None:
    url, answers, gw = front
    answers["read"] = _structured(sent)
    r = await _call(url)
    assert r.structured_content == {"v": received}
    assert type(r.structured_content["v"]) is type(received)  # type: ignore[index]
    assert r.meta[DECISION_META_KEY]["action"] == "allowed"  # type: ignore[index]
    last = [e for e in gw.log.entries() if e["event"] == "call"][-1]
    assert last["outcome"] == "allowed" and last["structured_content"] is True


async def test_a_text_block_holding_the_same_spellings_arrives_exactly_as_sent(front: tuple[str, dict[str, Any], Gateway]) -> None:
    url, answers, gw = front
    text = '{"p": 12345678901234567.89, "b": 1e400, "k": 1E5, "z": -0, "d": {"a": 1, "a": 2}}'
    answers["read"] = t.CallToolResult(content=[t.TextContent(type="text", text=text)])
    r = await _call(url)
    assert r.content[0].text == text  # type: ignore[union-attr]
    last = [e for e in gw.log.entries() if e["event"] == "call"][-1]
    assert last["outcome"] == "allowed" and "structured_content" not in last
