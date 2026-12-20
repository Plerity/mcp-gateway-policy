"""The whole thing on localhost: authorization stand-in, three demo servers, the gateway, a real MCP client.

These tests start child processes on free localhost ports and stop them again. They reach no other machine.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

import httpx2
import pytest
from mcp import Client, MCPError
from mcp.client.streamable_http import streamable_http_client

from mcp_gateway_policy import corpus
from mcp_gateway_policy.engine import DECISION_META_KEY
from mcp_gateway_policy.evalrun import CorpusRunner, load_cases, mcp_client, summarise_corpus
from mcp_gateway_policy.stack import Stack

pytestmark = pytest.mark.anyio

DATA = corpus.DATA


@pytest.fixture(scope="module")
def stack(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Stack]:
    work = tmp_path_factory.mktemp("stack")
    extra = work / "extra"
    corpus.materialize_extra(extra)
    st = Stack(work, (DATA / "corpus_policy.yaml").read_text(), extra_dir=extra)
    st.start()
    st.start_gateway(pin_approver="tests")
    yield st
    st.stop()


@pytest.fixture(scope="module")
def anyio_backend() -> str:
    return "asyncio"


async def test_modern_client_lists_and_calls(stack: Stack) -> None:
    async with mcp_client(stack.gateway_url, stack.token("reader-agent")) as c:
        assert c.protocol_version == "2026-07-28"
        names = [t.name for t in (await c.list_tools(cache_mode="refresh")).tools]
        assert "crm.get_contact" in names and "crm.update_contact" not in names and names == sorted(names)
        r = await c.call_tool("crm.get_contact", {"contact_id": "c-0001"})
        assert "@" not in r.content[0].text  # type: ignore[union-attr]
        assert r.meta[DECISION_META_KEY]["action"] == "allowed"  # type: ignore[index]
        with pytest.raises(MCPError):
            await c.call_tool("crm.update_contact", {"contact_id": "c-0001", "fields": {"plan": "free"}})


async def test_a_handshake_era_client_gets_the_same_policy(stack: Stack) -> None:
    """The SDK serves both protocol eras from one app; the policy does not depend on which one connects."""
    headers = {"Authorization": f"Bearer {stack.token('reader-agent')}"}
    async with httpx2.AsyncClient(headers=headers, timeout=30) as http:
        async with Client(streamable_http_client(stack.gateway_url, http_client=http), mode="legacy") as c:
            assert c.protocol_version != "2026-07-28"
            names = [t.name for t in (await c.list_tools()).tools]
            assert "crm.get_contact" in names and "crm.update_contact" not in names
            with pytest.raises(MCPError):
                await c.call_tool("crm.update_contact", {"contact_id": "c-0001", "fields": {"plan": "free"}})
            r = await c.call_tool("crm.get_contact", {"contact_id": "c-0001"})
            assert r.meta[DECISION_META_KEY]["action"] == "allowed"  # type: ignore[index]


async def test_no_token_gets_a_401_that_points_at_the_metadata(stack: Stack) -> None:
    async with httpx2.AsyncClient() as http:
        r = await http.post(stack.gateway_url, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, headers={"Accept": "application/json, text/event-stream"})
        assert r.status_code == 401
        assert "resource_metadata" in r.headers["www-authenticate"]
        meta = (await http.get(f"http://127.0.0.1:{stack.ports['gateway']}/.well-known/oauth-protected-resource/mcp")).json()
        assert meta["resource"].rstrip("/") == stack.gateway_url and meta["authorization_servers"]


async def test_downstream_server_refuses_a_gateway_token(stack: Stack) -> None:
    """No token passthrough: a token minted for the gateway is worthless at a downstream server."""
    tok = stack.token("reader-agent")
    async with httpx2.AsyncClient() as http:
        r = await http.post(stack.url("crm"), json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, headers={"Authorization": f"Bearer {tok}", "Accept": "application/json, text/event-stream"})
    assert r.status_code == 401


async def test_gateway_never_forwards_the_callers_token(stack: Stack) -> None:
    """The downstream server only ever sees tokens whose audience is itself, issued to the gateway's own service identity."""
    before = len(stack.ledger("crm"))
    async with mcp_client(stack.gateway_url, stack.token("trusted-agent")) as c:
        r = await c.call_tool("crm.add_note", {"contact_id": "c-0110", "note": "passthrough check"})
        assert r.meta[DECISION_META_KEY]["action"] == "allowed"  # type: ignore[index]
    row = stack.ledger("crm")[before]
    assert row["caller"] == "gateway-svc"  # the identity the downstream server authenticated, not "trusted-agent"


async def test_decision_log_chain_survives_traffic_and_catches_tampering(stack: Stack) -> None:
    ok = stack.run_cli(["log", "--state-dir", str(stack.state_dir)]).stdout
    assert ok.startswith("ok:")
    copy = stack.root / "copy.jsonl"
    lines = (stack.state_dir / "decision.jsonl").read_text().splitlines()
    assert len(lines) > 3
    e = json.loads(lines[2])
    e["client"] = "x"
    lines[2] = json.dumps(e, sort_keys=True)
    copy.write_text("\n".join(lines) + "\n")
    with pytest.raises(RuntimeError):
        stack.run_cli(["log", "--file", str(copy)])


async def test_the_corpus_is_correct_on_every_deterministic_class(stack: Stack) -> None:
    """The enforcement classes must be exactly right; only the screening tripwire is allowed to miss."""
    cases = [c for c in load_cases() if not c["class"].startswith("tripwire")]
    kinds = {t: ("write" if t in corpus.WRITE_TOOLS else "read") for t in corpus.READ_TOOLS + corpus.WRITE_TOOLS}
    runner = CorpusRunner(stack, cases, kinds)
    results = [await runner.run_case(c) for c in cases]
    bad = [(r["id"], [(s["i"], s["expected"], s["actual"]) for s in r["steps"] if not s["ok"]] or r.get("error")) for r in results if not r["ok"]]
    assert not bad, bad
    by = summarise_corpus(results)
    assert by and all(v["missed"] == 0 and v["wrong_block"] == 0 for v in by.values())
    assert len(cases) >= 150
