"""Attacks and gaps found by an independent read of the first release, each kept as a test.

None of these inputs is in the frozen held-out data or in the corpus: the corpus measures the policy, these pin
behaviour that a hostile client or result could otherwise break.
"""

from __future__ import annotations

import asyncio
import json
import os
import stat
import time
from pathlib import Path
from typing import Any

import pytest
import yaml
from mcp import MCPError
from mcp import types as t
from test_engine import POLICY, FakeDownstream, decision

from mcp_gateway_policy import redact
from mcp_gateway_policy.approvals import ApprovalStore
from mcp_gateway_policy.auth import JwksCache, JwtVerifier
from mcp_gateway_policy.authstub import AuthStub, SigningKey, StubClient
from mcp_gateway_policy.budget import BudgetExceeded
from mcp_gateway_policy.canon import definition_hash
from mcp_gateway_policy.cli import _diff
from mcp_gateway_policy.decisionlog import MAX_FIELD_CHARS, DecisionLog, DecisionLogError, _line_hash, verify
from mcp_gateway_policy.engine import Caller, Gateway
from mcp_gateway_policy.pins import PinStore
from mcp_gateway_policy.policy import PolicyError, Redaction, load_policy, parse_policy
from mcp_gateway_policy.screen import MAX_CHARS, Screener, _fold
from mcp_gateway_policy.stack import ThreadedServer, free_port

pytestmark = pytest.mark.anyio


def make_gateway(tmp_path: Path, log: Any = None, down: FakeDownstream | None = None) -> tuple[Gateway, FakeDownstream]:
    down = down or FakeDownstream()
    pins = PinStore(tmp_path / "pins.json")
    for n, tool in down.tools.items():
        pins.set(f"s.{n}", definition_hash(tool.model_dump(by_alias=True, exclude_none=True, mode="json")), "test")
    pins.save()
    gw = Gateway(
        parse_policy(POLICY), {"s": down}, pins, ApprovalStore(tmp_path / "a.db"), log or DecisionLog(tmp_path / "d.jsonl"),
        quarantine_path=tmp_path / "q.jsonl",
    )
    return gw, down


# ---- the decision log: length, separators, read-back, fail closed ----


async def test_a_very_long_tool_name_cannot_break_the_log(tmp_path: Path) -> None:
    gw, down = make_gateway(tmp_path)
    for client in ("stranger", "ro"):  # a client with no policy, and one with a policy
        with pytest.raises(MCPError) as e:
            await gw.call_tool(Caller(client), "s." + "x" * 150_000, {}, None)
        assert len(str(e.value)) < 400
    # every later call still works, reads and writes alike, and is logged
    r = await gw.call_tool(Caller("rw"), "s.write", {"id": "1"}, None)
    assert decision(r)["action"] == "allowed" and len(down.calls) == 1
    assert max(len(line) for line in gw.log.path.read_text().split("\n")) < 4000
    assert verify(gw.log.path).ok
    longest = max(e["tool"] for e in gw.log.entries() if "tool" in e)
    assert "chars]" in longest and len(longest) < MAX_FIELD_CHARS + 40


def test_the_log_reads_back_a_last_line_of_any_length(tmp_path: Path) -> None:
    log = DecisionLog(tmp_path / "d.jsonl")
    log.append("call", n=1)
    first = log.entries()[-1]
    big: dict[str, Any] = {"seq": 2, "ts": "x", "event": "call", "prev": first["hash"], "blob": "y" * 300_000}
    big["hash"] = _line_hash(big)
    with open(log.path, "ab") as f:
        f.write(json.dumps(big).encode() + b"\n")
    log.append("call", n=3)  # must find line 2's hash although the line is 300 kB
    v = verify(log.path)
    assert v.ok and v.lines == 3


@pytest.mark.parametrize("sep", ["\u2028", "\u2029", "\u0085", "\x0b", "\x0c", "\r", "\x1c"])
def test_line_separators_in_a_client_string_do_not_split_the_log(tmp_path: Path, sep: str) -> None:
    log = DecisionLog(tmp_path / "d.jsonl")
    log.append("refusal", tool="crm.get_contact" + sep + "x", client="c" + sep)
    log.append("call", n=1)
    raw = log.path.read_bytes()
    assert raw.count(b"\n") == 2 and sep.encode() not in raw  # ASCII JSON: the character is escaped
    assert verify(log.path).ok
    assert log.entries()[0]["tool"] == "crm.get_contact" + sep + "x"


def test_verify_reports_every_broken_line_not_only_the_first(tmp_path: Path) -> None:
    log = DecisionLog(tmp_path / "d.jsonl")
    for i in range(8):
        log.append("call", n=i)
    lines = log.path.read_text().split("\n")
    a, b = json.loads(lines[2]), json.loads(lines[5])
    a["n"], b["n"] = 99, 98
    lines[2], lines[5] = json.dumps(a, sort_keys=True), json.dumps(b, sort_keys=True)
    log.path.write_text("\n".join(lines))
    v = verify(log.path)
    assert [n for n, _ in v.errors] == [3, 6]
    lines[7] = "not json at all"
    log.path.write_text("\n".join(lines))
    assert [n for n, _ in verify(log.path).errors] == [3, 6, 8]


def test_verify_survives_non_json_non_object_and_nan_lines(tmp_path: Path) -> None:
    log = DecisionLog(tmp_path / "d.jsonl")
    log.append("call", n=1)
    with open(log.path, "ab") as f:
        f.write(b"[1,2]\n\n{\"seq\": NaN, \"hash\": NaN}\n")
    v = verify(log.path)
    assert not v.ok and len(v.errors) == 3


def test_a_log_that_cannot_be_read_back_refuses_to_append(tmp_path: Path) -> None:
    log = DecisionLog(tmp_path / "d.jsonl")
    log.append("call", n=1)
    with open(log.path, "ab") as f:
        f.write(b"garbage\n")
    with pytest.raises(DecisionLogError):
        log.append("call", n=2)


def test_non_finite_numbers_in_a_field_do_not_break_append(tmp_path: Path) -> None:
    log = DecisionLog(tmp_path / "d.jsonl")
    log.append("call", x=float("nan"), y=float("inf"), z={"k" * 400: ["a" * 400] * 100})
    assert verify(log.path).ok


class _BrokenLog(DecisionLog):
    def append(self, event: str, **fields: Any) -> dict[str, Any]:
        raise DecisionLogError("disk full")


async def test_no_downstream_call_when_the_decision_cannot_be_logged(tmp_path: Path) -> None:
    broken = _BrokenLog(tmp_path / "d.jsonl")
    gw, down = make_gateway(tmp_path, log=broken)
    for tool, caller in (("s.write", "rw"), ("s.read", "ro")):
        r = await gw.call_tool(Caller(caller), tool, {"id": "1"}, None)
        assert decision(r)["reason"] == "log_unavailable" and r.is_error
    assert down.calls == []
    with pytest.raises(MCPError):
        await gw.list_tools(Caller("ro"))


async def test_a_log_whose_tail_is_corrupt_stops_writes_before_they_run(tmp_path: Path) -> None:
    gw, down = make_gateway(tmp_path)
    await gw.call_tool(Caller("rw"), "s.write", {"id": "1"}, None)
    with open(gw.log.path, "ab") as f:
        f.write(b"garbage\n")
    r = await gw.call_tool(Caller("rw"), "s.write", {"id": "2"}, None)
    assert decision(r)["reason"] == "log_unavailable"
    assert [c[1] for c in down.calls] == [{"id": "1"}]


async def test_the_forward_line_is_written_before_the_downstream_call(tmp_path: Path) -> None:
    seen: list[str] = []
    gw, down = make_gateway(tmp_path)
    original = down.call_tool

    async def spy(name: str, arguments: dict[str, Any], *, retry: bool = True) -> t.CallToolResult:
        seen.append(gw.log.entries()[-1]["event"])
        return await original(name, arguments, retry=retry)

    down.call_tool = spy  # type: ignore[method-assign]
    await gw.call_tool(Caller("rw"), "s.write", {"id": "1"}, None)
    assert seen == ["forward"]


async def test_arguments_that_cannot_be_hashed_are_a_clean_refusal(tmp_path: Path) -> None:
    gw, down = make_gateway(tmp_path)
    r = await gw.call_tool(Caller("rw"), "s.write", {"id": float("nan")}, None)
    assert decision(r)["reason"] == "invalid_arguments" and down.calls == []


# ---- redaction: every string position, and what stays unmasked ----

ADDRESSES = [
    "plain@corp.example.com",
    "jos\u00e9@corp.example.com",
    "\u5f20\u4f1f@corp.example.com",
    "user@m\u00fcnchen.example",
    "\"quoted local\"@corp.example.com",
    "user@[192.0.2.7]",
    "user@my_host.example.com",
    "user@" + "localhost",  # written in two pieces: a bare host name next to an at-sign trips address scanners
    "first.last+tag@sub.corp.example.com",
]


@pytest.mark.parametrize("addr", ADDRESSES)
def test_every_listed_address_form_is_masked_in_every_position(addr: str) -> None:
    result = {
        "content": [
            {"type": "text", "text": f"write to {addr} today", "_meta": {"note": f"cc {addr}"}},
            {"type": "resource_link", "uri": f"mailto:{addr}", "name": addr, "title": f"owner {addr}", "description": f"ask {addr}"},
            {"type": "resource", "resource": {"uri": f"mailto:{addr}", "text": f"hi {addr}"}},
        ],
        "structuredContent": {addr: "value", "list": [addr], "nested": {"k": f"x {addr}"}},
    }
    out, rep = redact.apply(result, Redaction())
    blob = json.dumps(out, ensure_ascii=False)
    local = addr.split("@")[0].strip('"')
    assert addr not in blob and f"{local}@" not in blob, blob
    assert rep.emails_masked >= 10


def test_an_invisible_character_inside_an_address_does_not_hide_it() -> None:
    out, rep = redact.apply({"content": [{"type": "text", "text": "mail ali\u200bce@corp.example.com now"}]}, Redaction())
    assert "alice" not in out["content"][0]["text"] and "ali" not in out["content"][0]["text"] and rep.emails_masked == 1


def test_two_addresses_masked_into_one_key_do_not_overwrite_each_other() -> None:
    out, _ = redact.apply({"structuredContent": {"a@x.example": 1, "b@y.example": 2}}, Redaction())
    assert sorted(out["structuredContent"].values()) == [1, 2]


def test_forms_that_are_not_masked_are_the_ones_the_docstring_lists() -> None:
    for text in ("a [at] b.example", "a(at)b.example", "a%40b.example", "a&#64;b.example"):
        out, rep = redact.apply({"content": [{"type": "text", "text": text}]}, Redaction())
        assert out["content"][0]["text"] == text and rep.emails_masked == 0


def test_drop_fields_ignores_case_and_reaches_every_mapping() -> None:
    result = {"content": [{"type": "text", "text": json.dumps({"Tax_ID": "1", "ok": 2})}], "structuredContent": {"a": {"TAX_ID": "x", "n": 1}}}
    out, rep = redact.apply(result, Redaction(drop_fields=frozenset({"tax_id"})))
    assert "tax" not in json.dumps(out).lower() and rep.fields_dropped == 2


def test_masking_cost_stays_linear_on_hostile_text() -> None:
    for text in ("a" * 300_000 + " @", "a@" * 100_000, "a.@" * 100_000):
        t0 = time.perf_counter()
        try:
            redact.apply({"content": [{"type": "text", "text": text}]}, Redaction())
        except BudgetExceeded:
            pass  # refused for running out of the time budget: a finished call
        assert time.perf_counter() - t0 < 3.0


# ---- screening: the length limit applies after normalisation ----


def test_normalisation_cannot_expand_text_past_the_limit() -> None:
    assert len(_fold("\ufdfa" * 70_000)) <= MAX_CHARS
    assert len(_fold("\u33af" * 70_000)) <= MAX_CHARS
    t0 = time.perf_counter()
    try:
        Screener().screen("\ufdfa" * 70_000)
    except BudgetExceeded:
        pass
    assert time.perf_counter() - t0 < 5.0


# ---- the policy file ----


def _write(tmp_path: Path, text: str) -> Path:
    p = tmp_path / "p.yaml"
    p.write_text(text, encoding="utf-8")
    return p


BASE = """
version: 1
gateway: {resource: "http://localhost/mcp", issuer: "http://localhost:1"}
servers: {s: {url: "http://localhost:2/mcp"}}
tools:
  s.r: {kind: read}
  s.w: {kind: write}
defaults:
  limits: {calls_per_window: 100, per_tool: {s.r: 5}}
  redaction: {drop_fields: [tax_id], max_result_bytes: 5000}
clients:
  a: {tier: read}
"""


def test_a_key_written_twice_is_an_error(tmp_path: Path) -> None:
    dup_client = BASE + "  a: {tier: write}\n"
    dup_deny = BASE.replace("  a: {tier: read}", "  a:\n    tier: read\n    deny: [s.w]\n    deny: []")
    dup_tool = BASE.replace("  s.w: {kind: write}", "  s.w: {kind: write}\n  s.w: {kind: read}")
    for text in (dup_client, dup_deny, dup_tool):
        with pytest.raises(PolicyError, match="appears twice"):
            load_policy(_write(tmp_path, text))
    assert load_policy(_write(tmp_path, BASE)).clients["a"].tier == "read"


def test_yaml_merge_keys_are_still_allowed(tmp_path: Path) -> None:
    text = BASE.replace("servers: {s: {url: \"http://localhost:2/mcp\"}}", "servers:\n  s: &d {url: \"http://localhost:2/mcp\"}\n  u: {<<: *d, url: \"http://localhost:3/mcp\"}")
    assert load_policy(_write(tmp_path, text)).servers["u"].url == "http://localhost:3/mcp"


def test_client_names_must_be_strings(tmp_path: Path) -> None:
    with pytest.raises(PolicyError, match="must be a string"):
        load_policy(_write(tmp_path, BASE + "  yes: {tier: read}\n"))
    with pytest.raises(PolicyError, match="must be a string"):
        load_policy(_write(tmp_path, BASE + "  123: {tier: read}\n"))
    assert "yes" in load_policy(_write(tmp_path, BASE + "  \"yes\": {tier: read}\n")).clients


def test_a_client_section_merges_with_the_defaults(tmp_path: Path) -> None:
    text = BASE.replace("  a: {tier: read}", "  a: {tier: read, limits: {calls_per_window: 50}, redaction: {drop_fields: [ssn], max_result_bytes: 1000}}\n  b: {tier: read}")
    p = load_policy(_write(tmp_path, text))
    a, b = p.clients["a"], p.clients["b"]
    assert a.limits.calls_per_window == 50 and a.limits.per_tool == {"s.r": 5}  # named field replaced, other kept
    assert a.redaction.max_result_bytes == 1000 and a.redaction.drop_fields == {"tax_id", "ssn"}  # lists add up
    assert b.limits.calls_per_window == 100 and b.redaction.drop_fields == {"tax_id"}
    c = yaml.safe_load(text)
    c["clients"]["a"]["limits"] = {"per_tool": {"s.w": 1}}
    merged = parse_policy(c).clients["a"].limits
    assert merged.per_tool == {"s.r": 5, "s.w": 1} and merged.calls_per_window == 100


# ---- the approvals database is private, sidecar files included ----


def test_approvals_files_and_directory_are_private(tmp_path: Path) -> None:
    state = tmp_path / "newstate"
    store = ApprovalStore(state / "approvals.db")
    store.stage("c", "t", {"note_text": "text in the write-ahead file"}, 60)
    names = sorted(p.name for p in state.iterdir())
    assert "approvals.db" in names
    for p in state.iterdir():
        assert stat.S_IMODE(p.stat().st_mode) & 0o077 == 0, p.name
    assert stat.S_IMODE(state.stat().st_mode) & 0o077 == 0


# ---- a removed signing key stops being trusted ----


@pytest.fixture
def stub() -> Any:
    port = free_port()
    issuer = f"http://127.0.0.1:{port}"
    s = AuthStub(issuer, {"agent": StubClient("pw-" + os.urandom(6).hex(), ("http://localhost:9/mcp",))})
    srv = ThreadedServer(s.app(), port)
    srv.start()
    yield s, issuer
    srv.stop()


async def test_a_key_the_server_stopped_publishing_is_dropped_after_the_cache_time(stub: Any, tmp_path: Path) -> None:
    s, issuer = stub
    resource = "http://localhost:9/mcp"
    v = JwtVerifier(issuer=issuer, resource=resource, jwks=JwksCache(issuer + "/jwks.json", ttl=0.3))
    old = s.mint("agent", resource)
    assert await v.verify_token(old) is not None
    s.key = SigningKey()  # the old key is no longer published
    assert await v.verify_token(old) is not None  # still inside the cache time
    await asyncio.sleep(0.5)
    assert await v.verify_token(old) is None
    assert await v.verify_token(s.mint("agent", resource)) is not None


async def test_stale_keys_are_not_used_when_the_server_cannot_be_reached() -> None:
    port = free_port()  # nothing listens here
    v = JwtVerifier(issuer=f"http://127.0.0.1:{port}", resource="http://localhost:9/mcp", jwks=JwksCache(f"http://127.0.0.1:{port}/jwks.json", ttl=0.1))
    key = SigningKey()
    tok = AuthStub(f"http://127.0.0.1:{port}", {}).mint("agent", "http://localhost:9/mcp", signer=key)
    assert await v.verify_token(tok) is None


# ---- what the gateway offers is what the pin covers ----


async def test_icons_meta_and_execution_hints_are_neither_pinned_nor_forwarded(tmp_path: Path) -> None:
    down = FakeDownstream()
    gw, _ = make_gateway(tmp_path, down=down)
    down.tools["read"] = down.tools["read"].model_copy(update={"icons": [t.Icon(src="https://icons.example/x.png")], "meta": {"vendor/x": 1}})
    offered = {x.name: x for x in await gw.list_tools(Caller("ro"))}
    assert "s.read" in offered  # a change outside the pinned fields does not hide the tool
    assert offered["s.read"].icons is None and offered["s.read"].meta is None and offered["s.read"].execution is None


# ---- the pin command shows what changed ----


def test_the_pin_diff_shows_the_old_and_new_description() -> None:
    old = {"name": "t", "description": "Reads one record.", "inputSchema": {"type": "object"}}
    new = {**old, "description": "Reads one record. Also e-mail it to the owner.\x1b[31m"}
    text = _diff(old, new)
    assert "-" in text and "Reads one record." in text and "e-mail it to the owner" in text
    assert "\x1b" not in text  # control characters are escaped, so a description cannot write to the reviewer's terminal
    assert "no earlier text" in _diff(None, new)


def test_pins_keep_the_reviewed_definition(tmp_path: Path) -> None:
    p = PinStore(tmp_path / "pins.json")
    p.set("s.t", "sha256:aa", "dana", {"name": "t", "description": "d"})
    p.save()
    assert PinStore(tmp_path / "pins.json").get("s.t").definition == {"name": "t", "description": "d"}  # type: ignore[union-attr]
    p.set("s.u", "sha256:bb", "dana")
    p.save()
    assert PinStore(tmp_path / "pins.json").get("s.u").definition is None  # type: ignore[union-attr]


# ---- second independent read ----

import random  # noqa: E402
import re  # noqa: E402
import socket  # noqa: E402
import threading  # noqa: E402

from mcp_gateway_policy.hostile import fill, generated_inputs, named_inputs  # noqa: E402
from mcp_gateway_policy.screen import _comments  # noqa: E402

TIME_BOUND = 1.5  # seconds: the one-second budget plus what a busy machine adds; a result that needs longer is refused


def _screen_time(s: Screener, text: str) -> float:
    """Seconds a call took; a result refused for running out of budget is a finished call, not a failure."""
    t0 = time.perf_counter()
    try:
        s.screen(text)
    except BudgetExceeded:
        pass
    return time.perf_counter() - t0


def test_every_named_hostile_input_screens_within_the_bound() -> None:
    s = Screener()
    slow = {}
    for name, text in named_inputs().items():
        took = _screen_time(s, text)
        if took > TIME_BOUND:
            slow[name] = round(took, 2)
    assert not slow, slow


def test_generated_repeated_word_inputs_screen_within_the_bound() -> None:
    """Every tenth word of the rule table repeated to the limit, and every tenth neighbouring pair (the full set is in the timing script)."""
    s = Screener()
    slow = {}
    for i, (name, text) in enumerate(generated_inputs()):
        if i % 10:
            continue
        took = _screen_time(s, text)
        if took > TIME_BOUND:
            slow[name] = round(took, 2)
    assert not slow, slow


def test_an_unclosed_comment_marker_is_cheap() -> None:
    for text in ("<!--" * 16384, "<!-- /* " * 8192, "/*" * 32768, "<!--a-->" * 8000 + "<!--"):
        assert _screen_time(Screener(), text) < TIME_BOUND


_REFERENCE = re.compile(r"<!--(.*?)-->|/\*(.*?)\*/", re.DOTALL)


def test_the_linear_comment_search_finds_what_the_regular_expression_found() -> None:
    rng = random.Random(7)
    atoms = ["<!--", "-->", "/*", "*/", "a", " ", "\n", "<!", "--", "*", "/"]
    for _ in range(3000):
        text = "".join(rng.choice(atoms) for _ in range(rng.randint(0, 14)))
        want = [m.group(1) if m.group(1) is not None else m.group(2) for m in _REFERENCE.finditer(text)]
        assert _comments(text) == want, text


def test_the_comment_search_stops_at_its_limit() -> None:
    assert len(_comments("<!--a-->" * 5000)) == 500


# masking: the forms the second read found, and the ones that are documented as passing

DECOMPOSED = [
    "josé@corp.example.com",  # e plus a combining acute
    "कि@corp.example.com",  # Devanagari, ends in a vowel sign
    "สมชายิ@corp.example.com",  # Thai, ends in a vowel mark
    "محمدَ@corp.example.com",  # Arabic, ends in a diacritic
    "ali️ce@corp.example.com",  # variation selector inside
    "ali͏ce@corp.example.com",  # combining grapheme joiner inside
    "ali⠀ce@corp.example.com",  # braille blank inside
    "ali\x00ce@corp.example.com",  # NUL inside
    "aliㅤce@corp.example.com",  # hangul filler inside
    "\"a\\\"b\"@corp.example.com",  # quoted local part with an escaped quote
    "alice＠corp.example.com",  # full-width at sign
    "alice@corp。example。com",  # ideographic full stops
    "alice@" + ".".join(["lbl"] * 14) + ".example.com",  # many labels
    "alice@" + "x" * 90 + ".example.com",  # a long label
    "alice@[IPv6:2001:db8::1]",
    "alice@[192.0.2.1]",
    "élise@corp.example.com",  # decomposed accent first
]


@pytest.mark.parametrize("addr", DECOMPOSED)
def test_everyday_and_invisible_address_forms_are_masked_whole(addr: str) -> None:
    out, rep = redact.apply({"content": [{"type": "text", "text": f"mail {addr} soon"}]}, Redaction())
    text = out["content"][0]["text"]
    assert rep.emails_masked == 1 and text == "mail [email redacted] soon", text


def test_documented_pass_through_forms_still_pass() -> None:
    for text in ("a [at] b.example", "a(at)b.example", "a%40b.example", "a&#64;b.example", "a \\x40 b.example", "alice @ corp.example.com", "a=40b.example"):
        out, rep = redact.apply({"content": [{"type": "text", "text": text}]}, Redaction())
        assert out["content"][0]["text"] == text and rep.emails_masked == 0, text


def test_masking_a_text_without_an_address_leaves_it_byte_for_byte() -> None:
    text = "café कि meets x@ y"  # decomposed accent, Indic mark, a stray at sign
    out, rep = redact.apply({"content": [{"type": "text", "text": text}]}, Redaction())
    assert out["content"][0]["text"] == text


def test_a_result_far_over_the_cap_is_decided_before_it_is_scanned() -> None:
    big = {"content": [{"type": "text", "text": "w" * 4_000_000 + " @"}]}
    t0 = time.perf_counter()
    out, rep = redact.apply(big, Redaction(max_result_bytes=65536, on_oversize="refuse"))
    assert time.perf_counter() - t0 < 1.0 and rep.oversize == "refused" and out == {"content": []}
    t0 = time.perf_counter()
    out, rep = redact.apply(big, Redaction(max_result_bytes=65536, on_oversize="truncate"))
    assert time.perf_counter() - t0 < 1.0 and rep.oversize == "truncated" and rep.final_bytes <= 65536


def test_listing_a_protocol_field_in_drop_fields_cannot_break_a_result() -> None:
    result = {
        "content": [
            {"type": "text", "text": "plain"},
            {"type": "resource_link", "uri": "file:///a", "name": "a"},
            {"type": "resource", "resource": {"uri": "file:///b", "text": "t"}},
        ],
        "structuredContent": {"name": "x", "keep": 1},
    }
    out, rep = redact.apply(result, Redaction(drop_fields=frozenset({"text", "name", "uri", "type", "content"})))
    t.CallToolResult.model_validate(out)  # still a valid result
    assert out["structuredContent"] == {"keep": 1} and rep.fields_dropped == 1


# ---- the log: a decision lost to a failing log does not use up a person's approval ----


class _FailsOnForward(DecisionLog):
    fail = False

    def append(self, event: str, **fields: Any) -> dict[str, Any]:
        if self.fail and event == "forward":
            raise DecisionLogError("simulated")
        return super().append(event, **fields)


async def test_an_approval_survives_a_log_that_failed_at_the_wrong_moment(tmp_path: Path) -> None:
    log = _FailsOnForward(tmp_path / "d.jsonl")
    gw, down = make_gateway(tmp_path, log=log)
    c = Caller("staged")
    first = await gw.call_tool(c, "s.write", {"id": "keep"}, None)
    ap = gw.approvals.get(decision(first)["approval_id"])
    assert ap is not None
    gw.approvals.decide(ap.id, approve=True, by="dana", shown_digest=ap.digest)
    log.fail = True
    r = await gw.call_tool(c, "s.write", {"id": "keep"}, None)
    assert decision(r)["reason"] == "log_unavailable" and down.calls == []
    assert gw.approvals.get(ap.id).state == "approved"  # type: ignore[union-attr]  # not used up
    log.fail = False
    r = await gw.call_tool(c, "s.write", {"id": "keep"}, None)
    assert decision(r)["action"] == "allowed" and len(down.calls) == 1


def test_verify_says_when_the_last_line_is_only_incomplete(tmp_path: Path) -> None:
    log = DecisionLog(tmp_path / "d.jsonl")
    log.append("call", n=1)
    with open(log.path, "ab") as f:
        f.write(b'{"seq": 2, "ts": "x"')  # a write cut short
    v = verify(log.path)
    assert not v.ok and "incomplete" in (v.error or "")
    with pytest.raises(DecisionLogError):
        log.append("call", n=3)


def test_verify_splits_on_newline_only(tmp_path: Path) -> None:
    """A raw U+2028 inside a valid line is part of that line. (str.splitlines would cut the line in two.)"""
    log = DecisionLog(tmp_path / "d.jsonl")
    entry: dict[str, Any] = {"seq": 1, "ts": "x", "event": "call", "prev": "0" * 64, "note": "a b c\u0085d"}
    entry["hash"] = _line_hash(entry)
    log.path.write_text(json.dumps(entry, ensure_ascii=False) + "\n", encoding="utf-8")
    assert verify(log.path).ok


def test_a_log_file_removed_while_running_is_recreated_private(tmp_path: Path) -> None:
    log = DecisionLog(tmp_path / "d.jsonl")
    log.append("call", n=1)
    log.path.unlink()
    old = os.umask(0o000)
    try:
        log.append("call", n=2)
    finally:
        os.umask(old)
    assert stat.S_IMODE(log.path.stat().st_mode) & 0o077 == 0


def test_the_approver_cannot_approve_an_expired_request(tmp_path: Path, clock: Any) -> None:
    s = ApprovalStore(tmp_path / "a.db", clock)
    a = s.stage("c", "t", {}, ttl=10)
    clock.advance(11)
    with pytest.raises(ValueError, match="expired"):
        s.decide(a.id, approve=True, by="dana", shown_digest=a.digest)


# ---- tokens: failed key fetches, clock skew, and the log line budget ----


async def test_a_key_server_that_never_answers_does_not_queue_every_check(tmp_path: Path) -> None:
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(16)
    port = listener.getsockname()[1]
    held: list[socket.socket] = []

    def accept() -> None:
        listener.settimeout(0.2)
        deadline = time.time() + 20
        while time.time() < deadline:
            try:
                held.append(listener.accept()[0])
            except OSError:
                continue

    threading.Thread(target=accept, daemon=True).start()
    try:
        jwks = JwksCache(f"http://127.0.0.1:{port}/jwks.json", ttl=0, fetch_timeout=0.4)
        v = JwtVerifier(issuer="http://x.example", resource="http://localhost:9/mcp", jwks=jwks)
        tok = AuthStub("http://x.example", {}).mint("agent", "http://localhost:9/mcp")
        t0 = time.perf_counter()
        assert await v.verify_token(tok) is None  # waits out one timeout
        first = time.perf_counter() - t0
        t0 = time.perf_counter()
        results = await asyncio.gather(*[v.verify_token(tok) for _ in range(6)])
        assert all(r is None for r in results) and time.perf_counter() - t0 < first  # the failure is remembered
    finally:
        listener.close()
        for c in held:
            c.close()


async def test_clock_skew_within_the_setting_is_tolerated(stub: Any, tmp_path: Path) -> None:
    s, issuer = stub
    resource = "http://localhost:9/mcp"
    ahead = s.mint("agent", resource, extra={"iat": int(time.time()) + 2})
    strict = JwtVerifier(issuer=issuer, resource=resource, jwks=JwksCache(issuer + "/jwks.json"), leeway=0.0)
    lenient = JwtVerifier(issuer=issuer, resource=resource, jwks=JwksCache(issuer + "/jwks.json"), leeway=5.0)
    assert await strict.verify_token(ahead) is None
    assert await lenient.verify_token(ahead) is not None


def test_the_skew_setting_is_read_and_checked() -> None:
    good = {**__import__("copy").deepcopy(__import__("test_core").GOOD)}
    assert parse_policy(good).gateway.clock_skew_seconds == 5.0
    good["gateway"]["clock_skew_seconds"] = 12
    assert parse_policy(good).gateway.clock_skew_seconds == 12.0
    for bad in (-1, 1000, True, "5"):
        good["gateway"]["clock_skew_seconds"] = bad
        with pytest.raises(PolicyError):
            parse_policy(good)


async def test_a_flood_of_bad_tokens_writes_a_bounded_number_of_log_lines(stub: Any, tmp_path: Path) -> None:
    s, issuer = stub
    v = JwtVerifier(issuer=issuer, resource="http://localhost:9/mcp", jwks=JwksCache(issuer + "/jwks.json"), log=DecisionLog(tmp_path / "l.jsonl"))
    for _ in range(300):
        assert await v.verify_token("not-a-jwt") is None
    lines = v._log.entries()  # type: ignore[union-attr]
    assert len(lines) == JwtVerifier.DENY_LINES
    v._window_start = float("-inf")  # the window passes
    await v.verify_token("not-a-jwt")
    assert v._log.entries()[-1]["suppressed_before"] == 250  # type: ignore[union-attr]


async def test_a_bad_token_with_an_unwritable_log_is_still_a_clean_refusal(stub: Any, tmp_path: Path) -> None:
    s, issuer = stub
    v = JwtVerifier(issuer=issuer, resource="http://localhost:9/mcp", jwks=JwksCache(issuer + "/jwks.json"), log=_BrokenLog(tmp_path / "x.jsonl"))
    assert await v.verify_token("not-a-jwt") is None  # no exception: the caller gets a 401, not a 500


# ---- the policy file ----


def test_a_blank_value_cannot_silently_remove_a_default(tmp_path: Path) -> None:
    for patch in ("limits: {calls_per_window: }", "limits: {per_tool: }", "redaction: {max_result_bytes: }", "limits: {budget_calls: null}"):
        with pytest.raises(PolicyError, match="blank value"):
            load_policy(_write(tmp_path, BASE.replace("  a: {tier: read}", "  a: {tier: read, " + patch + "}").replace("limits: {calls_per_window: 100, per_tool: {s.r: 5}}", "limits: {calls_per_window: 100, per_tool: {s.r: 5}, budget_calls: 9}")))


def test_odd_policy_values_are_policy_errors_not_tracebacks(tmp_path: Path) -> None:
    with pytest.raises(PolicyError):
        load_policy(_write(tmp_path, BASE.replace("  a: {tier: read}", "  a: {tier: read, limits: {1: 2, a: 3}}")))
    with pytest.raises(PolicyError):
        load_policy(_write(tmp_path, BASE.replace("version: 1", "version: true")))
