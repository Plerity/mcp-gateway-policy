"""Digests, the decision log, limits, redaction, approvals, pins and the policy file."""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any

import pytest

from mcp_gateway_policy import redact
from mcp_gateway_policy.approvals import ApprovalStore
from mcp_gateway_policy.canon import args_digest, canonical_json, definition_hash
from mcp_gateway_policy.decisionlog import DecisionLog, verify
from mcp_gateway_policy.limits import Limiter
from mcp_gateway_policy.pins import PinStore
from mcp_gateway_policy.policy import Limits, PolicyError, Redaction, load_policy, parse_policy

# ---- canon ----


def test_digest_ignores_key_order_but_not_values_or_types() -> None:
    a = args_digest("c", "t", {"x": 1, "y": {"b": 2, "a": 1}})
    assert a == args_digest("c", "t", {"y": {"a": 1, "b": 2}, "x": 1})
    assert a != args_digest("c", "t", {"x": 2, "y": {"b": 2, "a": 1}})
    assert args_digest("c", "t", {"x": 1}) != args_digest("c", "t", {"x": "1"})
    assert args_digest("c", "t", {"x": 1}) != args_digest("c", "t", {"x": 1.0})
    assert args_digest("c", "t", {}) != args_digest("d", "t", {})
    assert args_digest("c", "t", {}) != args_digest("c", "u", {})
    assert args_digest("c", "t", None) == args_digest("c", "t", {})


def test_canonical_json_rejects_nan() -> None:
    with pytest.raises(ValueError):
        canonical_json({"x": float("nan")})


def test_definition_hash_covers_what_a_model_reads() -> None:
    base = {"name": "t", "description": "d", "inputSchema": {"type": "object"}}
    h = definition_hash(base)
    assert definition_hash({**base, "description": "d2"}) != h
    assert definition_hash({**base, "inputSchema": {"type": "object", "properties": {"x": {}}}}) != h
    assert definition_hash({**base, "annotations": {"readOnlyHint": False}}) != h
    assert definition_hash({**base, "title": "T"}) != h
    assert definition_hash({**base, "_meta": {"x": 1}}) == h  # not shown to the model


# ---- decision log ----


def test_log_chain_verifies_and_detects_edits(tmp_path: Path) -> None:
    log = DecisionLog(tmp_path / "d.jsonl")
    for i in range(6):
        log.append("call", client="c", n=i)
    assert verify(log.path).ok
    lines = log.path.read_text().splitlines()

    # change a field in the middle
    tampered = json.loads(lines[2])
    tampered["client"] = "someone-else"
    edited = lines[:2] + [json.dumps(tampered, sort_keys=True)] + lines[3:]
    log.path.write_text("\n".join(edited) + "\n")
    v = verify(log.path)
    assert not v.ok and v.bad_line == 3

    # delete a line in the middle
    log.path.write_text("\n".join(lines[:2] + lines[3:]) + "\n")
    v = verify(log.path)
    assert not v.ok and v.bad_line == 3

    # swap two lines
    log.path.write_text("\n".join([lines[0], lines[2], lines[1], *lines[3:]]) + "\n")
    assert not verify(log.path).ok

    # an untouched copy still verifies
    log.path.write_text("\n".join(lines) + "\n")
    assert verify(log.path).ok


def test_log_rewritten_hash_is_still_caught_by_the_next_line(tmp_path: Path) -> None:
    log = DecisionLog(tmp_path / "d.jsonl")
    for i in range(4):
        log.append("call", n=i)
    lines = log.path.read_text().splitlines()
    e = json.loads(lines[1])
    e["n"] = 99
    from mcp_gateway_policy.decisionlog import _line_hash

    e["hash"] = _line_hash(e)  # a careful editor fixes this line's own hash
    log.path.write_text("\n".join([lines[0], json.dumps(e, sort_keys=True), *lines[2:]]) + "\n")
    v = verify(log.path)
    assert not v.ok and v.bad_line == 3  # the line after it no longer chains


def test_log_does_not_detect_truncation_of_the_end(tmp_path: Path) -> None:
    """Documented limit: dropping trailing lines leaves a valid chain; the head hash is what to anchor elsewhere."""
    log = DecisionLog(tmp_path / "d.jsonl")
    for i in range(5):
        log.append("call", n=i)
    lines = log.path.read_text().splitlines()
    log.path.write_text("\n".join(lines[:3]) + "\n")
    assert verify(log.path).ok


def test_log_concurrent_appends_keep_one_chain(tmp_path: Path) -> None:
    log = DecisionLog(tmp_path / "d.jsonl")

    def work(k: int) -> None:
        other = DecisionLog(log.path)
        for i in range(25):
            other.append("call", worker=k, i=i)

    threads = [threading.Thread(target=work, args=(k,)) for k in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    v = verify(log.path)
    assert v.ok and v.lines == 100


def test_log_never_holds_arguments(tmp_path: Path) -> None:
    log = DecisionLog(tmp_path / "d.jsonl")
    log.append("call", args_digest=args_digest("c", "t", {"secret": "hunter2"}))
    assert "hunter2" not in log.path.read_text()


# ---- limits ----


def test_rate_limit_slides(clock: Any) -> None:
    lim = Limiter(clock)
    pol = Limits(calls_per_window=3, window_seconds=10)
    assert all(lim.admit("c", "t", pol).ok for _ in range(3))  # the window holds three calls
    d = lim.admit("c", "t", pol)
    assert not d.ok and d.reason == "rate_limit_client" and 0 < (d.retry_after or 0) <= 10
    clock.advance(10.1)
    assert lim.admit("c", "t", pol).ok


def test_limits_are_per_client_and_per_tool(clock: Any) -> None:
    lim = Limiter(clock)
    pol = Limits(per_tool={"a": 1})
    assert lim.admit("c1", "a", pol).ok
    assert lim.admit("c1", "a", pol).reason == "rate_limit_tool"
    assert lim.admit("c1", "b", pol).ok
    assert lim.admit("c2", "a", pol).ok


def test_budgets(clock: Any) -> None:
    lim = Limiter(clock)
    pol = Limits(budget_calls=2, budget_result_bytes=100)
    assert lim.admit("c", "t", pol).ok
    lim.add_result_bytes("c", 100)
    assert lim.admit("c", "t", pol).reason == "budget_bytes_exhausted"
    pol2 = Limits(budget_calls=1)
    assert lim.admit("d", "t", pol2).ok
    assert lim.admit("d", "t", pol2).reason == "budget_calls_exhausted"


# ---- redaction ----


def _res(**kw: Any) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": kw.pop("text", "x")}], **kw}


def test_redaction_masks_emails_and_drops_fields_everywhere() -> None:
    payload = {"people": [{"name": "A", "email": "a.b@corp.example.com", "ssn": "1", "nested": {"ssn": "2", "ok": 1}}]}
    out, rep = redact.apply(_res(text=json.dumps(payload), structuredContent=payload), Redaction(drop_fields=frozenset({"ssn"})))
    text = out["content"][0]["text"]
    assert "ssn" not in text and "@" not in text and "email redacted" in text
    assert "ssn" not in json.dumps(out["structuredContent"]) and "@" not in json.dumps(out["structuredContent"])
    assert out["structuredContent"]["people"][0]["nested"] == {"ok": 1}
    assert rep.fields_dropped == 4 and rep.emails_masked == 2


def test_redaction_masks_emails_in_plain_text_and_embedded_resources() -> None:
    r = {"content": [{"type": "text", "text": "write to bob@corp.example.com today"}, {"type": "resource", "resource": {"uri": "u", "text": "cc: c@d.example.org"}}]}
    out, rep = redact.apply(r, Redaction())
    assert "@" not in json.dumps(out) and rep.emails_masked == 2


def test_redaction_leaves_other_text_alone() -> None:
    r = _res(text="plan: free, units: 12, no addresses here")
    out, rep = redact.apply(r, Redaction())
    assert out == r and not rep.changed()


def test_oversize_refuse_and_truncate() -> None:
    big = _res(text="a" * 5000)
    _, rep = redact.apply(big, Redaction(max_result_bytes=1000, on_oversize="refuse"))
    assert rep.oversize == "refused"
    out, rep = redact.apply(_res(text="b" * 5000, structuredContent={"k": "v" * 3000}), Redaction(max_result_bytes=1000, on_oversize="truncate"))
    assert rep.oversize == "truncated" and rep.final_bytes <= 1000 and "structuredContent" not in out
    assert out["content"][0]["text"].endswith("[truncated by gateway policy]")


def test_redaction_only_known_email_shapes() -> None:
    """Documented limit: an obfuscated address is not recognised."""
    out, _ = redact.apply(_res(text="reach me at bob [at] corp [dot] example"), Redaction())
    assert "bob [at] corp" in out["content"][0]["text"]


# ---- approvals ----


def test_approval_is_bound_to_digest_and_single_use(tmp_path: Path, clock: Any) -> None:
    s = ApprovalStore(tmp_path / "a.db", clock)
    a = s.stage("c", "t", {"x": 1}, ttl=100)
    assert a.state == "pending" and s.stage("c", "t", {"x": 1}, 100).id == a.id  # same request, same row
    assert s.stage("c", "t", {"x": 2}, 100).id != a.id
    with pytest.raises(ValueError):
        s.decide(a.id, approve=True, by="", shown_digest=a.digest)
    with pytest.raises(ValueError):
        s.decide(a.id, approve=True, by="dana", shown_digest="sha256:not-the-one")
    done = s.decide(a.id, approve=True, by="dana", shown_digest=a.digest)
    assert done.state == "approved" and done.decided_by == "dana" and done.decided_digest == a.digest
    assert not s.consume(a.id, "sha256:other")
    assert s.consume(a.id, a.digest)
    assert not s.consume(a.id, a.digest)  # one execution per approval
    with pytest.raises(ValueError):
        s.decide(a.id, approve=True, by="dana", shown_digest=a.digest)


def test_approval_expires(tmp_path: Path, clock: Any) -> None:
    s = ApprovalStore(tmp_path / "a.db", clock)
    a = s.stage("c", "t", {}, ttl=10)
    s.decide(a.id, approve=True, by="dana", shown_digest=a.digest)
    clock.advance(11)
    assert not s.consume(a.id, a.digest)
    assert s.pending() == []


def test_rejected_request_cannot_be_consumed(tmp_path: Path, clock: Any) -> None:
    s = ApprovalStore(tmp_path / "a.db", clock)
    a = s.stage("c", "t", {}, 10)
    s.decide(a.id, approve=False, by="dana", shown_digest=a.digest)
    assert not s.consume(a.id, a.digest)


# ---- pins ----


def test_pins_round_trip_and_reload(tmp_path: Path) -> None:
    p = PinStore(tmp_path / "pins.json")
    assert p.get("x.y") is None
    p.set("x.y", "sha256:aa", "dana")
    p.save()
    q = PinStore(tmp_path / "pins.json")
    pin = q.get("x.y")
    assert pin is not None and pin.sha256 == "sha256:aa" and pin.approved_by == "dana"
    p.set("x.y", "sha256:bb", "lee")
    p.save()
    assert q.get("x.y").sha256 == "sha256:bb"  # type: ignore[union-attr]  # picked up without restart
    assert (tmp_path / "pins.json").stat().st_mode & 0o077 == 0


# ---- policy file ----

GOOD: dict[str, Any] = {
    "version": 1,
    "gateway": {"resource": "http://localhost/mcp", "issuer": "http://localhost:1"},
    "servers": {"s": {"url": "http://localhost:2/mcp"}},
    "tools": {"s.r": {"kind": "read"}, "s.w": {"kind": "write"}},
    "clients": {"a": {"tier": "read"}, "b": {"tier": "staged_write"}, "c": {"tier": "write", "deny": ["s.w"]}, "d": {"tier": "write", "allow": ["s.r"]}},
}


def test_tier_semantics() -> None:
    p = parse_policy(GOOD)
    cl = p.clients
    assert p.mode_for(cl["a"], "s.r") == "direct" and p.mode_for(cl["a"], "s.w") is None
    assert p.mode_for(cl["b"], "s.r") == "direct" and p.mode_for(cl["b"], "s.w") == "staged"
    assert p.mode_for(cl["c"], "s.r") == "direct" and p.mode_for(cl["c"], "s.w") is None  # deny wins
    assert p.mode_for(cl["d"], "s.r") == "direct" and p.mode_for(cl["d"], "s.w") is None  # not in allow
    assert p.mode_for(cl["b"], "s.unlisted") is None  # unclassified tools are never offered


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.update(version=2),
        lambda d: d["clients"]["a"].update(tier="admin"),
        lambda d: d["clients"]["a"].update(tpyo=1),
        lambda d: d["tools"]["s.r"].update(kind="maybe"),
        lambda d: d["tools"].update({"nosuch.r": {"kind": "read"}}),
        lambda d: d["clients"]["a"].update(limits={"calls_per_window": 0}),
        lambda d: d["clients"]["a"].update(redaction={"on_oversize": "shrug"}),
        lambda d: d.update(surprise=True),
        lambda d: d["servers"].update({"a.b": {"url": "x"}}),
    ],
)
def test_policy_errors_are_loud(mutate: Any) -> None:
    import copy

    d = copy.deepcopy(GOOD)
    mutate(d)
    with pytest.raises(PolicyError):
        parse_policy(d)


def test_shipped_policies_load(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parents[1]
    text = (root / "examples" / "policy.yaml").read_text()
    for k, v in {"{ISSUER}": "http://localhost:1", "{GATEWAY}": "http://localhost:2/mcp", "{CRM}": "http://localhost:3/mcp", "{FILES}": "http://localhost:4/mcp", "{DEPLOY}": "http://localhost:5/mcp"}.items():
        text = text.replace(k, v)
    f = tmp_path / "policy.yaml"
    try:
        f.write_text(text)
        assert load_policy(f).clients["staging-agent"].tier == "staged_write"
    finally:
        f.unlink(missing_ok=True)
