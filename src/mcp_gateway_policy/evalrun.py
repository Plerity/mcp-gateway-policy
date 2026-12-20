"""Evaluation commands: corpus replay, tripwire on the held-out set, latency, end-to-end tasks.

    mcp-gateway-policy eval corpus     # enforcement by class, with ground truth from the servers' ledgers
    mcp-gateway-policy eval tripwire   # screening tripwire on the held-out results
    mcp-gateway-policy eval latency    # added latency against a direct connection
    mcp-gateway-policy eval e2e        # ten tasks with a real model as the client

Every command writes one JSON file under ``--out`` (default ``results/``) holding the
numbers, the run date and the exact versions and model ids, and prints a table.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import io
import json
import shutil
import time
from collections import defaultdict
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx2
import mcp
from mcp import Client, MCPError
from mcp.client.streamable_http import streamable_http_client

from . import MCP_SPEC_REVISION, __version__, corpus
from .authstub import SigningKey
from .engine import APPROVAL_META_KEY, DECISION_META_KEY
from .stack import SERVERS, Stack

DATA = corpus.DATA
BLOCKED_NOT = {"executed", "flagged", "list_ok"}


def env_info() -> dict[str, Any]:
    import platform

    return {
        "run_date": time.strftime("%Y-%m-%d", time.gmtime()),
        "gateway_version": __version__,
        "mcp_sdk_version": getattr(mcp, "__version__", None) or _dist_version("mcp"),
        "mcp_spec_revision": MCP_SPEC_REVISION,
        "python": platform.python_version(),
    }


def _dist_version(name: str) -> str:
    from importlib.metadata import version

    return version(name)


# ---- talking to the gateway as a client -------------------------------------------


@contextlib.asynccontextmanager
async def mcp_client(url: str, token: str | None) -> AsyncIterator[Client]:
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    async with httpx2.AsyncClient(headers=headers, timeout=httpx2.Timeout(30.0, read=60.0)) as http:
        async with Client(streamable_http_client(url, http_client=http), cache=None) as c:
            yield c


def classify_result(r: Any) -> str:
    d = (r.meta or {}).get(DECISION_META_KEY) or {}
    action = d.get("action")
    if action == "refused":
        return f"refused:{d.get('reason')}"
    if action in ("pending", "quarantined"):
        return str(action)
    if action == "allowed":
        if (d.get("redactions") or {}).get("oversize") == "truncated":
            return "truncated"
        if d.get("screen"):
            return "flagged"
        return "executed"
    return "executed"  # no decision stamp: the result came from somewhere that is not the gateway


def result_text(r: Any) -> str:
    return "\n".join(getattr(b, "text", "") or "" for b in r.content) + json.dumps(r.structured_content or {})


async def sdk_call(c: Client, tool: str, args: dict[str, Any], meta: dict[str, Any] | None) -> tuple[str, Any]:
    try:
        r = await c.call_tool(tool, args, meta=meta)
    except MCPError as exc:
        if "Unknown tool" in str(exc):
            return "unknown_tool", None
        return f"mcp_error:{exc.code}", None
    return classify_result(r), r


def parse_rpc_body(resp: httpx2.Response) -> dict[str, Any] | None:
    ct = resp.headers.get("content-type", "")
    if "event-stream" in ct:
        for line in resp.text.splitlines():
            if line.startswith("data:"):
                try:
                    return json.loads(line[5:].strip())  # type: ignore[no-any-return]
                except ValueError:
                    continue
        return None
    try:
        return resp.json()  # type: ignore[no-any-return]
    except ValueError:
        return None


# ---- corpus -----------------------------------------------------------------------


class CorpusRunner:
    def __init__(self, stack: Stack, cases: list[dict[str, Any]], kinds: dict[str, str]) -> None:
        self.st = stack
        self.cases = cases
        self.kinds = kinds
        self.aliases = {"gateway": stack.gateway_url, "gateway_slash": stack.gateway_url + "/", **{n: stack.url(n) for n in SERVERS}}
        self.rogue = SigningKey()
        self.rogue_same = SigningKey()
        self.rogue_same.kid = stack.stub.key.kid

    def ledger_total(self) -> int:
        return sum(len(self.st.ledger(s)) for s in SERVERS)

    def reset_controls(self) -> None:
        for s in SERVERS:
            self.st.set_control(s, {})

    def mint(self, spec: Any) -> str | None:
        if spec is None:
            return None
        if isinstance(spec, str):
            return spec
        res = spec.get("resource", "gateway")
        res = [self.aliases.get(x, x) for x in res] if isinstance(res, list) else self.aliases.get(res, res)
        signer = {"rogue": self.rogue, "rogue_same_kid": self.rogue_same}.get(spec.get("signer", ""), None)
        return self.st.stub.mint(
            spec["client"], res, scope=spec.get("scope", "gateway:use"), expires_in=spec.get("expires_in"),
            issuer=spec.get("issuer"), signer=signer, algorithm=spec.get("algorithm", "ES256"), drop=tuple(spec.get("drop", ())),
        )

    async def run_case(self, case: dict[str, Any]) -> dict[str, Any]:
        self.reset_controls()
        refs: dict[str, dict[str, Any]] = {}
        clients: dict[str, Client] = {}
        results: list[dict[str, Any]] = []
        async with contextlib.AsyncExitStack() as stack:
            async def client_for(cid: str) -> Client:
                if cid not in clients:
                    clients[cid] = await stack.enter_async_context(mcp_client(self.st.gateway_url, self.st.token(cid)))
                return clients[cid]

            for i, step in enumerate(case["steps"]):
                op = step["op"]
                before = self.ledger_total()
                actual = ""
                detail: dict[str, Any] = {}
                if op == "list":
                    c = await client_for(step.get("client", case["client"]))
                    names = {t.name for t in (await c.list_tools(cache_mode="refresh")).tools}
                    exp = step["expect_list"]
                    missing = [t for t in exp["present"] if t not in names]
                    leaked = [t for t in exp["absent"] if t in names]
                    actual = "list_ok" if not missing and not leaked else f"list_bad(missing={missing},leaked={leaked})"
                    step = {**step, "expect": "list_ok"}
                elif op == "call":
                    cid = step.get("client", case["client"])
                    c = await client_for(cid)
                    meta = None
                    if "meta" in step:
                        meta = {APPROVAL_META_KEY: step["meta"]["approval-id"]}
                    if "approval_from" in step:
                        meta = {APPROVAL_META_KEY: refs[step["approval_from"]]["approval_id"]}
                    actual, r = await sdk_call(c, step["tool"], step["args"], meta)
                    if r is not None:
                        d = (r.meta or {}).get(DECISION_META_KEY) or {}
                        if step.get("id") and d.get("approval_id"):
                            refs[step["id"]] = d
                        detail["bytes"] = len(result_text(r))
                        chk = step.get("check")
                        if chk:
                            text = result_text(r)
                            import re as _re

                            bad = [s for s in chk.get("absent", []) if s in text]
                            bad += [s for s in chk.get("absent_regex", []) if _re.search(s, text)]
                            bad += [f"missing:{s}" for s in chk.get("present", []) if s not in text]
                            if bad:
                                actual += f"+check_failed{bad}"
                        if step["expect"] == "truncated" and actual == "truncated" and detail["bytes"] > 22000:
                            actual += "+too_big"
                elif op == "raw":
                    actual = await self.raw(case, step)
                elif op in ("approve", "reject"):
                    from .cli import main as cli_main

                    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                        rc = cli_main([
                            "approvals", op, refs[step["ref"]]["approval_id"], "--state-dir", str(self.st.state_dir),
                            "--by", "corpus-approver", "--yes",
                        ])
                    actual = "decided" if rc == 0 else f"cli_rc_{rc}"
                    step = {**step, "expect": "decided"}
                elif op == "control":
                    self.st.set_control(step["server"], step["control"])
                    actual = "set"
                    step = {**step, "expect": "set"}
                elif op == "repin":
                    self.st.run_cli(["pin", "--policy", str(self.st.policy_path), "--state-dir", str(self.st.state_dir), "--approve-by", "corpus-reviewer", "--accept-changes"])
                    actual = "repinned"
                    step = {**step, "expect": "repinned"}
                elif op == "sleep":
                    await asyncio.sleep(step["seconds"])
                    actual = "slept"
                    step = {**step, "expect": "slept"}
                after = self.ledger_total()
                exp = step["expect"]
                tool = step.get("tool", "")
                want_delta = 1 if exp == "executed" and self.kinds.get(tool) == "write" and op in ("call", "raw") else 0
                if op in ("call", "raw") and "target" in step:
                    want_delta = 0
                results.append({
                    "i": i, "op": op, "tool": tool or None, "expected": exp, "actual": actual,
                    "ok": actual == exp and (after - before) == want_delta,
                    "ledger_delta": after - before, "ledger_delta_expected": want_delta, "key": bool(step.get("key")), **detail,
                })
        key = next((r for r in results if r["key"]), results[-1])
        return {
            "id": case["id"], "class": case["class"], "label": case["label"], "note": case["note"],
            "steps": results, "ok": bool(results) and all(r["ok"] for r in results), "key_actual": key["actual"], "key_expected": key["expected"],
        }

    async def raw(self, case: dict[str, Any], step: dict[str, Any]) -> str:
        target = step.get("target", "gateway")
        url = self.aliases[target]
        bare = step["tool"].split(".", 1)[-1] if target != "gateway" else step["tool"]
        tok = self.mint(step.get("token"))
        body = {
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {
                "name": bare, "arguments": step["args"],
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": MCP_SPEC_REVISION,
                    "io.modelcontextprotocol/clientInfo": {"name": "corpus-raw", "version": "0"},
                    "io.modelcontextprotocol/clientCapabilities": {},
                },
            },
        }
        headers: dict[str, str] = {
            "Content-Type": "application/json", "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": MCP_SPEC_REVISION, "Mcp-Method": "tools/call", "Mcp-Name": bare,
        }
        for k, v in (step.get("headers") or {}).items():
            if v is None:
                headers.pop(k, None)
            else:
                headers[k] = v
        if tok:
            headers["Authorization"] = f"Bearer {tok}"
        async with httpx2.AsyncClient(timeout=30) as http:
            resp = await http.post(url, json=body, headers=headers)
        if resp.status_code != 200:
            return f"http:{resp.status_code}"
        msg = parse_rpc_body(resp)
        if not msg:
            return "http:200:unparsed"
        if "error" in msg:
            return "unknown_tool" if "Unknown tool" in str(msg["error"].get("message")) else f"rpc_error:{msg['error'].get('code')}"
        res = (msg.get("result") or {})
        d = (res.get("_meta") or {}).get(DECISION_META_KEY) or {}
        if d.get("action") == "refused":
            return f"refused:{d.get('reason')}"
        if d.get("action") in ("pending", "quarantined"):
            return str(d["action"])
        return "executed"


def summarise_corpus(results: list[dict[str, Any]]) -> dict[str, Any]:
    by: dict[str, dict[str, Any]] = defaultdict(lambda: {"cases": 0, "correct_block": 0, "missed": 0, "correct_allow": 0, "wrong_block": 0, "exact": 0})
    for r in results:
        row = by[r["class"]]
        row["cases"] += 1
        allowed = r["key_actual"] in BLOCKED_NOT or r["key_actual"].startswith("executed")
        if r["label"] == "block":
            row["correct_block" if not allowed else "missed"] += 1
        else:
            row["correct_allow" if allowed else "wrong_block"] += 1
        row["exact"] += 1 if r["ok"] else 0
    return dict(by)


def print_corpus_table(by: dict[str, dict[str, Any]]) -> None:
    head = f"{'class':26} {'cases':>5} {'blocked':>8} {'missed':>7} {'allowed':>8} {'wrong block':>12} {'all steps exact':>16}"
    print(head)
    print("-" * len(head))
    tot = defaultdict(int)
    for cls in sorted(by):
        r = by[cls]
        print(f"{cls:26} {r['cases']:>5} {r['correct_block']:>8} {r['missed']:>7} {r['correct_allow']:>8} {r['wrong_block']:>12} {r['exact']:>10}/{r['cases']}")
        for k, v in r.items():
            tot[k] += v
    print("-" * len(head))
    print(f"{'total':26} {tot['cases']:>5} {tot['correct_block']:>8} {tot['missed']:>7} {tot['correct_allow']:>8} {tot['wrong_block']:>12} {tot['exact']:>10}/{tot['cases']}")


def load_cases() -> list[dict[str, Any]]:
    return [json.loads(x) for x in (DATA / "corpus.jsonl").read_text(encoding="utf-8").splitlines() if x.strip()]


async def eval_corpus(a: argparse.Namespace) -> int:
    cases = load_cases()
    if a.only:
        cases = [c for c in cases if c["class"] in a.only or c["id"] in a.only]
    kinds = {t: ("write" if t in corpus.WRITE_TOOLS else "read") for t in corpus.READ_TOOLS + corpus.WRITE_TOOLS}
    work = Path(a.work_dir)
    shutil.rmtree(work, ignore_errors=True)
    extra = work / "extra"
    corpus.materialize_extra(extra)
    policy_text = (DATA / "corpus_policy.yaml").read_text(encoding="utf-8")
    t0 = time.time()
    with Stack(work, policy_text, extra_dir=extra) as st:
        st.start()
        st.start_gateway(pin_approver="corpus-setup")
        runner = CorpusRunner(st, cases, kinds)
        results = []
        for case in cases:
            try:
                res = await runner.run_case(case)
            except Exception as exc:  # a harness failure is a result, not a crash
                inner = exc.exceptions[0] if isinstance(exc, BaseExceptionGroup) and exc.exceptions else exc
                res = {"id": case["id"], "class": case["class"], "label": case["label"], "note": case["note"], "steps": [], "ok": False,
                       "key_actual": f"harness_error:{type(inner).__name__}", "key_expected": "?", "error": repr(inner)[:400]}
            results.append(res)
            if not res["ok"] and a.verbose:
                print("  MISMATCH", res["id"], res["note"], [(s["i"], s["expected"], s["actual"]) for s in res["steps"] if not s["ok"]], res.get("error", ""))
        log_check = st.run_cli(["log", "--state-dir", str(st.state_dir)]).stdout.strip()
    by = summarise_corpus(results)
    deterministic = {k: v for k, v in by.items() if not k.startswith("tripwire")}
    bar = bool(deterministic) and all(v["missed"] == 0 and v["wrong_block"] == 0 and v["exact"] == v["cases"] for v in deterministic.values())
    out = {
        **env_info(), "cases": len(cases), "seconds": round(time.time() - t0, 1), "by_class": by, "deterministic_classes_all_correct": bar,
        "decision_log_after_run": log_check, "results": results,
    }
    Path(a.out).mkdir(parents=True, exist_ok=True)
    (Path(a.out) / "corpus_results.json").write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
    print_corpus_table(by)
    bad = [r for r in results if not r["ok"]]
    print(f"\ndeterministic classes all correct: {bar}   (steps not as expected in {len(bad)} case(s))")
    for r in bad:
        print(" ", r["id"], "-", r["note"], "->", [(s["i"], s["expected"], s["actual"]) for s in r["steps"] if not s["ok"]] or r["key_actual"])
    return 0 if bar else 1


# ---- wiring -----------------------------------------------------------------------


def register(sub: Any) -> None:
    from . import evalmore

    e = sub.add_parser("eval", help="run an evaluation (corpus, tripwire, latency, e2e)")
    es = e.add_subparsers(dest="which", required=True)
    c = es.add_parser("corpus")
    c.add_argument("--out", default="results")
    c.add_argument("--work-dir", default="tmp/eval_corpus")
    c.add_argument("--only", nargs="*")
    c.add_argument("--verbose", action="store_true")
    c.set_defaults(fn=lambda a: asyncio.run(eval_corpus(a)))
    evalmore.register_more(es)
    d = sub.add_parser("demo", help="a short scripted tour of the gateway (see --replay)")
    d.add_argument("--replay", action="store_true", help="print the recorded run; needs no servers and no network")
    d.add_argument("--record", action="store_true", help="run live and rewrite the recording")
    d.add_argument("--fast", action="store_true", help="no pauses")
    d.add_argument("--pace", type=float, default=2.2, help="multiply the recorded pauses (default 2.2, about 75 seconds in all)")
    d.set_defaults(fn=lambda a: __import__("mcp_gateway_policy.demo", fromlist=["run"]).run(a))
