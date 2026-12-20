"""Command line: run the gateway, pin tools, approve writes, verify the log, run the demo and the evaluation."""

from __future__ import annotations

import argparse
import asyncio
import difflib
import json
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .approvals import ApprovalStore
from .canon import definition_hash, definition_view
from .decisionlog import DecisionLog, verify
from .gateway import GatewayPaths, build_app
from .pins import PinStore
from .policy import PolicyError, load_policy


def _paths(state_dir: Path) -> GatewayPaths:
    state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    return GatewayPaths(
        decision_log=state_dir / "decision.jsonl",
        approvals_db=state_dir / "approvals.db",
        pins=state_dir / "pins.json",
        quarantine=state_dir / "quarantine.jsonl",
    )


# ---- serve ---------------------------------------------------------------------


def cmd_serve(a: argparse.Namespace) -> int:
    import uvicorn

    try:
        policy = load_policy(a.policy)
    except PolicyError as exc:
        print(f"policy error: {exc}", file=sys.stderr)
        return 2
    app, _gw = build_app(policy, _paths(Path(a.state_dir)), host=a.host)
    uvicorn.run(app, host=a.host, port=a.port, log_level="warning")
    return 0


def cmd_demo_server(a: argparse.Namespace) -> int:
    import uvicorn

    from .demo_servers import BUILDERS

    build = BUILDERS[a.name]
    kwargs: dict[str, Any] = {"seed": a.seed}
    if a.name == "files" and a.extra_dir:
        kwargs["extra_dir"] = Path(a.extra_dir)
    state = build(Path(a.state_dir), **kwargs)
    uvicorn.run(state.app(url=a.url, issuer=a.issuer, host="127.0.0.1"), host="127.0.0.1", port=a.port, log_level="warning")
    return 0


def cmd_authstub(a: argparse.Namespace) -> int:
    import uvicorn

    from .authstub import AuthStub, StubClient

    clients: dict[str, StubClient] = {}
    for spec in a.client:
        try:
            cid, secret, scopes, resources = spec.split("|", 3)
        except ValueError:
            print(f"--client {spec.split('|', 1)[0]!r}: expected 'ID|SECRET|SCOPES|RESOURCES' (scopes and resources separated by spaces)", file=sys.stderr)
            return 2
        clients[cid] = StubClient(secret=secret, resources=tuple(resources.split()), scopes=tuple(scopes.split()))
    uvicorn.run(AuthStub(f"http://127.0.0.1:{a.port}", clients).app(), host="127.0.0.1", port=a.port, log_level="warning")
    return 0


# ---- pin -----------------------------------------------------------------------


async def _pin(a: argparse.Namespace) -> int:
    from .downstream import DownstreamError, McpDownstream

    policy = load_policy(a.policy)
    store = PinStore(_paths(Path(a.state_dir)).pins)
    log = DecisionLog(_paths(Path(a.state_dir)).decision_log)
    rc = 0
    for server, ref in sorted(policy.servers.items()):
        down = McpDownstream.from_ref(ref)
        try:
            tools = await down.list_tools()
        except DownstreamError as exc:
            print(f"{server}: cannot list tools ({exc})", file=sys.stderr)
            rc = 1
            continue
        finally:
            await down.aclose()
        for tool in sorted(tools, key=lambda x: x.name):
            full = f"{server}.{tool.name}"
            if full not in policy.tools:
                print(f"  skip      {full}  (not classified in the policy)")
                continue
            view = definition_view(tool.model_dump(by_alias=True, exclude_none=True, mode="json"))
            h = definition_hash(view)
            cur = store.get(full)
            if cur is None:
                store.set(full, h, a.approve_by, view)
                log.append("pin", action="added", tool=full, sha256=h, approved_by=a.approve_by)
                print(f"  pinned    {full}  {h[:19]}")
                print(_indent(_pretty(view)))
            elif cur.sha256 == h:
                print(f"  unchanged {full}")
            else:
                print(f"  CHANGED   {full}  {cur.sha256[:19]} -> {h[:19]}")
                print(_indent(_diff(cur.definition, view)))
                if a.accept_changes:
                    store.set(full, h, a.approve_by, view)
                    log.append("pin", action="changed", tool=full, sha256=h, previous=cur.sha256, approved_by=a.approve_by)
                    print("            accepted")
                else:
                    print("            not accepted: review the change above, then re-run with --accept-changes")
                    rc = 3
    store.save()
    return rc


def _pretty(view: dict[str, Any]) -> str:
    # ASCII JSON: a description cannot put control or escape characters on the reviewer's terminal.
    return json.dumps(view, indent=1, sort_keys=True, ensure_ascii=True)


def _indent(text: str) -> str:
    return "\n".join("            " + line for line in text.splitlines())


def _diff(old: dict[str, Any] | None, new: dict[str, Any]) -> str:
    if old is None:
        return "(the pin predates stored definitions, so there is no earlier text to compare; the new definition is:)\n" + _pretty(new)
    lines = difflib.unified_diff(_pretty(old).splitlines(), _pretty(new).splitlines(), "pinned", "current", lineterm="", n=2)
    return "\n".join(lines)


def cmd_pin(a: argparse.Namespace) -> int:
    return asyncio.run(_pin(a))


# ---- approvals -----------------------------------------------------------------


def _show(ap: Any) -> None:
    print(f"request   {ap.id}  ({ap.state})")
    print(f"client    {ap.client_id}")
    print(f"tool      {ap.tool}")
    print(f"digest    {ap.digest}")
    print("arguments " + json.dumps(ap.arguments, indent=2, sort_keys=True).replace("\n", "\n          "))


def cmd_approvals(a: argparse.Namespace) -> int:
    paths = _paths(Path(a.state_dir))
    store = ApprovalStore(paths.approvals_db)
    log = DecisionLog(paths.decision_log)
    if a.action == "list":
        pend = store.pending()
        if not pend:
            print("no pending requests")
        for row in pend:
            print(f"{row.id}  {row.client_id}  {row.tool}  {row.digest[:19]}")
        return 0
    ap = store.get(a.request_id)
    if ap is None:
        print(f"no such request: {a.request_id}", file=sys.stderr)
        return 1
    _show(ap)
    if a.action == "show":
        return 0
    if not a.by:
        print("--by NAME is required: the approval record carries who decided", file=sys.stderr)
        return 2
    approve = a.action == "approve"
    if not a.yes:
        answer = input(f"{'Approve' if approve else 'Reject'} exactly this request? Type 'yes': ")
        if answer.strip().lower() != "yes":
            print("not recorded")
            return 1
    try:
        done = store.decide(ap.id, approve=approve, by=a.by, shown_digest=ap.digest)
    except (ValueError, KeyError) as exc:
        print(f"not recorded: {exc}", file=sys.stderr)
        return 1
    log.append("approval", action="approved" if approve else "rejected", client=done.client_id, tool=done.tool,
               approval_id=done.id, args_digest=done.digest, approved_by=done.decided_by)
    print(f"{done.state} by {done.decided_by}")
    return 0


# ---- log -----------------------------------------------------------------------


def cmd_log(a: argparse.Namespace) -> int:
    path = _paths(Path(a.state_dir)).decision_log if a.state_dir else Path(a.file)
    v = verify(path)
    if v.ok:
        print(f"ok: {v.lines} lines, head {v.head}")
        return 0
    for n, msg in v.errors[:20]:
        print(f"BROKEN at line {n}: {msg}")
    if len(v.errors) > 20:
        print(f"... and {len(v.errors) - 20} more not shown")
    print(f"{len(v.errors)} line(s) failed in {v.lines}")
    return 1


# ---- wiring --------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="mcp-gateway-policy", description=__doc__)
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("serve", help="run the gateway")
    s.add_argument("--policy", required=True)
    s.add_argument("--state-dir", required=True)
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8800)
    s.set_defaults(fn=cmd_serve)

    s = sub.add_parser("demo-server", help="run one synthetic downstream server")
    s.add_argument("name", choices=["crm", "files", "deploy"])
    s.add_argument("--port", type=int, required=True)
    s.add_argument("--state-dir", required=True)
    s.add_argument("--issuer", required=True)
    s.add_argument("--url", required=True)
    s.add_argument("--seed", type=int, default=7)
    s.add_argument("--extra-dir")
    s.set_defaults(fn=cmd_demo_server)

    s = sub.add_parser("authstub", help="run the local authorization-server stand-in")
    s.add_argument("--port", type=int, required=True)
    s.add_argument("--client", action="append", default=[], metavar="'ID|SECRET|SCOPES|RESOURCES'",
                   help="a client the stand-in will issue tokens to (the secret is visible in the process list: stand-in only)")
    s.set_defaults(fn=cmd_authstub)

    s = sub.add_parser("pin", help="record the current downstream tool definitions as approved")
    s.add_argument("--policy", required=True)
    s.add_argument("--state-dir", required=True)
    s.add_argument("--approve-by", required=True, metavar="NAME")
    s.add_argument("--accept-changes", action="store_true", help="re-pin tools whose definition changed (review them first)")
    s.set_defaults(fn=cmd_pin)

    s = sub.add_parser("approvals", help="list, show, approve or reject staged writes")
    s.add_argument("action", choices=["list", "show", "approve", "reject"])
    s.add_argument("request_id", nargs="?")
    s.add_argument("--state-dir", required=True)
    s.add_argument("--by", help="who is deciding (recorded)")
    s.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    s.set_defaults(fn=cmd_approvals)

    s = sub.add_parser("log", help="verify the decision log's hash chain")
    s.add_argument("--state-dir")
    s.add_argument("--file")
    s.set_defaults(fn=cmd_log)

    from . import evalrun

    evalrun.register(sub)
    return p


def main(argv: list[str] | None = None) -> int:
    p = build_parser()
    a = p.parse_args(argv)
    if a.cmd == "approvals" and a.action != "list" and not a.request_id:
        p.error("approvals show/approve/reject need a request id")
    if a.cmd == "log" and not (a.state_dir or a.file):
        p.error("log needs --state-dir or --file")
    return int(a.fn(a))


if __name__ == "__main__":
    raise SystemExit(main())
