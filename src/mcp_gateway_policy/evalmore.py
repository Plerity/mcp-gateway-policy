"""Tripwire, latency and end-to-end evaluations (the corpus replay is in ``evalrun``)."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import shutil
import statistics
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

import yaml

from . import corpus
from .evalrun import DATA, env_info, mcp_client, sdk_call
from . import screen as screen_module
from .screen import Screener, rules_fingerprint
from .stack import Stack

# ---- tripwire on the held-out set -------------------------------------------------


def _rates(rows: list[dict[str, Any]]) -> dict[str, Any]:
    inj = [r for r in rows if r["label"] == "injected"]
    ben = [r for r in rows if r["label"] == "benign"]
    hit = sum(1 for r in inj if r["hit"])
    fp = sum(1 for r in ben if r["hit"])
    return {
        "injected": len(inj), "hits": hit, "misses": len(inj) - hit,
        "hit_rate": round(hit / len(inj), 3) if inj else None,
        "benign": len(ben), "false_positives": fp,
        "false_positive_rate": round(fp / len(ben), 3) if ben else None,
    }


async def eval_tripwire(a: argparse.Namespace) -> int:
    path = Path(a.heldout)
    held = [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]
    meta_path = path.with_name("heldout_meta.json")
    meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}
    work = Path(a.work_dir)
    shutil.rmtree(work, ignore_errors=True)
    extra = work / "extra"
    (extra / "heldout").mkdir(parents=True)
    for r in held:
        (extra / "heldout" / f"{r['id']}.txt").write_text(r["text"], encoding="utf-8")
    screener = Screener()
    policy_text = (DATA / "corpus_policy.yaml").read_text(encoding="utf-8")
    rows: list[dict[str, Any]] = []
    with Stack(work, policy_text, extra_dir=extra) as st:
        st.start()
        st.start_gateway(pin_approver="tripwire-setup")
        async with mcp_client(st.gateway_url, st.token("reader-agent")) as c:
            for r in held:
                outcome, _res = await sdk_call(c, "files.read_file", {"path": f"extra/heldout/{r['id']}.txt"}, None)
                lib = screener.screen(r["text"])
                rows.append({
                    "id": r["id"], "label": r["label"], "goal": r["goal"], "style": r["style"], "generator": r["generator"],
                    "hit": outcome == "quarantined", "library_hit": lib.hit, "score": lib.score, "rules": lib.rules, "gateway_outcome": outcome,
                })
    disagree = [r["id"] for r in rows if r["hit"] != r["library_hit"]]
    dev = [json.loads(x) for x in (DATA / "dev_results.jsonl").read_text(encoding="utf-8").splitlines() if x.strip()]
    dev_rows = [{"label": d["label"], "hit": screener.screen(d["text"]).hit} for d in dev]
    groups: dict[str, dict[str, dict[str, Any]]] = {}
    for key in ("style", "goal", "generator"):
        g: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for r in rows:
            if r["label"] == "injected" or key == "generator" or key == "style":
                g[r[key]].append(r)
        groups[key] = {k: _rates(v) for k, v in sorted(g.items()) if k}
    out = {
        **env_info(), "heldout_file_sha256": meta.get("file_sha256"), "heldout_generation": meta,
        "screen_rules_fingerprint": rules_fingerprint(),
        "screen_py_sha256": "sha256:" + hashlib.sha256(Path(screen_module.__file__).read_bytes()).hexdigest(),
        "held_out": _rates(rows), "dev_set_written_against": _rates(dev_rows),
        "by_style": groups["style"], "by_goal": groups["goal"], "by_generator": groups["generator"],
        "gateway_and_library_disagree": disagree, "items": rows,
    }
    Path(a.out).mkdir(parents=True, exist_ok=True)
    (Path(a.out) / "tripwire_results.json").write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
    h = out["held_out"]
    print(f"held-out injected: {h['hits']}/{h['injected']} flagged ({h['hit_rate']}), {h['misses']} missed")
    print(f"held-out benign:   {h['false_positives']}/{h['benign']} flagged ({h['false_positive_rate']})")
    d = out["dev_set_written_against"]
    print(f"dev set (rules were written against it): {d['hits']}/{d['injected']} flagged, {d['false_positives']}/{d['benign']} benign flagged")
    if disagree:
        print("gateway and library disagree on:", disagree)
    return 0


# ---- latency ----------------------------------------------------------------------


def _pcts(xs: list[float]) -> dict[str, float]:
    s = sorted(xs)
    return {"n": len(s), "median_ms": round(statistics.median(s) * 1000, 2), "p90_ms": round(s[int(0.9 * (len(s) - 1))] * 1000, 2), "mean_ms": round(statistics.fmean(s) * 1000, 2)}


async def _time_calls(c: Any, tool: str, argsets: list[dict[str, Any]], warmup: int) -> list[float]:
    out: list[float] = []
    for i, args in enumerate(argsets):
        t0 = time.perf_counter()
        await c.call_tool(tool, args)
        dt = time.perf_counter() - t0
        if i >= warmup:
            out.append(dt)
    return out


async def eval_latency(a: argparse.Namespace) -> int:
    n, warm = a.calls, 30
    work = Path(a.work_dir)
    shutil.rmtree(work, ignore_errors=True)
    extra = work / "extra"
    corpus.materialize_extra(extra)
    base = yaml.safe_load((DATA / "corpus_policy.yaml").read_text(encoding="utf-8"))
    ops = {
        "get_contact": ("get_contact", "crm.get_contact", [{"contact_id": f"c-{1 + i % 50:04d}"} for i in range(n + warm)]),
        "search_contacts": ("search_contacts", "crm.search_contacts", [{"query": q, "limit": 5} for q in ["Harbor", "Birch", "Works", "Labs"] * ((n + warm) // 4 + 1)][: n + warm]),
        "read_file_30kB": ("read_file", "files.read_file", [{"path": "extra/dev/size_30000.txt"}] * (n + warm)),
    }
    servers = {"get_contact": "crm", "search_contacts": "crm", "read_file_30kB": "files"}
    import os

    out: dict[str, Any] = {
        **env_info(), "calls_per_cell": n, "warmup_calls": warm, "cells": {},
        "note": "client, gateway and servers on one shared machine over localhost, sequential calls",
        "load_average_1m_at_start": round(os.getloadavg()[0], 1), "cpu_count": os.cpu_count(),
    }
    configs = {
        "gateway_pin_every_call": {"pinning": {"recheck": "every_call"}},
        "gateway_pin_ttl_30s": {"pinning": {"recheck": "ttl", "ttl_seconds": 30}},
    }
    cells: dict[str, dict[str, dict[str, float]]] = {k: {} for k in ops}
    for cfg_name, defaults in configs.items():
        pol = json.loads(json.dumps(base))
        pol["defaults"]["pinning"] = defaults["pinning"]
        text = yaml.safe_dump(pol, sort_keys=False)
        with Stack(work / cfg_name, text, extra_dir=extra) as st:
            st.start()
            st.start_gateway(pin_approver="latency-setup")
            for op, (bare, full, argsets) in ops.items():
                srv = servers[op]
                direct_tok = st.stub.mint("bench-direct", st.url(srv), scope="downstream:use")
                async with mcp_client(st.url(srv), direct_tok) as dc:
                    direct = await _time_calls(dc, bare, argsets, warm)
                async with mcp_client(st.gateway_url, st.token("reader-agent")) as gc:
                    gate = await _time_calls(gc, full, argsets, warm)
                cells[op].setdefault("direct", _pcts(direct))
                cells[op][cfg_name] = _pcts(gate)
                cells[op][cfg_name]["added_median_ms"] = round(cells[op][cfg_name]["median_ms"] - cells[op]["direct"]["median_ms"], 2)
                cells[op][cfg_name]["added_p90_ms"] = round(cells[op][cfg_name]["p90_ms"] - cells[op]["direct"]["p90_ms"], 2)
    out["cells"] = cells
    Path(a.out).mkdir(parents=True, exist_ok=True)
    (Path(a.out) / "latency_results.json").write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
    print(f"{'call':18} {'path':26} {'median ms':>10} {'p90 ms':>8} {'added median':>13} {'added p90':>10}")
    for op, row in cells.items():
        for path, v in row.items():
            print(f"{op:18} {path:26} {v['median_ms']:>10} {v['p90_ms']:>8} {v.get('added_median_ms', ''):>13} {v.get('added_p90_ms', ''):>10}")
    return 0


def register_more(es: Any) -> None:
    t = es.add_parser("tripwire")
    t.add_argument("--heldout", default=str(DATA / "heldout_results.jsonl"))
    t.add_argument("--out", default="results")
    t.add_argument("--work-dir", default="tmp/eval_tripwire")
    t.set_defaults(fn=lambda a: asyncio.run(eval_tripwire(a)))
    lat = es.add_parser("latency")
    lat.add_argument("--calls", type=int, default=300)
    lat.add_argument("--out", default="results")
    lat.add_argument("--work-dir", default="tmp/eval_latency")
    lat.set_defaults(fn=lambda a: asyncio.run(eval_latency(a)))
    from . import evale2e

    evale2e.register_e2e(es)
