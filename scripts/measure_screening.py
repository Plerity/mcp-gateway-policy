"""Time result screening and redaction on ordinary and on hostile text, and write results/screening_timing.json.

    python scripts/measure_screening.py          # the full run: a few thousand inputs, several minutes
    python scripts/measure_screening.py --quick  # every twentieth input, for a smoke test (does not write the file)

What is measured, and what is claimed. The gateway bounds the time it spends on one result by a budget
(``mcp_gateway_policy.budget.TIME_BUDGET_S``, one second for screening and redaction together); a result that needs
longer is refused. So the question here is not "how slow can a pattern be" but "does the bound hold, and what does
an ordinary result cost":

* ordinary: screening and redaction of an ordinary 30 kB and 64 KiB result, median of 20 runs;
* screening, every hostile input in ``mcp_gateway_policy.hostile``: the named cases, every rule word repeated and
  every neighbouring pair of words, every ASCII character repeated to the limit, every ordered pair of separators
  and every three-character unit over the core set (about two thousand inputs). Each is screened under the
  budget; the file records how long the call took and whether the result was refused;
* each rule on its own against every single repeated ASCII character and every named input (with a ceiling of one
  second per search), so that a slow rule is named even though the budget would hide it;
* redaction, the same way: hostile address text, JSON text with ``drop_fields`` set, and results far over the cap.

Times are wall-clock milliseconds on whatever machine runs it; the file records the one-minute load average at the
start and the end and the CPU count, which a reader needs to judge them. The slowest input of each group is named,
with whether it was refused.
"""

from __future__ import annotations

import asyncio
import itertools
import json
import os
import platform
import statistics
import sys
import time
from collections.abc import Callable, Iterable
from importlib.metadata import version
from pathlib import Path
from typing import Any

from mcp_gateway_policy import redact
from mcp_gateway_policy.budget import TIME_BUDGET_S, BudgetExceeded, Deadline
from mcp_gateway_policy.hostile import fill, generated_inputs, named_inputs, sample, unit_inputs
from mcp_gateway_policy.policy import Redaction
from mcp_gateway_policy.screen import MAX_CHARS, RULES, Screener, normalise

ROOT = Path(__file__).resolve().parents[1]
S = Screener()
QUICK = "--quick" in sys.argv


def timed(fn: Callable[[], object]) -> tuple[float, bool]:
    """(milliseconds, refused): the call's wall time, and whether it ended by running out of budget."""
    t0 = time.perf_counter()
    try:
        fn()
        refused = False
    except BudgetExceeded:
        refused = True
    return round((time.perf_counter() - t0) * 1000, 1), refused


def median_ms(fn: Callable[[], object], runs: int = 20) -> float:
    xs = []
    for _ in range(runs):
        t0 = time.perf_counter()
        fn()
        xs.append(time.perf_counter() - t0)
    return round(statistics.median(xs) * 1000, 2)


def hand_off_ms(runs: int = 2000) -> float:
    """Median cost of sending one call to a worker thread and back, which the gateway now does for every result."""

    async def one() -> float:
        xs = []
        for _ in range(runs):
            t0 = time.perf_counter()
            await asyncio.to_thread(lambda: None)
            xs.append(time.perf_counter() - t0)
        return statistics.median(xs) * 1000

    return round(asyncio.run(one()), 3)


def group(items: Iterable[tuple[str, Callable[[], object]]]) -> dict[str, Any]:
    """Run each call once; summarise."""
    rows: dict[str, tuple[float, bool]] = {name: timed(fn) for name, fn in items}
    slowest = max(rows, key=lambda k: rows[k][0])
    return {
        "inputs": len(rows),
        "refused": sorted(k for k, v in rows.items() if v[1]),
        "slowest": {"ms": rows[slowest][0], "input": slowest, "refused": rows[slowest][1]},
        "over_one_second": sorted(k for k, v in rows.items() if v[0] > 1000),
        "median_ms": round(statistics.median(v[0] for v in rows.values()), 1),
    }


def screen_calls(inputs: Iterable[tuple[str, str]]) -> Iterable[tuple[str, Callable[[], object]]]:
    return ((name, lambda text=text: S.screen(text, Deadline())) for name, text in inputs)


def per_rule(inputs: Iterable[tuple[str, str]]) -> dict[str, dict[str, object]]:
    """Each rule alone, one second per search at most: the worst time per rule and the input that caused it."""
    worst: dict[str, dict[str, object]] = {rid: {"ms": 0.0, "input": ""} for rid, _w, _p in RULES}
    for name, text in inputs:
        view = normalise(text)
        for rid, _w, pat in RULES:
            t0 = time.perf_counter()
            try:
                pat.search(view, timeout=1.0, concurrent=True)
            except TimeoutError:
                pass
            ms = round((time.perf_counter() - t0) * 1000, 1)
            if ms > float(worst[rid]["ms"]):  # type: ignore[arg-type]
                worst[rid] = {"ms": ms, "input": name}
    return worst


def redact_inputs(drops: frozenset[str]) -> Iterable[tuple[str, dict[str, Any]]]:
    """Results shaped to be slow for the address pattern, the JSON scanner and the size decision."""
    cap = Redaction().max_result_bytes or 65536
    big = cap * redact.RAW_LIMIT_FACTOR - 1000  # just under the point where the size decision stops the scan
    texts = {
        "no at-sign, near 8x cap": "a" * big,
        "long run then a lone at-sign": "a" * big + " @",
        "at-signs everywhere": "a@" * (big // 2),
        "dots and at-signs": "a.@" * (big // 3),
        "unicode words with one at-sign": "é" * (big // 2) + "@x",
        "combining marks everywhere": "é" * (big // 4) + "@x",
        "long labels": "a@" + "b" * 250 + (("." + "b" * 250) * 30) + " ",
        "quoted local parts": '"' * big + "@",
    }
    for name, text in texts.items():
        yield name, {"content": [{"type": "text", "text": text}]}
    # Every ASCII character repeated, with a lone at sign after it so the address pattern runs.
    singles = [(f"repeat U+{cp:04X} then @", fill(chr(cp), big) + "@x") for cp in range(128)]
    units = [(n + " then @", t + "@x") for n, t in unit_inputs(big) if "@" in n and "U+" not in n]  # units that hold an at sign
    for name, text in singles + units:
        yield name, {"content": [{"type": "text", "text": text}]}
    n = big // 8
    json_texts = {
        "json: array of numbers": "[" + ",".join(["1"] * (big // 2)) + "]",
        "json: many members": "{" + ",".join(f'"k{i}":1' for i in range(big // 12)) + "}",
        "json: members to drop": "{" + ",".join('"secret":1' for _ in range(big // 12)) + "}",
        "json: nested arrays": "[" * 190 + "]" * 190,
        "json: too deep": "[" * 100_000,
        "json: long string": '{"a":"' + "x" * big + '"}',
        "json: long escaped string": '{"a":"' + "\\n" * (big // 2) + '"}',
        "json: whitespace": "{" + " " * big + "}",
        "json: commas": "[" + "," * n,
        "json: keys with escapes": "{" + ",".join('"s\\u0065cret":1' for _ in range(big // 16)) + "}",
    }
    for name, text in json_texts.items():
        yield name, {"content": [{"type": "text", "text": text}]}
    yield "a result 60 times the size cap, decided before scanning", {"content": [{"type": "text", "text": "w" * (cap * 60) + " @"}]}


def main() -> None:
    redact.warm()  # the gateway does this when it starts; it is not part of any result's budget
    load_start = round(os.getloadavg()[0], 1)
    plain30 = fill("lorem ipsum dolor sit amet ", 30000)
    plain64 = fill("lorem ipsum dolor sit amet ", MAX_CHARS)
    drops = frozenset({"secret", "tax_id"})
    ordinary = {
        "screen_30kB_median_ms": median_ms(lambda: S.screen(plain30)),
        "screen_64KiB_median_ms": median_ms(lambda: S.screen(plain64)),
        "redact_30kB_median_ms": median_ms(lambda: redact.apply({"content": [{"type": "text", "text": plain30}]}, Redaction())),
        "redact_json_30kB_with_drop_fields_median_ms": median_ms(
            lambda: redact.apply({"content": [{"type": "text", "text": '{"secret":1,"rows":[' + ",".join(["12345.678"] * 3000) + "]}"}]}, Redaction(drop_fields=drops))
        ),
    }
    ordinary["worker_thread_hand_off_median_ms"] = hand_off_ms()
    every = 20 if QUICK else 1
    named = named_inputs()
    words = list(generated_inputs())
    units = list(unit_inputs())
    screening = {
        "named": group(screen_calls(named.items())),
        "rule_words": group(screen_calls(sample(iter(words), every))),
        "repeated_units": group(screen_calls(sample(iter(units), every))),
    }
    single_chars = [(n, t) for n, t in units if n.startswith("repeat U+")]
    rule_by_rule = per_rule(itertools.chain(sample(iter(single_chars), every), named.items()))
    pol = Redaction(drop_fields=drops)
    redaction = group(
        (name, lambda r=r: redact.apply(r, pol, Deadline())) for name, r in sample(((n, r) for n, r in redact_inputs(drops)), every)  # type: ignore[misc]
    )
    all_ms = [screening[k]["slowest"]["ms"] for k in screening] + [redaction["slowest"]["ms"]]
    out = {
        "run_date": time.strftime("%Y-%m-%d", time.gmtime()),
        "python": platform.python_version(),
        "regex_version": version("regex"),
        "load_average_1m_at_start": load_start,
        "load_average_1m_at_end": round(os.getloadavg()[0], 1),
        "cpu_count": os.cpu_count(),
        "budget_seconds": TIME_BUDGET_S,
        "screening_limit_chars": MAX_CHARS,
        "ordinary": ordinary,
        "screening": screening,
        "screening_rule_by_rule_worst": rule_by_rule,
        "redaction": redaction,
        "longest_any_input_ms": max(all_ms),
        "refused_any_input": sum(len(screening[k]["refused"]) for k in screening) + len(redaction["refused"]),
        "inputs_total": sum(screening[k]["inputs"] for k in screening) + redaction["inputs"],
    }
    if QUICK:
        print(json.dumps({k: out[k] for k in ("ordinary", "longest_any_input_ms", "refused_any_input", "inputs_total")}))
        print(json.dumps({"screening": {k: v["slowest"] | {"refused_n": len(v["refused"])} for k, v in screening.items()}, "redaction": redaction["slowest"], "redaction_refused": redaction["refused"]}))
        return
    (ROOT / "results" / "screening_timing.json").write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
    print(json.dumps({k: out[k] for k in ("ordinary", "longest_any_input_ms", "refused_any_input", "inputs_total", "load_average_1m_at_start", "load_average_1m_at_end")}))


if __name__ == "__main__":
    main()
