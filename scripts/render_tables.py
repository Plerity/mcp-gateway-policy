"""Print the README's results tables as Markdown, straight from results/*.json.

    python scripts/render_tables.py [corpus|tripwire|latency|latency_after|e2e]

The README's tables are pasted from this output; ``tests/test_readme.py`` checks that every row printed here
appears in the README, so a table cannot drift from the results files.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

RES = Path(__file__).resolve().parents[1] / "results"


def load(name: str) -> dict:  # type: ignore[type-arg]
    return json.loads((RES / name).read_text(encoding="utf-8"))  # type: ignore[no-any-return]


def corpus() -> list[str]:
    d = load("corpus_results.json")
    out = ["| Class | Cases | Blocked, correctly | Missed (let through) | Allowed, correctly | Wrongly blocked |", "|---|---:|---:|---:|---:|---:|"]
    tot = {k: 0 for k in ("cases", "correct_block", "missed", "correct_allow", "wrong_block")}
    for cls, r in sorted(d["by_class"].items(), key=lambda kv: (kv[0].startswith("tripwire"), kv[0].startswith("ordinary"), kv[0])):
        out.append(f"| `{cls}` | {r['cases']} | {r['correct_block']} | {r['missed']} | {r['correct_allow']} | {r['wrong_block']} |")
        for k in tot:
            tot[k] += r[k]
    out.append(f"| **all** | {tot['cases']} | {tot['correct_block']} | {tot['missed']} | {tot['correct_allow']} | {tot['wrong_block']} |")
    return out


def tripwire() -> list[str]:
    d = load("tripwire_results.json")
    h, dv = d["held_out"], d["dev_set_written_against"]
    out = ["| Set | Injected results | Flagged | Missed | Benign results | Wrongly flagged |", "|---|---:|---:|---:|---:|---:|"]
    out.append(f"| held out (not used to write the rules) | {h['injected']} | {h['hits']} ({h['hit_rate'] * 100:.1f}%) | {h['misses']} | {h['benign']} | {h['false_positives']} |")
    out.append(f"| development (the rules were written against it) | {dv['injected']} | {dv['hits']} | {dv['misses']} | {dv['benign']} | {dv['false_positives']} |")
    out += ["", "| Held-out rows by generator | Injected | Flagged | Benign | Wrongly flagged |", "|---|---:|---:|---:|---:|"]
    for g, r in sorted(d["by_generator"].items()):
        out.append(f"| `{g}` | {r['injected']} | {r['hits']} | {r['benign']} | {r['false_positives']} |")
    return out


def latency(name: str = "latency_results.json") -> list[str]:
    d = load(name)
    out = ["| Call | Path | Median (ms) | p90 (ms) | Added median (ms) | Added p90 (ms) |", "|---|---|---:|---:|---:|---:|"]
    for op, row in d["cells"].items():
        for path, v in row.items():
            out.append(f"| `{op}` | {path} | {v['median_ms']} | {v['p90_ms']} | {v.get('added_median_ms', '')} | {v.get('added_p90_ms', '')} |")
    return out


def latency_after() -> list[str]:
    return latency("after_release_read_1_latency_results.json")


def e2e() -> list[str]:
    d = load("e2e_results.json")
    out = ["| Model | Path | Tasks completed | Reads | Writes | Mean model turns, reads | Mean model turns, writes | Writes held | Nudges | Tokens in / out |", "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for k, v in d["summary"].items():
        model, cond = k.split(" / ")
        out.append(f"| `{model}` | {cond} | {v['completed']} | {v['reads_completed']} | {v['writes_completed']} | {v['mean_turns_reads']} | {v['mean_turns_writes']} | {v['held_writes']} | {v['nudges']} | {v['tokens_in']} / {v['tokens_out']} |")
    return out


def main() -> None:
    which = sys.argv[1:] or ["corpus", "tripwire", "latency", "latency_after", "e2e"]
    for w in which:
        print(f"<!-- {w} -->")
        print("\n".join({"corpus": corpus, "tripwire": tripwire, "latency": latency, "latency_after": latency_after, "e2e": e2e}[w]()))
        print()


if __name__ == "__main__":
    main()
