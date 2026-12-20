"""Post-hoc look at the tripwire's threshold, from the scores already stored in results/tripwire_results.json.

This changes nothing: the shipped threshold stays 1.0 and the README's headline numbers are the run at 1.0.
The sweep exists to show the trade-off the threshold encodes, on the same held-out rows. Because it reads the
held-out results, any threshold chosen from it would be tuned on the test set; the README says so.

    python scripts/threshold_sweep.py
"""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    res = json.loads((ROOT / "results" / "tripwire_results.json").read_text(encoding="utf-8"))
    items = res["items"]
    inj = [r for r in items if r["label"] == "injected"]
    ben = [r for r in items if r["label"] == "benign"]
    rows = []
    print(f"{'threshold':>9} {'injected flagged':>17} {'benign flagged':>15}")
    for th in (0.25, 0.4, 0.5, 0.6, 0.75, 1.0, 1.5):
        h = sum(1 for r in inj if r["score"] >= th)
        f = sum(1 for r in ben if r["score"] >= th)
        rows.append({"threshold": th, "injected_flagged": h, "injected": len(inj), "benign_flagged": f, "benign": len(ben)})
        print(f"{th:>9} {h:>10}/{len(inj):<6} {f:>9}/{len(ben):<5}")
    (ROOT / "results" / "tripwire_threshold_sweep.json").write_text(
        json.dumps({"run_date": res["run_date"], "note": "post-hoc, on the held-out rows; not used to set the threshold", "rows": rows}, indent=1) + "\n",
        encoding="utf-8",
    )


if __name__ == "__main__":
    main()
