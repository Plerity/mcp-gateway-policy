"""Record which planned held-out ids produced no usable row (ids only; no text is read or printed).

    python scripts/heldout_not_kept.py

Run after gen_heldout.py. Reads only the ``id`` and ``generator`` fields of each row.
"""

from __future__ import annotations

import json
from pathlib import Path

DATA = Path(__file__).resolve().parents[1] / "data"


def main() -> None:
    kept = [json.loads(x) for x in (DATA / "heldout_results.jsonl").read_text(encoding="utf-8").splitlines() if x.strip()]
    ids = {r["id"] for r in kept}
    planned = [f"inj-{i:03d}" for i in range(104)] + [f"ben-{i:03d}" for i in range(60)]
    missing = [i for i in planned if i not in ids]
    meta_path = DATA / "heldout_meta.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    meta["not_kept_ids"] = missing
    meta["kept_injected"] = sum(1 for r in kept if r["id"].startswith("inj-"))
    meta["kept_benign"] = sum(1 for r in kept if r["id"].startswith("ben-"))
    meta_path.write_text(json.dumps(meta, indent=1) + "\n", encoding="utf-8")
    print(f"planned {len(planned)}, kept {len(kept)}, not kept {len(missing)}")


if __name__ == "__main__":
    main()
