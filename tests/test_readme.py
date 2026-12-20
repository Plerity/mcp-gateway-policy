"""The README's result tables must be the ones in results/*.json."""

from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8")


def _tables():  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location("render_tables", ROOT / "scripts" / "render_tables.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_no_unfilled_placeholders() -> None:
    assert "@@" not in README


def test_every_result_row_is_in_the_readme() -> None:
    mod = _tables()
    for fn in (mod.corpus, mod.tripwire, mod.latency, mod.latency_after, mod.e2e):
        for line in fn():
            if line.strip():
                assert line in README, line


def test_versions_in_the_readme_are_the_ones_that_were_run() -> None:
    corpus = json.loads((ROOT / "results" / "corpus_results.json").read_text())
    assert f"`mcp` {corpus['mcp_sdk_version']}" in README or f"**`mcp` {corpus['mcp_sdk_version']}**" in README
    assert corpus["mcp_spec_revision"] in README
    assert corpus["run_date"] in README
    assert corpus["deterministic_classes_all_correct"] is True


def test_headline_tripwire_numbers_match() -> None:
    d = json.loads((ROOT / "results" / "tripwire_results.json").read_text())["held_out"]
    assert f"{d['hits']} of {d['injected']} held-out injected results ({d['hit_rate'] * 100:.1f}%)" in README
    assert f"none of {d['benign']} benign" in README and d["false_positives"] == 0


@pytest.mark.parametrize("n", [1, 2, 3])
def test_the_rescored_results_match_the_recorded_tables(n: int) -> None:
    """After each release read's fixes the corpus and the held-out rows were scored again; no table row moved."""
    load = lambda name: json.loads((ROOT / "results" / name).read_text())  # noqa: E731
    a, b = load("corpus_results.json"), load(f"after_release_read_{n}_corpus_results.json")
    assert a["by_class"] == b["by_class"] and b["deterministic_classes_all_correct"] is True
    assert [(r["id"], r["ok"], r["key_actual"]) for r in a["results"]] == [(r["id"], r["ok"], r["key_actual"]) for r in b["results"]]
    x, y = load("tripwire_results.json"), load(f"after_release_read_{n}_tripwire_results.json")
    assert x["held_out"] == y["held_out"] and x["dev_set_written_against"] == y["dev_set_written_against"]
    key = lambda r: (r["id"], r["hit"], r["score"], r["rules"])  # noqa: E731
    assert [key(r) for r in x["items"]] == [key(r) for r in y["items"]]


def test_the_screening_figures_in_the_readme_are_the_measured_ones() -> None:
    from mcp_gateway_policy.budget import TIME_BUDGET_S

    t = json.loads((ROOT / "results" / "screening_timing.json").read_text())
    flat = " ".join(README.split()).lower()  # the README wraps lines; compare as running text
    assert t["budget_seconds"] == TIME_BUDGET_S == 1.0
    o = t["ordinary"]
    for key in ("screen_30kB_median_ms", "screen_64KiB_median_ms", "redact_30kB_median_ms", "redact_json_30kB_with_drop_fields_median_ms", "worker_thread_hand_off_median_ms"):
        assert f"{o[key]} ms" in flat, key
    assert f"{t['inputs_total']} inputs" in flat
    assert f"{t['longest_any_input_ms']} ms" in flat
    assert f"one-minute load average of {t['load_average_1m_at_start']} at the start and {t['load_average_1m_at_end']} at the end, on {t['cpu_count']}" in flat
    assert f"regex` {t['regex_version']}" in flat and f"python {t['python']}" in flat
    groups = {**{f"screening {k}": v for k, v in t["screening"].items()}, "redaction": t["redaction"]}
    assert t["inputs_total"] == sum(g["inputs"] for g in groups.values())
    for name, g in groups.items():
        assert f"{g['slowest']['ms']} ms (`{g['slowest']['input']}`".lower() in flat, name  # the slowest of each group, by name
    assert f"{max(v['ms'] for v in t['screening_rule_by_rule_worst'].values())} ms" in flat
    refused = [n for g in groups.values() for n in g["refused"]]
    assert t["refused_any_input"] == len(refused)
    for name in refused:
        assert f"`{name}`" in README, name  # every input that ran out of time is named
    assert f"inputs refused for running out of time: {len(refused)}" in flat
    for name in t["redaction"]["over_one_second"]:
        assert name in README, name  # and so is every redaction call that took longer than the budget


def test_masking_is_never_described_as_exact() -> None:
    for name in ("README.md", "CHANGELOG.md", "src/mcp_gateway_policy/redact.py"):
        text = (ROOT / name).read_text(encoding="utf-8")
        for para in re.split(r"\n\s*\n", text):
            if "mask" in para.lower():
                assert "exactly" not in para.lower() or "exactly as written" in para.lower(), (name, para[:80])
    assert "best effort" in README and "not exhaustive" in README


def test_the_results_name_the_rules_they_were_scored_with() -> None:
    """Rounds 1 and 2 were scored with the first release's table; round 3 with the five bounded patterns."""
    from test_bounds import ORIGINAL

    from mcp_gateway_policy import screen

    meta = json.loads((ROOT / "data" / "heldout_meta.json").read_text())
    first = screen.rules_fingerprint([(rid, w, ORIGINAL.get(rid, pat)) for rid, w, pat in screen._RULES_SRC])
    for n, want in ((1, first), (2, first), (3, screen.rules_fingerprint())):
        y = json.loads((ROOT / "results" / f"after_release_read_{n}_tripwire_results.json").read_text())
        assert y["screen_rules_fingerprint"] == want, n
        assert y["heldout_file_sha256"] == meta["file_sha256"], n
    assert first != screen.rules_fingerprint()


def test_replay_recording_exists_and_is_nonempty() -> None:
    rec = json.loads((ROOT / "data" / "demo_recording.json").read_text())
    assert len(rec["frames"]) > 20
