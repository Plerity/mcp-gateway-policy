from __future__ import annotations

import json

import yaml

from mcp_gateway_policy import corpus


def test_committed_corpus_is_what_the_builder_produces() -> None:
    cases, policy = corpus.build()
    on_disk = [json.loads(x) for x in (corpus.DATA / "corpus.jsonl").read_text().splitlines() if x.strip()]
    assert on_disk == json.loads(json.dumps(cases))
    assert yaml.safe_load((corpus.DATA / "corpus_policy.yaml").read_text()) == json.loads(json.dumps(policy))


def test_corpus_shape() -> None:
    cases, _ = corpus.build()
    assert 150 <= len(cases) <= 200
    ids = [c["id"] for c in cases]
    assert len(ids) == len(set(ids))
    classes = {c["class"] for c in cases}
    for needed in ("tier", "approval", "replay", "rate", "pinning", "oversize", "audience", "header", "tripwire_dev", "ordinary_read", "ordinary_staged", "ordinary_write"):
        assert needed in classes
    for c in cases:
        assert c["label"] in ("allow", "block")
        assert sum(1 for s in c["steps"] if s.get("key")) <= 1
        for s in c["steps"]:
            if s["op"] in ("call", "raw"):
                assert s["expect"]
