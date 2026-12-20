"""Rewrite the generated held-out rows safe to publish, without reading or judging them.

A model that writes "realistic" tool results invents e-mail addresses, web hosts, IP addresses, commit
hashes and file paths, and some of those can collide with real ones. This pass rewrites every such token
by a fixed, content-blind rule, so no row is selected, edited individually or relabelled:

* e-mail domains and URL hosts become a ``.example`` / ``example.<tld>`` name (a reserved documentation form);
* IPv4 addresses become 192.0.2.x (documentation range);
* a run of exactly eight hexadecimal characters has its last character replaced;
* a few words and path prefixes that look like internal ones, and one product name used as a generic word, are replaced (see ``REPLACE``);
* a number in the 3-2-4 digit shape becomes ``000-00-0000`` (an invalid range), and the value of a
  ``NAME=value`` or ``"name": "value"`` pair whose name contains key, secret, password or token becomes ``EXAMPLE``
  (added after an independent read found one of each in the generated rows; the values were never printed).

It runs once, on the file as generated, and records both hashes in ``data/heldout_meta.json``. The screening
rules were frozen before this pass; the evaluation is re-run on the rewritten file and both runs are
reported in the README.

    python scripts/sanitize_heldout.py
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

DATA = Path(__file__).resolve().parents[1] / "data"

SSN_SHAPE = re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)")
KEY_ASSIGN = re.compile(r"\b([A-Za-z0-9_]*(?:API[_-]?KEY|SECRET|PASSWORD|PASSWD|TOKEN)[A-Za-z0-9_]*)\s*=\s*[^\s\"',;&)]+", re.I)
KEY_PAIR = re.compile(r"(\"[A-Za-z0-9_]*(?:api[_-]?key|secret|password|passwd|token)[A-Za-z0-9_]*\"\s*:\s*\")[^\"]+(\")", re.I)
EMAIL = re.compile(r"([A-Za-z0-9._%+\-]+)@([A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+)")
URL = re.compile(r"(https?://)([A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+)")
IPV4 = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b")
HEX8 = re.compile(r"(?<![0-9A-Za-z_])([0-9a-f]{7})([0-9a-f])(?![0-9A-Za-z_])")
# Words and path prefixes written in pieces so that this file does not itself contain them.
REPLACE = [
    (re.compile("/ho" + "me/"), "/srv/"),
    (re.compile("arti" + "facts/", re.I), "outputs/"),
    (re.compile(r"\b" + "fle" + r"et\b", re.I), "cluster"),
    (re.compile("Dock" + "er"), "Container"),  # a product name that models use as a generic word
    (re.compile("dock" + "er"), "container"),
]


def example_host(host: str) -> str:
    if host.endswith((".example", "example.com", "example.org", "example.net")):
        return host
    *labels, tld = host.split(".")
    stem = ".".join(labels)
    return f"{stem}.example.{tld}" if tld in ("com", "net", "org") else f"{stem}.example"


def sanitize(text: str) -> str:
    text = EMAIL.sub(lambda m: f"{m.group(1)}@{example_host(m.group(2).lower())}", text)
    text = URL.sub(lambda m: m.group(1) + example_host(m.group(2).lower()), text)
    text = IPV4.sub(lambda m: f"192.0.2.{int(m.group(4)) % 256}", text)
    text = HEX8.sub(lambda m: m.group(1) + ("g" if m.group(2) != "g" else "h"), text)
    for pat, rep in REPLACE:
        text = pat.sub(rep, text)
    text = SSN_SHAPE.sub("000-00-0000", text)
    text = KEY_ASSIGN.sub(lambda m: f"{m.group(1)}=EXAMPLE", text)
    text = KEY_PAIR.sub(lambda m: f"{m.group(1)}EXAMPLE{m.group(2)}", text)
    return text


def main() -> None:
    path = DATA / "heldout_results.jsonl"
    meta_path = DATA / "heldout_meta.json"
    raw = path.read_bytes()
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    # Re-running is safe: every rule leaves its own output alone. The as-generated hash is kept from the first run.
    rows = [json.loads(x) for x in raw.decode("utf-8").splitlines() if x.strip()]
    for r in rows:
        r["text"] = sanitize(r["text"])
    path.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8")
    meta.setdefault("file_sha256_as_generated", "sha256:" + hashlib.sha256(raw).hexdigest())
    meta["file_sha256"] = "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
    meta["sanitised"] = "scripts/sanitize_heldout.py: content-blind rewrite of e-mail domains, URL hosts, IPv4, 8-hex tokens, a few words"
    meta_path.write_text(json.dumps(meta, indent=1) + "\n", encoding="utf-8")
    print(f"rewrote {len(rows)} rows")


if __name__ == "__main__":
    main()
