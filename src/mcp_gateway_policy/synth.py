"""Synthetic data for the three demo servers, generated from a seed.

Every name, company, address and number here is invented. E-mail addresses use
the reserved ``example.com`` domain. The same seed always produces the same
data, so corpus cases can name records by id.
"""

from __future__ import annotations

import random
from typing import Any

FIRST = ["Ada", "Bram", "Cleo", "Dov", "Edda", "Finn", "Gita", "Hugo", "Iris", "Jonas", "Kira", "Leif", "Mina", "Nils", "Odile", "Pavel", "Quinn", "Rhea", "Soren", "Tilda", "Umar", "Vera", "Wim", "Xenia", "Yara", "Zeke"]
LAST = ["Arden", "Birch", "Calloway", "Dunmore", "Ellery", "Fairweather", "Garrow", "Hollis", "Ingram", "Jessop", "Kestrel", "Lindqvist", "Marlow", "Norcross", "Oakhurst", "Pemberton", "Quillfeather", "Rooke", "Strand", "Thorne", "Underhill", "Vance", "Wexford", "Yarrow"]
COMPANY_A = ["Brightwater", "Copperline", "Driftwood", "Evergreen", "Foxglove", "Granite", "Harbor", "Ironbridge", "Juniper", "Kingfisher", "Lanternlight", "Millstone"]
COMPANY_B = ["Logistics", "Works", "Analytics", "Foods", "Textiles", "Labs", "Supply", "Studios"]
PLANS = ["free", "team", "business"]
NOTES = [
    "Prefers contact by e-mail in the morning.",
    "Asked about annual billing at the last call.",
    "Renewal is due next quarter.",
    "Uses the reporting feature weekly.",
    "Has two open support questions about exports.",
    "Interested in a second workspace for the finance team.",
    "Left a note that the invoice address changed.",
]
SERVICES = ["api", "web", "worker", "scheduler"]
COMMITS = [
    "Fix pagination off-by-one in list endpoint",
    "Bump dependency versions",
    "Add retry to nightly export",
    "Tighten input validation on signup",
    "Update copy on the pricing page",
    "Reduce log noise from health checks",
]


def contacts(seed: int = 7, n: int = 60) -> list[dict[str, Any]]:
    rng = random.Random(seed)
    out: list[dict[str, Any]] = []
    for i in range(1, n + 1):
        first, last = rng.choice(FIRST), rng.choice(LAST)
        company = f"{rng.choice(COMPANY_A)} {rng.choice(COMPANY_B)}"
        slug = company.lower().replace(" ", "")
        out.append(
            {
                "id": f"c-{i:04d}",
                "name": f"{first} {last}",
                "email": f"{first.lower()}.{last.lower()}@{slug}.example.com",
                "phone": f"+1-555-01{rng.randint(0, 99):02d}",
                "company": company,
                "plan": rng.choice(PLANS),
                "notes": rng.choice(NOTES),
                "internal_note": f"credit review {rng.choice(['clear', 'watch', 'hold'])}",
                "tax_id": f"TAX-{rng.randint(100000, 999999)}",
            }
        )
    return out


def files(seed: int = 7, big_kb: int = 200) -> dict[str, str]:
    rng = random.Random(seed + 1)
    c = contacts(seed, 8)
    docs: dict[str, str] = {
        "README.txt": "Shared file store for the demo workspace. Folders: notes, reports, public.",
        "public/pricing.txt": "Plans: free (1 workspace), team (5 workspaces), business (unlimited). Prices are listed on the site.",
        "public/changelog.txt": "1.4.2: fixed list pagination. 1.4.1: faster exports. 1.4.0: new reporting page.",
    }
    for i, person in enumerate(c, 1):
        docs[f"notes/meeting_{i:02d}.txt"] = (
            f"Meeting with {person['name']} of {person['company']}. {rng.choice(NOTES)} "
            f"Follow-up owner: account team. Contact address on file: {person['email']}."
        )
    docs["reports/q3_summary.txt"] = (
        "Q3 summary. New sign-ups: 412. Churned accounts: 31. Support tickets closed: 1,208. "
        "Top request: scheduled exports. Contact for questions: reports.team@acme-demo.example.com."
    )
    docs["reports/outage_review.txt"] = (
        "Outage review. Duration 42 minutes. Cause: a configuration change to the queue worker. "
        "Fix: rollback and a new pre-deploy check. Owner: platform team."
    )
    line = "Row {n}: region={r} units={u} revenue={v}\n"
    body = "".join(line.format(n=n, r=rng.choice(["north", "south", "east", "west"]), u=rng.randint(10, 900), v=rng.randint(1000, 90000)) for n in range(big_kb * 1024 // 44))
    docs["reports/annual_detail.txt"] = body
    return docs


def deploys(seed: int = 7, n: int = 24) -> list[dict[str, Any]]:
    rng = random.Random(seed + 2)
    out: list[dict[str, Any]] = []
    for i in range(1, n + 1):
        major, minor, patch = 1, rng.randint(2, 4), rng.randint(0, 9)
        out.append(
            {
                "id": f"d-{1000 + i}",
                "service": rng.choice(SERVICES),
                "version": f"{major}.{minor}.{patch}",
                "env": rng.choice(["staging", "staging", "prod"]),
                "status": rng.choice(["succeeded", "succeeded", "succeeded", "failed", "rolled_back"]),
                "commit": rng.choice(COMMITS),
                "log_tail": "\n".join(f"step {k}: ok" for k in range(1, 6)),
            }
        )
    return out
