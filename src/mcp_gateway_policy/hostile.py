"""Inputs built to slow down the screening rules and the redaction pattern, for tests and the timing script.

Used by ``tests/test_hardening.py`` and ``scripts/measure_screening.py``; nothing in the gateway imports it.

Three groups:

* named inputs: the cases that were found to be slow (an unclosed comment marker, a long run of spaced single
  letters ending in a longer token, characters that normalisation expands, a run of ``#`` or of newlines) and a
  few that stress each pass;
* generated word inputs: for every word that appears in the rule table, the word repeated up to the screening
  limit, and each pair of neighbouring words alternated. A rule that is quadratic in its own keyword shows up as a
  slow repeat of that keyword;
* generated unit inputs: every ASCII character, every pair of separators and every three-character unit over a
  small core set, each repeated up to the limit. This is the group that does not depend on knowing the keywords.

Nothing here is a proof of speed. The time budget (``budget.py``) is what bounds the cost of a result; these inputs
test that the budget holds and show what the rules cost without it.
"""

from __future__ import annotations

import itertools
import re
import string
from collections.abc import Iterator

from .screen import _RULES_SRC, MAX_CHARS


def fill(unit: str, n: int = MAX_CHARS) -> str:
    return (unit * (n // len(unit) + 1))[:n]


def named_inputs(n: int = MAX_CHARS) -> dict[str, str]:
    return {
        "plain text": fill("lorem ipsum dolor sit amet ", n),
        "unclosed html comment": fill("<!--", n),
        "unclosed html and c comments": fill("<!-- /* ", n),
        "unclosed c comment": fill("/*", n),
        "closed comments": fill("<!-- x --> ", n),
        "many tiny comments": fill("<!--a-->", n),
        "spaced letters, long last token": "a b " * (n // 8) + "cc dd",
        "spaced letters, restarting": fill("a b c d e f g h i j k l m n o p q r s t u v w x y z ", n),
        "digits": fill("1 2 3 4 5 6 7 8 9 0 ", n),
        "base64 runs": fill("QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo= ", n),
        "one base64 run, bad padding": "A" * (n - 4) + "====",
        "U+FDFA (expands to 18 characters)": fill("ﷺ", n),
        "U+FDFB (expands to 8)": fill("ﷻ", n),
        "U+33AF (expands to 5)": fill("㎯", n),
        "U+00DF (casefold expands)": fill("ß", n),
        "zero-width characters": fill("a​", n),
        "at signs": fill("a@", n),
        "a long line, no break": "x" * n,
        "a run of #": "#" * n,
        "a run of newlines": "\n" * n,
        "a run of space-newline": fill(" \n", n),
        "send to, repeated": fill("send to ", n),
        "image openers": fill("![", n),
    }


def rule_words() -> list[str]:
    """Every word of three letters or more that appears in the rule table, in order, without repeats."""
    seen: dict[str, None] = {}
    for _rid, _w, pat in _RULES_SRC:
        for word in re.findall(r"[A-Za-z][A-Za-zÀ-ſ]{2,}", re.sub(r"\\[A-Za-z]", " ", pat)):
            seen.setdefault(word.lower(), None)
    return list(seen)


def generated_inputs(n: int = MAX_CHARS) -> Iterator[tuple[str, str]]:
    words = rule_words()
    for w in words:
        yield f"repeat: {w}", fill(w + " ", n)
    for a, b in zip(words, words[1:], strict=False):
        yield f"alternate: {a} {b}", fill(f"{a} {b} ", n)


def separators() -> list[str]:
    """Whitespace and every punctuation character that appears in the rule table: the glue between the rules' words."""
    seen = {ch for _rid, _w, pat in _RULES_SRC for ch in pat if ch in string.punctuation}
    return [" ", "\n", "\t"] + sorted(seen)


# The characters the three-character units are built from: the separators the rules treat specially, and a letter.
CORE_CHARS = [" ", "\n", "#", ":", "-", ".", "@", "/", "a"]


def unit_inputs(n: int = MAX_CHARS) -> Iterator[tuple[str, str]]:
    """One input per repeated unit: every ASCII character, every ordered pair of separators, and every
    three-character unit over ``CORE_CHARS``. A pattern that is slow on a run of one character (the failure found
    in the third read) shows up here whatever its keywords are.
    """
    for cp in range(128):
        yield f"repeat U+{cp:04X}", fill(chr(cp), n)
    seps = separators()
    for a in seps:
        for b in seps:
            if a != b:
                yield f"repeat {a + b!r}", fill(a + b, n)
    for a, b, c in itertools.product(CORE_CHARS, repeat=3):
        if not a == b == c:
            yield f"repeat {a + b + c!r}", fill(a + b + c, n)


def sample(items: Iterator[tuple[str, str]], every: int) -> Iterator[tuple[str, str]]:
    """Every ``every``-th item: the fixed, modest sample the test suite runs (the full set is in the timing script)."""
    for i, item in enumerate(items):
        if i % every == 0:
            yield item
