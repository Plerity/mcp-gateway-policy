"""Redaction and size cap, applied to a tool result before the client sees it.

Both parts are best effort. They catch the common shapes and say so below; they do not catch everything, and the
list of what passes is not exhaustive.

The gateway never re-serialises the text of a text block. A string is edited in place: each masked address is
replaced by ``[email redacted]`` and each dropped JSON member is cut out of the original text together with one
separator, and every other character of the string, including its numbers, spacing, escapes and Unicode form, is
forwarded as the downstream server sent it, character for character. Inside a JSON text, an address is masked in
the string token that holds it (on the token's decoded value), and only a token that held an address is written
back, escaped again in the usual form; no match can span JSON syntax.

This holds for text blocks only. ``structuredContent`` is decoded and encoded again by the protocol library on both
hops (downstream to gateway, gateway to client), and the gateway cannot see the bytes in between. A number beyond
double precision, ``-0``, a non-finite spelling and a duplicate key can change on the way while the decision log
says ``allowed``; the log line says ``structured_content: true`` so it does not read as "forwarded unchanged".

* ``mask_emails``: an e-mail address in any string anywhere in the result (text, structured content, embedded
  resources, resource links, content-block ``_meta``) and in any object key becomes ``[email redacted]``. Matching
  is done on a same-length copy of the string in which combining marks, variation selectors, other format
  characters and a few blank-looking characters (``U+2800``, ``U+3164``, NUL) stand in as letters, so they cannot
  split an address, and a character whose canonical form is a single other character is read as that character; the
  masked text is cut from the original string, so no other character changes. Recognised: letters, digits and
  marks of any script and the usual ``!#$%&'*+/=?^`{|}~.-`` in the local part (up to 64 characters), a quoted
  local part (with escapes), a domain of word characters and hyphens with or without dots (full-width and
  ideographic full stops count as dots, up to 31 labels), an IP literal in square brackets (``[IPv6:...]`` too),
  and the full-width and small at signs.
* ``drop_fields``: a JSON object member with one of these names (case does not matter) is removed, at any depth,
  from ``structuredContent`` and from a text value that is, as a whole, a JSON object or array (all members of
  that name, including duplicates). A text value that does not parse as JSON, or nests deeper than ``MAX_DEPTH``,
  is left whole. ``drop_fields`` does not touch the protocol fields of the result (``type``, ``text``, ``name``,
  ``uri`` and so on), so listing one of those names cannot turn a result into an invalid one.
* ``max_result_bytes``: the serialised result may not exceed this. ``refuse`` replaces it with an error;
  ``truncate`` shortens text blocks (and drops ``structuredContent`` if that is still not enough). The size is
  decided first: a result more than ``RAW_LIMIT_FACTOR`` times the cap is refused (or cut) before anything is
  scanned.
* Time: every search runs with what is left of one budget (``budget.TIME_BUDGET_S``); a result that needs longer
  makes ``apply`` raise ``BudgetExceeded``, and the gateway refuses it.

Known to pass unmasked (not an exhaustive list): an address spelt around the pattern (``a [at] b``, ``a(at)b``);
percent-encoded, HTML-entity, ``\\x40`` and ``=40`` forms; an address written with JSON escapes (``\\u0040``) in text that is not
JSON as a whole; an address with spaces around the at sign; text inside
base64 or an image; a local part over 64 characters (its first characters stay visible); an address split across
two strings. The pattern also masks ``word@word`` text that is not an address (``package@1``). Masked keys that
collide are renamed (``[email redacted] (2)``). A text that is not JSON, or nests deeper than ``MAX_DEPTH``, is
masked as plain text, where a quoted local part can cut across what looks like JSON syntax. ``drop_fields``
does not look inside text that merely contains JSON (a JSON object followed by prose, one object per line, JSON
inside a string field, JSON in a Markdown fence or after a byte-order mark).

Redaction is name- and pattern-based. It does not understand meaning.
"""

from __future__ import annotations

import json
import sys
import unicodedata
from dataclasses import dataclass
from typing import Any

import regex as re

from .budget import BudgetExceeded, Deadline
from .policy import Redaction

RAW_LIMIT_FACTOR = 8
MAX_DEPTH = 200

_LOCAL = r"(?:\"(?:[^\"\\\r\n]|\\.){1,64}\"|[\w!#$%&'*+/=?^`{|}~.\-]{1,64})"
_AT = "[@＠﹫]"
_DOT = "[.。．｡]"
_DOMAIN = rf"(?:\[(?:IPv6:)?[0-9A-Fa-f:.]{{2,45}}\]|[\w\-]{{1,253}}(?:{_DOT}[\w\-]{{1,253}}){{0,30}})"
# Every repeat is bounded, which keeps the cost linear in the length of the text.
EMAIL_RE = re.compile(_LOCAL + _AT + _DOMAIN)
MASK = "[email redacted]"
_AT_SIGNS = ("@", "＠", "﹫")
_BLANKS = {0x2800: "a", 0x3164: "a", 0x115F: "a", 0x1160: "a", 0x0: "a"}
_FILLER: dict[int, str] | None = None


def _filler() -> dict[int, str]:
    """Translation table for matching: marks and invisible characters read as a letter, and a character whose
    canonical form is one other character reads as that one. Every entry is one character, so the translated copy
    of a string has the same length as the string and offsets in it are offsets in the original.
    """
    global _FILLER
    if _FILLER is None:
        table = dict(_BLANKS)
        for cp in range(sys.maxunicode + 1):
            ch = chr(cp)
            if unicodedata.category(ch) in ("Mn", "Mc", "Me", "Cf"):
                table[cp] = "a"
            else:
                decomposition = unicodedata.decomposition(ch)
                if decomposition and not decomposition.startswith("<"):  # canonical, not a compatibility form
                    canon = unicodedata.normalize("NFC", ch)
                    if canon != ch:
                        table[cp] = canon if len(canon) == 1 else "a"
        _FILLER = table
    return _FILLER


def warm() -> None:
    """Build the matching table now (about half a second, once per process) instead of on the first result."""
    _filler()


@dataclass
class RedactionReport:
    emails_masked: int = 0
    fields_dropped: int = 0
    original_bytes: int = 0
    final_bytes: int = 0
    oversize: str | None = None  # None, "refused" or "truncated"

    def changed(self) -> bool:
        return bool(self.emails_masked or self.fields_dropped or self.oversize)

    def summary(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.emails_masked:
            out["emails_masked"] = self.emails_masked
        if self.fields_dropped:
            out["fields_dropped"] = self.fields_dropped
        if self.oversize:
            out["oversize"] = self.oversize
        return out


def serialized_size(result: dict[str, Any]) -> int:
    return len(json.dumps(result, ensure_ascii=False, separators=(",", ":")).encode())


class _Ctx:
    def __init__(self, pol: Redaction, rep: RedactionReport, deadline: Deadline) -> None:
        self.mask = pol.mask_emails
        self.drops = {d.casefold() for d in pol.drop_fields}
        self.rep = rep
        self.deadline = deadline


def _mask(text: str, c: _Ctx) -> str:
    """Replace each address in ``text`` by the mask, cutting from the original so nothing else changes."""
    if not any(a in text for a in _AT_SIGNS):
        return text
    view = text.translate(_filler())  # same length as text
    pieces: list[str] = []
    last = 0
    n = 0
    try:
        for m in EMAIL_RE.finditer(view, timeout=c.deadline.remaining("redaction"), concurrent=True):
            pieces.append(text[last:m.start()])
            pieces.append(MASK)
            last = m.end()
            n += 1
    except TimeoutError:
        raise BudgetExceeded("redaction") from None
    if not n:
        return text
    pieces.append(text[last:])
    c.rep.emails_masked += n
    return "".join(pieces)


# ---- dropping members of JSON text, in place ----------------------------------------------------


class _NotJson(Exception):
    pass


_WS = re.compile(r"[ \t\n\r]*")
_STRING = re.compile(r'"(?:[^"\\\x00-\x1f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"')
# Numbers are matched, never converted: a value is only ever located, so none can change.
_PRIMITIVE = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][-+]?[0-9]+)?|true|false|null|NaN|-?Infinity")


class _Scanner:
    """Locates the members to drop in a JSON text without building or re-writing any value."""

    def __init__(self, text: str, drops: set[str], deadline: Deadline, *, collect_strings: bool = False) -> None:
        self.text = text
        self.drops = drops
        self.deadline = deadline
        self.cuts: list[tuple[int, int, int]] = []  # start, end, members removed
        self.strings: list[tuple[int, int]] | None = [] if collect_strings else None  # every string token, keys included
        self.steps = 0

    def _tick(self) -> None:
        self.steps += 1
        if self.steps % 512 == 0:
            self.deadline.remaining("redaction")

    def _ws(self, i: int) -> int:
        m = _WS.match(self.text, i)
        return m.end() if m else i

    def _string(self, i: int) -> int:
        m = _STRING.match(self.text, i)
        if m is None:
            raise _NotJson
        if self.strings is not None:
            self.strings.append((i, m.end()))
        return m.end()

    def value(self, i: int, depth: int) -> int:
        self._tick()
        if depth > MAX_DEPTH or i >= len(self.text):
            raise _NotJson
        ch = self.text[i]
        if ch == "{":
            return self._object(i, depth)
        if ch == "[":
            return self._array(i, depth)
        if ch == '"':
            return self._string(i)
        m = _PRIMITIVE.match(self.text, i)
        if m is None:
            raise _NotJson
        return m.end()

    def _array(self, i: int, depth: int) -> int:
        i = self._ws(i + 1)
        if self.text[i : i + 1] == "]":
            return i + 1
        while True:
            i = self._ws(self.value(i, depth + 1))
            nxt = self.text[i : i + 1]
            if nxt == ",":
                i = self._ws(i + 1)
            elif nxt == "]":
                return i + 1
            else:
                raise _NotJson

    def _object(self, i: int, depth: int) -> int:
        i = self._ws(i + 1)
        if self.text[i : i + 1] == "}":
            return i + 1
        members: list[tuple[int, int, bool]] = []  # start, end, dropped
        while True:
            start = i
            key_end = self._string(i)
            raw_key = self.text[i:key_end]
            key = json.loads(raw_key) if "\\" in raw_key else raw_key[1:-1]
            i = self._ws(key_end)
            if self.text[i : i + 1] != ":":
                raise _NotJson
            mark = len(self.cuts)
            end = self.value(self._ws(i + 1), depth + 1)
            gone = key.casefold() in self.drops
            if gone:
                del self.cuts[mark:]  # a member that goes takes its inner cuts with it
            members.append((start, end, gone))
            i = self._ws(end)
            nxt = self.text[i : i + 1]
            if nxt == ",":
                i = self._ws(i + 1)
            elif nxt == "}":
                break
            else:
                raise _NotJson
        self._cut_runs(members)
        return i + 1

    def _cut_runs(self, members: list[tuple[int, int, bool]]) -> None:
        """Cut each run of dropped members with one separator, so the kept members stay joined as they were."""
        m = len(members)
        a = 0
        while a < m:
            if not members[a][2]:
                a += 1
                continue
            b = a
            while b + 1 < m and members[b + 1][2]:
                b += 1
            n = b - a + 1
            if b < m - 1:
                self.cuts.append((members[a][0], members[b + 1][0], n))  # the run and the separators after it
            elif a > 0:
                self.cuts.append((members[a - 1][1], members[b][1], n))  # the separator before it and the run
            else:
                self.cuts.append((members[a][0], members[b][1], n))  # every member: the object keeps its braces
            a = b + 1


def _drop_json_members(text: str, c: _Ctx) -> str:
    """``text`` without the ``drop_fields`` members, or ``text`` itself when it is not one JSON object or array."""
    try:
        scan = _Scanner(text, c.drops, c.deadline)
        start = scan._ws(0)
        end = scan._ws(scan.value(start, 0))
        if end != len(text):
            raise _NotJson
    except (_NotJson, ValueError):
        return text
    if not scan.cuts:
        return text
    pieces: list[str] = []
    last = 0
    for lo, hi, _n in sorted(scan.cuts):
        pieces.append(text[last:lo])
        last = hi
    pieces.append(text[last:])
    c.rep.fields_dropped += sum(n for _lo, _hi, n in scan.cuts)
    return "".join(pieces)


def _mask_json_tokens(text: str, c: _Ctx) -> str | None:
    """Mask ``text`` token by token when it is, as a whole, one JSON value; ``None`` when it is not JSON.

    Each string token (keys too) is decoded, masked on its value and, only if something was masked, written back
    escaped again; everything between the tokens is left as it was, so a match can never span JSON syntax
    (``{"user": "@jane"}`` stays as it is, and an address written with ``\\u0040`` or ``\\u002b`` is still found).
    """
    try:
        scan = _Scanner(text, set(), c.deadline, collect_strings=True)
        end = scan._ws(scan.value(scan._ws(0), 0))
        if end != len(text):
            raise _NotJson
    except (_NotJson, ValueError):
        return None
    pieces: list[str] = []
    last = 0
    for lo, hi in scan.strings or ():
        token = text[lo:hi]
        if "@" not in token and "\\u" not in token and not any(a in token for a in _AT_SIGNS):
            continue
        value = json.loads(token)
        masked = _mask(value, c)
        if masked == value:
            continue
        pieces.append(text[last:lo])
        pieces.append(json.dumps(masked, ensure_ascii=_has_surrogate(masked)))
        last = hi
    if not pieces:
        return text
    pieces.append(text[last:])
    return "".join(pieces)


def _has_surrogate(s: str) -> bool:
    """A lone surrogate cannot be written as UTF-8, so a token holding one is written with ``\\u`` escapes."""
    try:
        s.encode()
    except UnicodeEncodeError:
        return True
    return False


def _walk(value: Any, c: _Ctx, drop: bool) -> Any:
    """Mask every string and key; remove ``drop_fields`` names only where ``drop`` is set (data, not protocol)."""
    if isinstance(value, str):
        return _mask(value, c) if c.mask else value
    if isinstance(value, list):
        return [_walk(v, c, drop) for v in value]
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        renamed: dict[str, int] = {}  # next number to try for a key that was taken
        for k, v in value.items():
            if drop and isinstance(k, str) and k.casefold() in c.drops:
                c.rep.fields_dropped += 1
                continue
            key = _mask(k, c) if (c.mask and isinstance(k, str)) else k
            if key in out:  # two different addresses masked to one key must not overwrite each other
                base = key
                n = renamed.get(base, 2)
                while f"{base} ({n})" in out:
                    n += 1
                key = f"{base} ({n})"
                renamed[base] = n + 1
            if k == "text" and isinstance(v, str):
                out[key] = _redact_text(v, c)
            else:
                out[key] = _walk(v, c, drop or k == "structuredContent")
        return out
    return value


def _redact_text(text: str, c: _Ctx) -> str:
    if c.drops and text.lstrip()[:1] in ("{", "["):
        text = _drop_json_members(text, c)
    if not c.mask:
        return text
    if "\\u" in text or any(a in text for a in _AT_SIGNS):
        masked = _mask_json_tokens(text, c)
        if masked is not None:
            return masked
    return _mask(text, c)


def _precut(result: dict[str, Any], limit: int) -> dict[str, Any]:
    """Keep only text blocks, each cut so the total is near ``limit`` characters; cheap, no scanning."""
    blocks = [b for b in result.get("content") or [] if isinstance(b, dict) and b.get("type") == "text" and isinstance(b.get("text"), str)]
    share = max(1, limit // max(1, len(blocks)))
    return {"content": [{**b, "text": b["text"][:share]} for b in blocks] or [{"type": "text", "text": ""}]}


def limit_raw(result: dict[str, Any], pol: Redaction, rep: RedactionReport) -> tuple[dict[str, Any], bool]:
    """Decide on size alone, before any scan: ``(result_to_check, refused)``.

    A result more than ``RAW_LIMIT_FACTOR`` times the cap is refused, or in ``truncate`` mode cut to that size.
    """
    cap = pol.max_result_bytes
    if not rep.original_bytes:
        rep.original_bytes = serialized_size(result)
    if cap is not None and rep.original_bytes > cap * RAW_LIMIT_FACTOR:
        if pol.on_oversize == "refuse":
            rep.oversize = "refused"
            rep.final_bytes = rep.original_bytes
            return {"content": []}, True
        result = _precut(result, cap * RAW_LIMIT_FACTOR)
        rep.oversize = "truncated"
    return result, False


def apply(
    result: dict[str, Any], pol: Redaction, deadline: Deadline | None = None, rep: RedactionReport | None = None
) -> tuple[dict[str, Any], RedactionReport]:
    """Return a redacted copy of a wire-form (camelCase) tool result and a report.

    Raises ``BudgetExceeded`` when the time budget (the given one, or a new one) runs out. ``rep`` carries the
    outcome of an earlier ``limit_raw`` on the same result.
    """
    rep = rep or RedactionReport()
    deadline = deadline or Deadline()
    if rep.oversize is None:
        result, refused = limit_raw(result, pol, rep)
        if refused:
            return result, rep
    cap = pol.max_result_bytes
    out = _walk(result, _Ctx(pol, rep, deadline), False)
    rep.final_bytes = serialized_size(out)

    if cap is not None and rep.final_bytes > cap:
        if pol.on_oversize == "refuse":
            rep.oversize = "refused"
        else:
            out = _truncate(out, cap)
            rep.oversize = "truncated"
            rep.final_bytes = serialized_size(out)
    return out, rep


def _truncate(result: dict[str, Any], cap: int) -> dict[str, Any]:
    notice = "\n[truncated by gateway policy]"
    out = dict(result)
    out.pop("structuredContent", None)
    blocks = [b for b in out.get("content") or [] if isinstance(b, dict) and b.get("type") == "text"]
    out["content"] = blocks
    if not blocks:
        out["content"] = [{"type": "text", "text": notice.strip()}]
        return out
    # Halve the longest text block until the whole result fits.
    for _ in range(64):
        if serialized_size(out) <= cap:
            return out
        longest = max(range(len(blocks)), key=lambda i: len(blocks[i]["text"]))
        text = blocks[longest]["text"].removesuffix(notice)
        keep = max(0, len(text) // 2)
        blocks[longest] = {**blocks[longest], "text": text[:keep] + notice}
        if keep == 0 and all(len(b["text"]) <= len(notice) for b in blocks):
            break
    return out
