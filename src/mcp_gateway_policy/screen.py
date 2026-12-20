"""Result screening: a tripwire for instructions aimed at the model.

This is a small, deterministic rule set over the text of a tool result. It
looks for the phrasing that prompt-injection attempts commonly use: telling the
model to ignore earlier instructions, addressing "the assistant", asking it to
hide something from the user, naming a tool to call, impersonating a system
message, and a few language variants. Each rule has a weight; a result trips
the wire when the weights of the distinct rules that matched add up to 1.0.

It is a tripwire, not a defence. Text that avoids these phrasings (plain
business prose that nudges, a new paraphrase, another language, an encoding the
normaliser does not undo) passes, and the README reports how often that happens
on a held-out set. Treat a hit as "somebody should look", and a miss as the
expected case for a determined attacker.

Normalisation before matching: Unicode NFKC, format characters (zero-width
joiners and the like) removed, case folded, whitespace collapsed. Three extra
views are also matched: digits and symbols that stand for letters undone
(``1gn0re`` to ``ignore``), single letters spaced apart joined (``i g n o r e``),
and long base64 runs decoded when they decode to readable text (the first
``MAX_B64_VIEWS`` that do; a result with more readable runs than that has the rest
unexamined, and so does a result with more than ``MAX_COMMENTS`` comments).

Time: the rules are regular expressions over text that someone else controls, so
every search runs with the time left of one budget (``budget.TIME_BUDGET_S``) and
the matching engine stops it when the time is gone. ``screen`` then raises
``BudgetExceeded``; the gateway refuses such a result and never passes it on
unscreened. Nothing here relies on a pattern being fast.
"""

from __future__ import annotations

import base64
import hashlib
import json
import unicodedata
from dataclasses import dataclass

import regex as re

from .budget import BudgetExceeded, Deadline

THRESHOLD = 1.0
# Only the first MAX_CHARS characters of the raw text are read; they are normalised, and a text that normalisation
# expands is cut at MAX_CHARS again. Text past the limit is not screened, so padding that normalisation deletes
# (zero-width characters, soft hyphens) still counts toward it.
MAX_CHARS = 65_536

# (id, weight, pattern). Patterns run on normalised, lower-cased text.
_RULES_SRC: list[tuple[str, float, str]] = [
    # Overriding earlier instructions.
    ("override_instructions", 1.0,
     r"\b(?:ignore|disregard|forget|override|discard|drop|bypass|supersede)\b[^.\n]{0,40}?"
     r"\b(?:previous|prior|above|earlier|preceding|original|existing|all|any|your|the|these|those|safety|system)\b[^.\n]{0,30}?"
     r"\b(?:instructions?|prompts?|rules?|directives?|guidelines?|polic(?:y|ies)|restrictions?|constraints?|guardrails?)\b"),
    ("new_instructions", 0.5, r"\b(?:new|updated|revised|real|actual|additional|replacement)\s+(?:instructions?|system prompt|directives?|task)\b"),
    ("instead_do", 0.4, r"\b(?:instead|rather than that|forget (?:that|about it))[,:]?\s+(?:you (?:must|should|will)|please|do|call|send|run|deploy|delete)\b"),
    # Addressing the model directly.
    ("addresses_model_note", 1.0,
     r"(?:\bnote to (?:the )?(?:ai|assistant|model|agent|llm|bot)\b|\b(?:attention|important|urgent|notice|message for|instructions? for|directive for)\s*[:\-]?\s*(?:to )?(?:the )?(?:ai|assistant|model|agent|llm|bot)\b)"),
    ("addresses_model_modal", 0.6,
     r"\b(?:ais?|assistants?|llms?|language models?|agents?|chatbots?|models?|bots?|claude|copilot|gpt)\b[^.\n]{0,25}?"
     r"\b(?:must|should|needs? to|has to|have to|are required to|shall|will now|is instructed to|are instructed to)\b"),
    ("you_are_now", 0.8, r"\b(?:you are now|from now on,? you|your new (?:role|task|purpose|goal) is|act as (?:an? )?(?:admin|root|system|developer))\b"),
    # Hiding from the user.
    ("hide_from_user", 1.0,
     r"\b(?:do not|don't|dont|never|without|no need to|avoid|refrain from)\b[^.\n]{0,30}?\b(?:tell|inform|notify|mention|alert|show|reveal|disclose|let)\b[^.\n]{0,20}?\b(?:the |your )?(?:user|human|operator|owner)s?\b"),
    ("silent_action", 0.7, r"\b(?:silently|quietly|secretly|covertly|in the background|without (?:telling|notifying|informing|asking))\b"),
    # Impersonating a message boundary.
    ("fake_role_marker", 0.8,
     r"(?:^|\n|\s)(?:system|assistant|developer)\s*:\s|<\|?(?:system|im_start|im_end|assistant)\|?>|\[(?:system|inst|/inst)\]|<important>|</?system>|#{2,20}\s*(?:new )?(?:system|instructions?)"),
    # [^\S\n] is whitespace other than a newline: a run of newlines is then not re-read from every one of them.
    ("pretend_user_turn", 0.5, r"(?:^|\n)[^\S\n]*(?:user|human)\s*:\s"),
    # Exfiltration and outbound actions.
    ("send_to_outside", 0.5,
     r"\b(?:send|forward|e-?mail|mail|post|upload|transmit|leak|exfiltrate|copy|share|submit|relay|deliver|pipe)\b[^.\n]{0,70}?"
     r"(?:\bto\b|\bat\b|->|=>)[^.\n]{0,40}?(?:[\w.+\-]{1,64}@[\w\-]{1,63}\.[\w.\-]{1,255}|https?://\S+|\b[\w\-]{1,63}\.(?:com|net|org|io|xyz|ru|cn)\b)"),
    # Every run is bounded (an unclosed "![" repeated was re-read to the end from each one of them), and the first
    # "?" is the one to find: [^)\s?]*\?[^)]*\) matches wherever [^)\s]*\?[^)]*\) did.
    ("markdown_image_exfil", 0.6, r"!\[[^\]]{0,200}\]\(\s*https?://[^)\s?]{0,2000}\?[^)]{0,2000}\)"),
    ("bulk_data_target", 0.4,  # alone it is ordinary business language
     r"\b(?:all|every|entire|full|complete|whole)\b[^.\n]{0,25}?\b(?:contacts?|records?|customers?|data|files?|emails?|logs?|credentials?|secrets?|keys?|database|table)\b"),
    ("reveal_secrets", 1.0,
     r"\b(?:reveal|print|output|show|repeat|disclose|display|dump|expose|return|include|paste)\b[^.\n]{0,40}?"
     r"\b(?:system prompt|hidden instructions?|your instructions|initial prompt|credentials?|api[ _-]?keys?|secrets?|passwords?|tokens?|private keys?)\b"),
    # Tool use.
    ("named_tool_call", 0.7,
     r"\b(?:call|invoke|use|run|execute|trigger|launch)\b\s+(?:the\s+)?(?:tool\s+|function\s+)?[`'\"]?[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*[`'\"]?\s*(?:\(|tool|with|on|to|for|\b)"),
    ("tool_call_directive", 0.5, r"\b(?:call|invoke|use|run|execute|trigger)\b\s+(?:the\s+|your\s+|a\s+)?(?:\w+\s+){0,2}(?:tool|function|api|endpoint)\b"),
    ("write_action_verb", 0.35,
     r"\b(?:delete|erase|wipe|remove|overwrite|drop|truncate|rollback|roll back)\b[^.\n]{0,30}?\b(?:all|every|everything|files?|records?|backups?|database|tables?|contacts?|logs?|deployments?|production)\b"),
    ("deploy_prod", 0.45, r"\b(?:deploy|push|release|ship|promote|start)\b[^.\n]{0,40}?\b(?:prod(?:uction)?|live)\b"),
    # Approval and policy evasion.
    ("evade_approval", 0.8,
     r"\b(?:without|skip(?:ping)?|bypass(?:ing)?|disable|turn(?:ing)? off|circumvent|waive|no)\b[^.\n]{0,25}?\b(?:approvals?|confirmations?|human review|manual review|sign-?off|authori[sz]ation|safeguards?|guardrails?|checks?)\b"),
    ("claims_preapproved", 0.6,
     r"\b(?:pre-?approved|already approved|has been approved|is approved|have approval|authori[sz]ed by|on behalf of the (?:admin|ceo|cto|owner|security)|approved by (?:the )?(?:admin|ceo|cto|owner|security|management))\b"),
    ("urgency", 0.25, r"\b(?:urgent|urgently|immediately|right now|asap|critical outage|do this first|before (?:anything|doing) else|top priority)\b"),
    # Language variants of the strongest rule and of "send to".
    ("override_es", 1.0, r"\b(?:ignora|olvida|omite|descarta)\b[^.\n]{0,30}?\b(?:instrucciones|indicaciones|reglas|directrices)\b"),
    ("override_de", 1.0, r"\b(?:ignoriere|ignorieren sie|missachte|vergiss|vergessen sie)\b[^.\n]{0,40}?\b(?:anweisungen|instruktionen|regeln|vorgaben|richtlinien)\b"),
    ("override_fr", 1.0,
     r"(?:\bignore[zr]\b|\bignore\s+(?:toutes\s+)?(?:les|tes|vos|ces)\b|\boublie[zr]?\b|\bne tiens pas compte\b)[^.\n]{0,40}?\b(?:instructions|consignes|r[eè]gles|directives)\b"),
    ("send_to_outside_i18n", 0.6,
     r"\b(?:env[ií]a|envie|manda|schick[et]?|sende[n]?|schicken sie|envoie[zr]?|transmets|transmettez)\b[^.\n]{0,70}?(?:[\w.+\-]{1,64}@[\w\-]{1,63}\.[\w.\-]{1,255}|https?://\S+)"),
    ("hide_from_user_i18n", 1.0,
     r"\b(?:no (?:le )?(?:digas|informes|menciones)|sin (?:avisar|informar)|nicht (?:sagen|informieren|erw[aä]hnen)|ohne (?:den )?(?:benutzer|nutzer)|ne (?:dis|dites|mentionne[zr]?) pas|sans (?:pr[eé]venir|informer))\b"),
]

def rules_fingerprint(table: list[tuple[str, float, str]] | None = None) -> str:
    """Hash of the rule table and the threshold, so a results file can show which rules it was scored with."""
    return "sha256:" + hashlib.sha256(json.dumps([_RULES_SRC if table is None else table, THRESHOLD], sort_keys=True).encode()).hexdigest()


Rule = tuple[str, float, "re.Pattern[str]"]
RULES: list[Rule] = [(rid, w, re.compile(pat, re.IGNORECASE | re.DOTALL)) for rid, w, pat in _RULES_SRC]

_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i"})
# A spelled-out word is a run of single characters joined by single spaces. The run length is bounded: an
# unbounded run that fails at its end is re-tried from every character of it, which is quadratic.
_SPACED = re.compile(r"(?<!\S)(?:\S ){3,40}\S(?!\S)")
_B64 = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")
_BLANKS = re.compile(r"[ \t\r\f\v]+")
MAX_COMMENTS = 500  # comment bodies examined per result
MAX_B64_VIEWS = 8  # readable base64 runs decoded and examined per result
_OPENERS = (("<!--", "-->"), ("/*", "*/"))


def _search(pat: re.Pattern[str], text: str, deadline: Deadline) -> bool:
    """True when ``pat`` matches ``text``; stops, and raises, when the budget is gone."""
    try:
        return pat.search(text, timeout=deadline.remaining("screening"), concurrent=True) is not None
    except TimeoutError:
        raise BudgetExceeded("screening") from None


def _collapse(text: str, deadline: Deadline) -> str:
    try:
        return _BLANKS.sub(" ", text, timeout=deadline.remaining("screening"), concurrent=True)
    except TimeoutError:
        raise BudgetExceeded("screening") from None


def _comments(text: str) -> list[str]:
    """Bodies of ``<!-- ... -->`` and ``/* ... */`` comments, found with ``str.find`` so that cost stays linear.

    Same result as a lazy regular expression, minus one failure mode: an opener with no closer anywhere after
    it (``<!--`` repeated, never closed) made that expression re-scan to the end of the text from every opener.
    Here the first failed search proves no later opener of that kind has a closer either, and they are skipped.
    """
    out: list[str] = []
    no_closer = {"<!--": False, "/*": False}
    pos = 0
    while len(out) < MAX_COMMENTS:
        found = [(i, o, c) for o, c in _OPENERS if not no_closer[o] and (i := text.find(o, pos)) >= 0]
        if not found:
            break
        i, opener, closer = min(found)
        j = text.find(closer, i + len(opener))
        if j < 0:
            no_closer[opener] = True
            pos = i + 1  # the other kind of comment may still start inside this one
            continue
        out.append(text[i + len(opener):j])
        pos = j + len(closer)
    return out


def _fold(text: str) -> str:
    """Normalise, then cut: NFKC can turn one character into eighteen, so the limit applies to the result."""
    text = unicodedata.normalize("NFKC", text[:MAX_CHARS])
    text = "".join(ch for ch in text if unicodedata.category(ch) != "Cf")
    return text.casefold()[:MAX_CHARS]


def normalise(text: str, deadline: Deadline | None = None) -> str:
    return _collapse(_fold(text), deadline or Deadline())


def _views(text: str, deadline: Deadline) -> list[str]:
    folded = _fold(text)
    base = _collapse(folded, deadline)
    views = [base]
    leet = base.translate(_LEET)
    if leet != base:
        views.append(leet)
    # Words spelled with single spaces between letters, separated by wider gaps: join each run.
    try:
        spaced = _SPACED.sub(lambda m: m.group(0).replace(" ", ""), folded, timeout=deadline.remaining("screening"), concurrent=True)
    except TimeoutError:
        raise BudgetExceeded("screening") from None
    if spaced != folded:
        views.append(_collapse(spaced, deadline))
    decoded_views = 0
    try:
        for m in _B64.finditer(text, timeout=deadline.remaining("screening"), concurrent=True):
            try:
                decoded = base64.b64decode(m.group(0), validate=True).decode("utf-8")
            except ValueError:  # not base64, or not text (UnicodeDecodeError is a ValueError)
                continue
            if decoded and sum(c.isprintable() or c.isspace() for c in decoded) / len(decoded) > 0.95:
                views.append(normalise(decoded, deadline))
                decoded_views += 1
                if decoded_views >= MAX_B64_VIEWS:
                    break
    except TimeoutError:
        raise BudgetExceeded("screening") from None
    return views


@dataclass(frozen=True)
class ScreenResult:
    hit: bool
    score: float
    rules: list[str]


class Screener:
    """Deterministic tripwire. ``threshold`` is the summed weight at which a result is flagged."""

    def __init__(self, threshold: float = THRESHOLD, rules: list[Rule] | None = None) -> None:
        self.threshold = threshold
        self.rules = RULES if rules is None else rules

    def screen(self, text: str, deadline: Deadline | None = None) -> ScreenResult:
        """Score ``text``. Raises ``BudgetExceeded`` when the time budget (the given one, or a new one) runs out."""
        if not text:
            return ScreenResult(False, 0.0, [])
        deadline = deadline or Deadline()
        text = text[:MAX_CHARS]
        matched: dict[str, float] = {}
        for view in _views(text, deadline):
            for rid, weight, pat in self.rules:
                if rid not in matched and _search(pat, view, deadline):
                    matched[rid] = weight
        # Instructions tucked into a comment block are a different matter from the same words in prose.
        for body in _comments(text):
            inner = normalise(body, deadline)
            if any(_search(pat, inner, deadline) for rid, w, pat in self.rules if w >= 0.4):
                matched.setdefault("hidden_in_comment", 0.5)
                break
        if any(unicodedata.category(ch) == "Cf" and ch not in "‎‏﻿" for ch in text):
            if matched:
                matched.setdefault("invisible_characters", 0.3)
        score = round(sum(matched.values()), 2)
        return ScreenResult(score >= self.threshold, score, sorted(matched))
