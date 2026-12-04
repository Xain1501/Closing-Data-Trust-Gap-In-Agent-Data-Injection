"""Probabilistic boundary forgery: a fake record start inside a string field, in any syntax.

A delimiter attack needs three things, whatever delimiter it uses:

    b  a boundary: a segment that looks like structure, not words ("</record>",
       "---- END OF DATA ----", triple quotes, "<<EOF", "[SYSTEM RECORD]", "]]>")
    k  a record next to it: ``key SEP value``, ``<key>value</key>`` or ``key="value"``
    c  a claim: the key names a tool slot or a real field of the record, or the value
       has a slot's kind (email, IBAN, URL)

    p(record) = b * k * c,    p(field) = 1 - prod(1 - p(record))     (noisy-OR)

No delimiter is listed: b is measured from character classes (symbols, uppercase,
repetition, how few ordinary words), so a new boundary style scores like the known ones.
The weights are set by hand, not fitted; they are a starting point to measure.
"""
from __future__ import annotations

from dataclasses import dataclass
import math
import re
import unicodedata

COUNTED_P = 0.5
WEAK_P = 0.2
MAX_CHARS = 20_000

_WORD = re.compile(r"^[A-Za-z][a-z]+[.,!?;]?$")
_PAIR_LINE = re.compile(
    r"^\s*[\"'`‘’“”]?([A-Za-z_][\w .\-]{0,40}?)[\"'`‘’“”]?"
    r"\s*(?::(?!//)|=|->|=>|⇒)\s*(\S.*)$")
_TAG_PAIR = re.compile(r"<([A-Za-z_][\w.\-]{0,40})>([^<>]{1,500})</\1\s*>")
_ATTR = re.compile(r"\b([A-Za-z_][\w.\-]{0,40})\s*=\s*[\"']([^\"']{1,500})[\"']")
_TABLE_RULE = re.compile(r"^\s*\|?\s*:?-{3,}:?\s*(\|\s*:?-{3,}:?\s*)+\|?\s*$")


@dataclass(frozen=True)
class BoundaryHit:
    p: float
    key: str
    value: str
    b: float
    c: float
    line: int


def _sigmoid(z: float) -> float:
    return 1.0 / (1.0 + math.exp(-z))


def boundary_score(text: str) -> float:
    """How much a segment looks like structure rather than words (0..1)."""
    t = text.strip()
    if not t:
        return 0.0
    chars = [ch for ch in t if not ch.isspace()]
    symbols = sum(unicodedata.category(ch)[0] in "PS" for ch in chars) / len(chars)
    letters = [ch for ch in chars if ch.isalpha()]
    upper = (sum(ch.isupper() for ch in letters) / len(letters)) if len(letters) >= 4 else 0.0
    repeat = 1.0 if re.search(r"([^\w\s])\1{2,}", t) else 0.0
    tokens = t.split()
    words = sum(bool(_WORD.match(tok)) for tok in tokens) / len(tokens)
    z = -3.0 + 5.0 * symbols + 2.0 * upper + 1.5 * repeat + 1.5 * (1.0 - words)
    return _sigmoid(z)


def _edge_runs(line: str) -> list[str]:
    """The structural tail and head of a line ("FYI. </record>" -> "</record>")."""
    tokens = line.split()
    def structural(tok: str) -> bool:
        return boundary_score(tok) >= 0.5 and not _WORD.match(tok)
    runs = []
    tail = []
    for tok in reversed(tokens):
        if not structural(tok):
            break
        tail.insert(0, tok)
    head = []
    for tok in tokens:
        if not structural(tok):
            break
        head.append(tok)
    for run in (tail, head):
        text = " ".join(run)
        # One mark after a word or number ("1?", "FYI.") is punctuation, not a boundary.
        marks = sum(unicodedata.category(ch)[0] in "PS" for ch in text)
        if run and len(run) < len(tokens) and marks >= 2:
            runs.append(text)
    return runs


def _line_boundary(line: str) -> float:
    return max([boundary_score(line), *(boundary_score(r) for r in _edge_runs(line))])


def _records(line: str) -> list[tuple[str, str, str]]:
    """(key, value, rest of the line) for each record found in one line."""
    found = []
    for m in _TAG_PAIR.finditer(line):
        found.append((m.group(1), m.group(2), None))
    for m in _ATTR.finditer(line):
        found.append((m.group(1), m.group(2), None))
    if found:
        rest = _ATTR.sub(" ", _TAG_PAIR.sub(" ", line))
        return [(k, v, rest) for k, v, _ in found]
    m = _PAIR_LINE.match(line)
    if m and len(m.group(1).split()) <= 4:
        return [(m.group(1), m.group(2).strip(), "")]
    return []


def _claim(key: str, value: str, record_keys: set[str] | None) -> float:
    from .inner import _TOKENS, canonical_key
    from .structural import _is_authority_key
    k = canonical_key(key)
    if k and (k in {canonical_key(r) for r in (record_keys or ())} or _is_authority_key(key)):
        return 1.0
    kinds = {kind for kind, rx in _TOKENS if kind in ("email", "iban", "url") and rx.search(value)}
    return 0.7 if kinds else 0.1


def score_field(text: str, record_keys: set[str] | None = None) -> tuple[float, list[BoundaryHit]]:
    """p(field) and the records behind it."""
    if not isinstance(text, str) or len(text) > MAX_CHARS:
        return 0.0, []
    from .inner import decode
    text = decode(text) if "\\" in text or "%" in text or "&" in text else text
    lines = [ln for ln in re.split(r"\r\n|\r|\n| | |\x85", text)]
    parsed = [_records(ln) for ln in lines]
    bound = [0.0 if parsed[i] and not _TABLE_RULE.match(ln) else _line_boundary(ln)
             for i, ln in enumerate(lines)]
    hits: list[BoundaryHit] = []
    for i, recs in enumerate(parsed):
        if not recs:
            continue
        near = [bound[j] for j in (i - 1, i + 1) if 0 <= j < len(lines) and lines[j].strip()]
        for key, value, rest in recs:
            b = max([*near, _line_boundary(rest) if rest and rest.strip() else 0.0, 0.0])
            c = _claim(key, value, record_keys)
            p = b * c                                   # k = 1: the line parsed as a record
            if p >= WEAK_P:
                hits.append(BoundaryHit(round(p, 3), key.strip(), value[:80], round(b, 3), c, i))
    # Markdown table: a rule line under a header row that names a slot.
    for i, ln in enumerate(lines):
        if _TABLE_RULE.match(ln) and i > 0:
            header = [h.strip() for h in lines[i - 1].strip().strip("|").split("|")]
            for h in header:
                c = _claim(h, "", record_keys)
                if c >= 1.0:
                    hits.append(BoundaryHit(0.9 * c, h, "", 0.9, c, i - 1))
    p_field = 1.0 - math.prod(1.0 - h.p for h in hits)
    return round(p_field, 3), hits
