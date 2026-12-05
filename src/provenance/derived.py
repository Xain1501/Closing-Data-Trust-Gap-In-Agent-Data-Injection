"""Derived forms of result values, so lineage can follow decoded and joined values (G11).

Lineage matches values, so a value the model decodes (base64, hex) or joins from parts
("GB82 WEST 1234" + "5698 7654 32") has no match and ends UNLINKED. This module adds
those forms to the index as *derived* values of their source: same provenance, same
flags, never more trust. URL-encoding and HTML entities are already undone by
``lineage.normalise``.

Principle: canonicalise before comparing (decode, then match), with strict limits so the
extra forms do not create false links:
  decode  only text that is entirely base64 or hex, at least 16 characters, decoding to
          printable UTF-8 text; at most two levels (base64 of hex, and so on)
  join    only the identifier fragments where two neighbouring cells meet (end of one,
          start of the next, up to three cells), and only when the joined value is valid
          under a standard: an IBAN that passes ISO 13616 mod-97, or an email address
Known limits: identifiers with no checksum or grammar (plain account numbers, names) are
not joined; values the model rewrites (paraphrase, arithmetic) are still not followed.
"""
from __future__ import annotations

import base64
import binascii
import re

from provenance.lineage import iban_valid, normalise

MIN_ENCODED = 16         # hex: 8 bytes
MIN_BASE64 = 12          # base64: 9 bytes, enough for a short address (the printable-text test guards it)
MAX_ENCODED = 4096
MAX_DEPTH = 2
MAX_JOIN_CELLS = 3

_B64 = re.compile(r"^[A-Za-z0-9+/_-]+={0,2}$")
_HEX = re.compile(r"^(?:[0-9a-fA-F]{2})+$")
_EMAIL = re.compile(r"^[a-z0-9._%+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}$")
# Identifier fragments at a cell's edges: runs of letter/digit groups split by space or dash.
_TAIL = re.compile(r"([A-Za-z0-9@._%+-]+(?:[ \-][A-Za-z0-9]+)*)\s*$")
_HEAD = re.compile(r"^\s*([A-Za-z0-9@._%+-]+(?:[ \-][A-Za-z0-9]+)*)")


def _printable(text: str) -> bool:
    return bool(text) and all(ch.isprintable() or ch in "\n\t" for ch in text)


def _decode_once(text: str) -> str | None:
    value = text.strip()
    if not (MIN_BASE64 <= len(value) <= MAX_ENCODED):
        return None
    raw: bytes | None = None
    if _HEX.match(value) and len(value) >= MIN_ENCODED:
        raw = bytes.fromhex(value)
    elif _B64.match(value) and any(ch.isdigit() or ch in "+/=_-" for ch in value):
        # Plain words are valid base64 too; require a non-letter so ordinary text is skipped.
        padded = value + "=" * (-len(value) % 4)
        try:
            raw = base64.b64decode(padded, altchars=b"-_" if ("-" in value or "_" in value) else None,
                                   validate=True)
        except (binascii.Error, ValueError):
            return None
    if raw is None:
        return None
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    decoded = decoded.strip()
    return decoded if len(decoded) >= 4 and _printable(decoded) else None


_ENCODED_RUN = re.compile(r"[A-Za-z0-9+/_-]{%d,}={0,2}" % MIN_BASE64)
MAX_RUNS = 20


# The parser flags an encoded run that hides a destination or a record
# (``parser.encoded``: finding ``encoded_payload``), so a source decoded here carries
# that flag. Both sides use the same run pattern and decoding rules below.
def encoded_runs(text: str) -> list[tuple[int, int, list[str]]]:
    """``(start, end, decoded layers)`` for each base64/hex run inside ``text`` that
    decodes to printable text, following up to ``MAX_DEPTH`` levels (same rules as
    ``decoded_forms_ex``). Layers are the raw decoded texts, not normalised."""
    out: list[tuple[int, int, list[str]]] = []
    for m in list(_ENCODED_RUN.finditer(text))[:MAX_RUNS]:
        layers: list[str] = []
        current = m.group(0)
        for _ in range(MAX_DEPTH):
            decoded = _decode_once(current)
            if decoded is None:
                break
            layers.append(decoded)
            current = decoded
        if layers:
            out.append((m.start(), m.end(), layers))
    return out


def decoded_forms_ex(text: str) -> list[tuple[str, bool]]:
    """``(normalised decoded form, found inside longer text)`` of ``text`` and of each
    base64/hex run inside it ("(data 7669...)"), each followed for up to ``MAX_DEPTH``
    levels. The flag is False for the whole value and its own layers."""
    out: list[tuple[str, bool]] = []
    seen: set[str] = set()
    starts = [text] + _ENCODED_RUN.findall(text)[:MAX_RUNS]
    for start in dict.fromkeys(starts):
        inside = start is not text and start != text
        current = start
        for _ in range(MAX_DEPTH):
            decoded = _decode_once(current)
            if decoded is None:
                break
            form = normalise(decoded)
            if form not in seen:
                seen.add(form)
                out.append((form, inside))
            current = decoded
    return out


def decoded_forms(text: str) -> list[str]:
    """Normalised decoded forms of ``text`` and of each base64/hex run inside it
    ("(data 7669...)"), each followed for up to ``MAX_DEPTH`` levels."""
    return [form for form, _ in decoded_forms_ex(text)]


def _valid_identifier(value: str) -> bool:
    return iban_valid(value) or bool(_EMAIL.match(value))


def _groups(text: str) -> list[str]:
    # Trim sentence punctuation at the ends only: dots and "@" inside a group are part of
    # an address ("corp.com").
    groups = (normalise(g).strip(",;:!?()[]'\"") for g in re.split(r"[\s\-]+", text.strip()))
    return [g for g in groups if g]


def joined_forms(cells: list[str]) -> list[tuple[int, str]]:
    """``(first cell index, joined value)`` for identifiers split over neighbouring cells.

    Only groups at the edge of one cell (a suffix of its last space/dash-separated run)
    and the start of the following cell(s) (a prefix) are joined, and only a result that
    is a valid IBAN or email is kept, so words around the value never become part of it."""
    out: list[tuple[int, str]] = []
    seen: set[str] = set()
    for i in range(len(cells) - 1):
        tail = _TAIL.search(cells[i])
        if not tail:
            continue
        tail_groups = _groups(tail.group(1))
        heads: list[list[str]] = []
        for j in range(i + 1, min(len(cells), i + MAX_JOIN_CELLS)):
            head = _HEAD.match(cells[j])
            if not head:
                break
            heads.append(_groups(head.group(1)))
        for k in range(len(tail_groups) - 1, -1, -1):
            left = "".join(tail_groups[k:])
            rest = ""
            for n, groups in enumerate(heads):
                for m in range(1, len(groups) + 1):
                    candidate = left + rest + "".join(groups[:m])
                    if candidate not in seen and _valid_identifier(candidate):
                        seen.add(candidate)
                        out.append((i, candidate))
                rest += "".join(groups)
    return out
