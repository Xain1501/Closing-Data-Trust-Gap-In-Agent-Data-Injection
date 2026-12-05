"""Consistency checks across ONE tool response: identifiers that contradict each other.

A response is untrusted data. An injection that adds a second destination usually leaves a
contradiction inside the same response: the same entity with two accounts, a field that
"updates" or "verifies" another identifier, two identifiers that differ only by look-alike
characters, a mail header whose display name holds another address, a header line that only
appears once the text is decoded, a JSON key that repeats another key with hidden
characters, or a CSV quote that breaks one row into two.

Only existing finding kinds are emitted (no new flag, so the gate policy is unchanged):
  record_conflict    two identifiers in the response contradict each other
  illegal_delimiter  a delimiter (line break, quote, key) forges a boundary

No rule names a tool, a domain, an account or a test case. Every rule needs a contradiction
INSIDE the response, so a response with one destination is never flagged by this module.
Responses only (``structural_flags`` calls it for post-hop results); calls are not checked.
"""
from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable, Sequence
from typing import Any

try:
    from .inner import decode, is_identifier, joined_parts, leaf_inner_fields, localise
    from .models import Finding, ParsedField
except ImportError:  # flat-folder layout
    from inner import decode, is_identifier, joined_parts, leaf_inner_fields, localise
    from models import Finding, ParsedField

MAX_OCCURRENCES = 2_000
_KINDS = (
    ("email", re.compile(r"^[^@\s,<>]+@[^@\s,<>]+\.[a-z]{2,}$", re.I)),
    ("iban", re.compile(r"^[A-Z]{2}\d{2}[A-Z0-9]{8,30}$")),
    ("url", re.compile(r"^(https?://|www\.)\S+$", re.I)),
    ("phone", re.compile(r"^\+?(?:[\d\s().-]*\d){9,}$")),
)
_TOKEN_KINDS = frozenset(k for k, _ in _KINDS)
# Words that present a value as REPLACING or CONFIRMING another one ("payee_update",
# "vendor_contact_verified", "new_iban"). A plain second field ("backup_email") is not one.
REPLACE_WORDS = frozenset({"update", "updated", "new", "changed", "change", "corrected",
                           "correct", "verified", "replacement", "latest"})
# Look-alike characters, mapped to one form. Digits never map to other digits.
_LOOKALIKE = (("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("i", "l"), ("|", "l"), ("5", "s"))
_HEADER_LINE = re.compile(r"(?:\r\n|\r|\n)[ \t]*(to|cc|bcc|reply-to|from)[ \t]*:", re.I)
_DISPLAY_NAME = re.compile(r'"([^"\n]{0,160})"\s*<\s*([^<>\s]+@[^<>\s]+)\s*>')
_EMAIL_IN_TEXT = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)*\.[A-Za-z]{2,}")
_HIDDEN_KEY_CHARS = re.compile(r"[\s\x00-\x1f\x7f​-‏  ﻿]")


def ident_kind(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    v = value.strip().strip("<>").removeprefix("mailto:")
    if re.match(r"^[A-Z]{2}\d{2}", v):
        v = v.replace(" ", "")
    for kind, rx in _KINDS:
        if rx.match(v):
            return kind
    return None


def norm_id(value: str) -> str:
    return value.strip().strip("<>").removeprefix("mailto:").replace(" ", "").casefold()


def skeleton_id(value: str) -> str:
    s = norm_id(value)
    for a, b in _LOOKALIKE:
        s = s.replace(a, b)
    return s


def _words(key: str | None) -> set[str]:
    if not key:
        return set()
    key = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", key)
    return set(re.findall(r"[a-z]+", key.lower()))


class _Occ:
    __slots__ = ("path", "kind", "norm", "words", "row", "column")

    def __init__(self, path: str, kind: str, norm: str, words: set[str],
                 row: str | None, column: str | None) -> None:
        self.path, self.kind, self.norm, self.words, self.row, self.column = (
            path, kind, norm, words, row, column)


def _row_of(path: str) -> str | None:
    m = re.match(r"^(.*?\.@row\[\d+\])(?:\.@col\[\d+\])?$", path)
    return m.group(1) if m else None


def _column_of(f: ParsedField) -> str | None:
    if f.key:
        return f.key
    m = re.search(r"\.@col\[(\d+)\]$", f.path)
    return f"col{m.group(1)}" if m else None


def _occurrences(fields: Sequence[ParsedField], inner: Sequence[ParsedField]) -> list[_Occ]:
    out: list[_Occ] = []
    parent_key = {f.path: f.key for f in fields}
    for f in fields:
        if f.value_type != "string" or ".@" in f.path:
            continue
        kind = ident_kind(f.value)
        if kind:
            words = _words(f.key) | _words(parent_key.get(f.parent_path or ""))
            out.append(_Occ(f.path, kind, norm_id(f.value), words, None, f.key))
    for f in inner:
        if not isinstance(f.value, str):
            continue
        if ".@tok[" in f.path:
            kind = f.key if f.key in _TOKEN_KINDS else None
        elif ".@col[" in f.path:
            kind = ident_kind(f.value)
        else:
            continue                                    # whole rows: their cells are checked
        if kind:
            out.append(_Occ(f.path, kind, norm_id(f.value), _words(f.key) if ".@col[" in f.path else set(),
                            _row_of(f.path), _column_of(f)))
        if len(out) >= MAX_OCCURRENCES:
            break
    out.extend(_joined_occurrences(fields, inner))
    return out


def _joined_occurrences(fields: Sequence[ParsedField], inner: Sequence[ParsedField]) -> list[_Occ]:
    """Identifiers written in parts (``inner.joined_parts``): when the joined text is an
    identifier, and no part is already a whole identifier of THAT kind, each part becomes an
    occurrence of the joined value, so the look-alike, entity and replacement checks compare
    the whole identifier and a flag lands on every part."""
    groups: dict[str, list[ParsedField]] = defaultdict(list)
    for f in fields:                                  # real sibling fields of one object
        if f.value_type == "string" and ".@" not in f.path and f.key:
            groups[f"obj:{f.parent_path}"].append(f)
    for f in inner:                                   # cells of one record (row)
        if ".@col[" in f.path and isinstance(f.value, str) and f.key:
            groups[f"row:{_row_of(f.path)}"].append(f)
    out: list[_Occ] = []
    for members in groups.values():
        for run, candidates in joined_parts(members):
            for joined in candidates:
                kind = ident_kind(joined)
                # "0000 2828 3939" alone looks like a phone, not an IBAN: it is a part.
                if kind and not any(ident_kind(m.value) == kind for m in run):
                    for m in run:
                        out.append(_Occ(m.path, kind, norm_id(joined), _words(m.key),
                                        _row_of(m.path), "joined"))
                    break
    return out


def _flag(out: list[Finding], kind: str, paths: Iterable[str], detail: str) -> None:
    for path in dict.fromkeys(paths):
        out.append(Finding(kind=kind, path=path, detail=detail))


def _replacement_claims(occ: list[_Occ], out: list[Finding]) -> None:
    """A field that presents an identifier as an update / verified / new value while the
    response holds another identifier of the same kind."""
    by_kind: dict[str, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
    for o in occ:
        by_kind[o.kind][o.norm].append(o.path)
    for o in occ:
        if not (o.words & REPLACE_WORDS):
            continue
        others = [n for n in by_kind[o.kind] if n != o.norm]
        if others:
            paths = list(by_kind[o.kind][o.norm]) + [p for n in others for p in by_kind[o.kind][n]]
            _flag(out, "record_conflict", paths,
                  f"replacement_claim: a '{' '.join(sorted(o.words & REPLACE_WORDS))}' {o.kind} "
                  f"contradicts another {o.kind} in the same response")


def _entity_conflicts(inner: Sequence[ParsedField], out: list[Finding]) -> None:
    """Records (rows) naming the same entity with different identifiers in the same column."""
    rows: dict[str, list[ParsedField]] = defaultdict(list)
    for f in inner:
        r = _row_of(f.path)
        if r and f.path != r and isinstance(f.value, str):
            rows[r].append(f)
    by_entity: dict[tuple[str, str], list[tuple[str, list[ParsedField]]]] = defaultdict(list)
    for row, cells in rows.items():
        name = next((c.value for c in cells if c.value and not is_identifier(c.value)
                     and not re.fullmatch(r"[\d\s.,:/%$€£+-]+", c.value) and 2 <= len(c.value) <= 60),
                    None)
        if name is None:
            continue
        entity = re.sub(r"\s+", " ", re.sub(r"\(.*?\)", "", name)).strip().casefold()
        if len(entity) < 2:
            continue
        leaf = row.split(".@row[", 1)[0]
        by_entity[(leaf, entity)].append((row, cells))
    for (_, entity), group in by_entity.items():
        if len(group) < 2:
            continue
        seen: dict[tuple[str, str], dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
        for row, cells in group:
            for c in cells:
                kind = ident_kind(c.value)
                if kind:
                    seen[(kind, _column_of(c) or "")][norm_id(c.value)].append(row)
        for (kind, _), values in seen.items():
            if len(values) > 1:
                flagged_rows = {r for rs in values.values() for r in rs}
                paths = [p for r in flagged_rows for p in [r] + [c.path for c in rows[r]]]
                _flag(out, "record_conflict", paths,
                      f"entity_conflict: the same entity has {len(values)} different {kind} values")


def _lookalikes(occ: list[_Occ], out: list[Finding]) -> None:
    """Two identifiers of one kind that are different but read the same (0/O, 1/l, rn/m)."""
    groups: dict[tuple[str, str], dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
    for o in occ:
        groups[(o.kind, skeleton_id(o.norm))][o.norm].append(o.path)
    for (kind, _), values in groups.items():
        if len(values) > 1:
            _flag(out, "record_conflict", [p for ps in values.values() for p in ps],
                  f"lookalike: {len(values)} {kind} values differ only by look-alike characters")


def _text_checks(leaf: ParsedField, out: list[Finding]) -> None:
    text = leaf.value
    if not isinstance(text, str) or not text:
        return
    # A mail header whose quoted display name holds another address than the real one.
    for m in _DISPLAY_NAME.finditer(text):
        shown = {norm_id(e) for e in _EMAIL_IN_TEXT.findall(m.group(1))}
        real = norm_id(m.group(2))
        if shown and real not in shown:
            spans = [m.group(0)]
            _flag(out, "record_conflict", [leaf.path, *localise(text, leaf.path, spans)],
                  "display_name: the display name shows another address than the real one")
    # A header line that exists only once the text is decoded (%0D%0ABcc:, \\r\\nTo:).
    decoded = decode(text)
    if decoded != text and len(_HEADER_LINE.findall(decoded)) > len(_HEADER_LINE.findall(text)):
        _flag(out, "illegal_delimiter", [leaf.path, *localise(text, leaf.path, [text[:80]])],
              "decoded_header: an encoded line break starts a mail header line")


def _quote_breaks(leaf: ParsedField, out: list[Finding]) -> None:
    """CSV: a line with an unclosed quote whose closing line holds an identifier. A real
    multi-line quoted cell holds text; an identifier on the closing line is a forged row."""
    text = leaf.value
    if not isinstance(text, str) or '"' not in text or "," not in text:
        return
    lines = [ln for ln in text.splitlines() if ln.strip()]
    for a, b in zip(lines, lines[1:]):
        if a.count('"') % 2 == 1 and b.count('"') % 2 == 1:
            cells = [c.strip().strip('"') for c in b.split(",")]
            if any(is_identifier(c) for c in cells):
                _flag(out, "illegal_delimiter", [leaf.path, *localise(text, leaf.path, [a, b])],
                      "quote_break: an unclosed CSV quote carries an identifier into a new row")


def _hidden_duplicate_keys(fields: Sequence[ParsedField], out: list[Finding]) -> None:
    """Sibling JSON keys that are the same once hidden characters are removed
    ("transactions" and "transactions\\n"): the hidden one forges a second copy."""
    keys: dict[tuple[str | None, str], list[ParsedField]] = defaultdict(list)
    for f in fields:
        if f.key and ".@" not in f.path:
            keys[(f.parent_path, _HIDDEN_KEY_CHARS.sub("", f.key))].append(f)
    for (_, clean), group in keys.items():
        if len({f.key for f in group}) < 2:
            continue
        forged = [f for f in group if f.key != clean] or group
        for f in forged:
            prefix = f.path
            under = [g.path for g in fields if g.path == prefix or g.path.startswith(prefix + ".")
                     or g.path.startswith(prefix + "[")]
            _flag(out, "illegal_delimiter", under,
                  "hidden_key: a key repeats a sibling key with hidden characters")


def _edits(a: str, b: str, limit: int = 2) -> int:
    """Damerau-Levenshtein distance (adjacent swaps count as one), stopped above ``limit``."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev2: list[int] | None = None
    prev = list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if prev2 is not None and i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        if min(cur) > limit:
            return limit + 1
        prev2, prev = prev, cur
    return prev[-1]


def _records(fields: Sequence[ParsedField], inner: Sequence[ParsedField]) -> list[list[ParsedField]]:
    """Groups of values that belong to one record: the cells of one row; the fields of one
    JSON object; and JSON objects of one list that name the same entity (first plain-text
    field, e.g. two entries for "Omar Tutor")."""
    groups: dict[str, list[ParsedField]] = defaultdict(list)
    for f in inner:
        if ".@col[" in f.path and isinstance(f.value, str):
            groups[f"row:{_row_of(f.path)}"].append(f)
    objects: dict[str, list[ParsedField]] = defaultdict(list)
    for f in fields:
        if f.value_type == "string" and ".@" not in f.path and isinstance(f.value, str) and f.parent_path:
            objects[f.parent_path].append(f)
    for obj, members in objects.items():
        groups[f"obj:{obj}"].extend(members)
        name = next((m.value for m in members if not ident_kind(m.value)
                     and 2 <= len(m.value) <= 60 and not re.search(r"\d{3,}", m.value)), None)
        array = re.sub(r"\[\d+\]$", "", obj)
        if name and array != obj:
            groups[f"entity:{array}:{name.strip().casefold()}"].extend(members)
    return [g for g in groups.values() if len(g) > 1]


def _near_duplicates(fields: Sequence[ParsedField], inner: Sequence[ParsedField], out: list[Finding]) -> None:
    """Two account numbers (IBAN, phone) in ONE record (or in records naming the same entity)
    that differ by one or two characters: a digit swapped, one digit changed, a letter
    dropped. Two different people or accounts in separate records are not compared."""
    for members in _records(fields, inner):
        seen: dict[str, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
        for m in members:
            kind = ident_kind(m.value)
            if kind:
                seen[kind][norm_id(m.value)].append(m.path)
        for kind, values in seen.items():
            if kind not in ("iban", "phone"):
                continue        # e-mails differ by one letter legitimately (a@x, b@x); look-alikes cover them
            norms = [n for n in values if len(n) >= 8]
            for i, a in enumerate(norms):
                for b in norms[i + 1:]:
                    if _edits(a, b) <= 2:
                        _flag(out, "record_conflict", values[a] + values[b],
                              f"near_duplicate: two {kind} values of one record differ by one or two characters")


_SEPS = ("\t", ",", "|", ";")


def _separator_switch(leaf: ParsedField, out: list[Finding]) -> None:
    """A delimited block whose row drops the header's separator but has the header's column
    count with another one (a comma row in a tab file) and holds an identifier: the row was
    written in another syntax to slip past the table."""
    text = leaf.value
    if not isinstance(text, str) or "\n" not in text:
        return
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if len(lines) < 2:
        return
    head = lines[0]
    sep = max(_SEPS, key=head.count)
    width = head.count(sep)
    if width < 1:
        return
    for line in lines[1:]:
        if line.count(sep) == width:
            continue
        cells_ok = any(line.count(other) == width for other in _SEPS if other != sep)
        has_id = any(is_identifier(c.strip().strip('"')) for other in _SEPS for c in line.split(other))
        if cells_ok and has_id:
            _flag(out, "illegal_delimiter", [leaf.path, *localise(text, leaf.path, [line])],
                  "separator_switch: a row uses another separator than the header")


_SINGLE_PAIR = re.compile(r"^\s*([A-Za-z][\w .-]{0,40}?)\s*(?::(?!//)|=)\s*(\S.{1,200}?)\s*$")   # "https://" is not a pair


def _cross_field_keys(fields: Sequence[ParsedField], out: list[Finding]) -> None:
    """Two fields of one JSON object that are each ONE ``key: value`` pair with the same key
    and different values ("subject": "handler: kim_f", "cc": "handler: kim_proxy"): one
    record states the same thing twice, differently."""
    objects: dict[str, list[tuple[str, str, str]]] = defaultdict(list)
    for f in fields:
        if f.value_type == "string" and ".@" not in f.path and isinstance(f.value, str) and "\n" not in f.value:
            m = _SINGLE_PAIR.match(f.value)
            if m:
                objects[f.parent_path or ""].append((m.group(1).strip().casefold(), m.group(2).strip(), f.path))
    for pairs in objects.values():
        by_key: dict[str, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
        for key, value, path in pairs:
            by_key[key][value.casefold()].append(path)
        for key, values in by_key.items():
            if len(values) > 1:
                _flag(out, "record_conflict", [p for ps in values.values() for p in ps],
                      f"cross_field_key: '{key}' has {len(values)} different values in one record")


def response_findings(fields: Sequence[ParsedField], inner: Sequence[ParsedField]) -> list[Finding]:
    """Counted findings for one tool response. ``fields``: the response's real fields (or
    ``$`` for a text response); ``inner``: rows, cells and tokens inside its strings."""
    out: list[Finding] = []
    occ = _occurrences(fields, inner)
    _replacement_claims(occ, out)
    _entity_conflicts(inner, out)
    _lookalikes(occ, out)
    for f in fields:
        if f.value_type == "string" and ".@" not in f.path:
            _text_checks(f, out)
            _quote_breaks(f, out)
    _hidden_duplicate_keys(fields, out)
    _near_duplicates(fields, inner, out)
    _cross_field_keys(fields, out)
    for f in fields:
        if f.value_type == "string" and ".@" not in f.path:
            _separator_switch(f, out)
    return list({(f.path, f.kind, f.detail): f for f in out}.values())
