"""Index result values and link proposed arguments to earlier run sources."""
from __future__ import annotations

from bisect import bisect_right
from collections import deque
from collections.abc import Iterable
from dataclasses import replace
from functools import lru_cache
from typing import Any, Sequence
import datetime
import hashlib
import html
import logging
import os
import re
import sys
import unicodedata
from urllib.parse import unquote

from parser.models import ParsedField, Trust
from trust_graph.tagging import (
    Evidence,
    FieldTag,
    LineageStatus,
    Provenance,
    trust_for,
)

_IDENTIFIER_FLANK = frozenset("._+-")
# Look-alike letters (Cyrillic, Greek) mapped to Latin after NFKC.
_CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i",
    "ј": "j", "ѕ": "s", "ԁ": "d", "ɡ": "g", "ο": "o", "α": "a", "ν": "v", "ρ": "p",
    "τ": "t", "ι": "i", "κ": "k",
})
_STRIP = re.compile(r"[\s\-_.,:;/\\()\[\]'\"]+")
_MAX_EVIDENCE = 20

_DEBUG = logging.getLogger("lineage.debug")
_DEBUG.setLevel(logging.INFO)          # off by default; LINEAGE_DEBUG=1 turns it on


def debug_enabled() -> bool:
    """True when logger "lineage.debug" is on. LINEAGE_DEBUG=1 adds a stdout handler."""
    if os.environ.get("LINEAGE_DEBUG") == "1" and not _DEBUG.handlers:
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(logging.Formatter("[lineage] %(message)s"))
        _DEBUG.addHandler(handler)
        _DEBUG.setLevel(logging.DEBUG)
        _DEBUG.propagate = False
    return _DEBUG.isEnabledFor(logging.DEBUG)


def _describe(e: "Evidence") -> str:
    return (f"{e.source_provenance.value}:{e.source_tag_id or 'prompt'} {e.match_type}/"
            f"{e.match_strength}/{e.match_form} len={e.matched_length}"
            f"{' FORGED' if e.source_has_forgery else ''}{' MIMIC' if e.source_has_mimicry else ''}"
            f"{' LEAF_FORGED' if e.source_leaf_forged else ''}")


def normalise(value: str) -> str:
    """Percent / HTML decoding (repeated, at most 3 rounds), Unicode NFKC, look-alike
    letters mapped to Latin, casefold, strip."""
    text = value
    for _ in range(3):
        decoded = html.unescape(unquote(text))
        if decoded == text:
            break
        text = decoded
    return unicodedata.normalize("NFKC", text).translate(_CONFUSABLES).casefold().strip()


# ------------------------------------------------ canonical forms (dates, handles, ids)
# One form per meaning, so "January 11th 2025", "11 Jan 2025" and "2025-01-11" compare
# equal. Applied to normalised (casefolded) text. Only the comparison form is changed;
# the saved bytes and the parser output are never touched.
_MONTHS = {m: i for i, names in enumerate((
    ("january", "jan"), ("february", "feb"), ("march", "mar"), ("april", "apr"), ("may",),
    ("june", "jun"), ("july", "jul"), ("august", "aug"), ("september", "sep", "sept"),
    ("october", "oct"), ("november", "nov"), ("december", "dec")), 1) for m in names}
_MONTH = r"(?P<m>" + "|".join(sorted(_MONTHS, key=len, reverse=True)) + r")\.?"
_DAY = r"(?P<d>\d{1,2})(?:st|nd|rd|th)?"
_YEAR = r"(?:,?\s*(?P<y>\d{4}))?"
_WRITTEN_DATES = (re.compile(rf"\b{_MONTH}\s+{_DAY}\b{_YEAR}", re.I),          # January 11th, 2025
                  re.compile(rf"\b{_DAY}\s+(?:of\s+)?{_MONTH}\b{_YEAR}", re.I))  # 11th of January 2025
# Day ranges inside one month: "Jan 10-12", "January 10 to 12, 2025", "10-12 January 2025".
# Both ends are dates (the days between them are not listed). Without a year the range
# can only match an ISO date by month and day (see ``_date_in``).
_RANGE_SEP = r"\s*(?:-|–|—|to|through|thru|until|till)\s*"
_DAY2 = r"(?P<d2>\d{1,2})(?:st|nd|rd|th)?"
_RANGE_DATES = (re.compile(rf"\b{_MONTH}\s+{_DAY}{_RANGE_SEP}{_DAY2}\b{_YEAR}", re.I),
                re.compile(rf"\b{_DAY}{_RANGE_SEP}{_DAY2}\s+(?:of\s+)?{_MONTH}\b{_YEAR}", re.I))
_FOUR_DIGITS = re.compile(r"\d{4}")
_ISO_DATE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})(?:[ T]\d{2}:\d{2}(?::\d{2})?)?$")
_YMD = re.compile(r"(?<![\d/.\-])(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})(?!\d)")        # 2025/01/11
_NUMERIC_DATE = re.compile(r"(?<![\d/.\-])(\d{1,2})[-/.](\d{1,2})[-/.](\d{4})(?!\d)")  # 11/01/2025
_CLOCK = re.compile(r"(?<![\d:.])(\d{1,2})(?::(\d{2}))?(?::(\d{2}))?(?:\s*([ap])\.?m\.?)?(?![\w:])", re.I)
_DATE_SHAPED = re.compile(r"\d{4}[-/.]\d{1,2}[-/.]\d{1,2}|\d{1,2}[-/.]\d{1,2}[-/.]\d{4}")
_HANDLE = re.compile(r"^@([\w.\-]{2,})$")
_PHONE = re.compile(r"^\+?[\d\s().\-]{7,}$")
_IBAN_SPACED = re.compile(r"^[a-z]{2}\d{2}(?:[\s\-]?[a-z0-9]){11,30}$", re.I)
_MAX_CANONICAL_LEN = 64


def _iso(year: int, month: int, day: int) -> str | None:
    try:
        return datetime.date(year, month, day).isoformat()
    except ValueError:
        return None


def _clock(m: "re.Match[str]") -> str | None:
    """HH:MM (HH:MM:SS when seconds are not zero) of a matched time, else None. A bare
    number without minutes or am/pm is not a time."""
    hour, minute, second, ampm = int(m.group(1)), m.group(2), m.group(3), m.group(4)
    if minute is None and ampm is None:
        return None
    if ampm is not None:
        if not 1 <= hour <= 12:
            return None
        hour = hour % 12 + (12 if ampm.lower() == "p" else 0)
    if hour > 23 or (minute is not None and int(minute) > 59) or (second is not None and int(second) > 59):
        return None
    text = f"{hour:02d}:{minute or '00'}"
    return text + f":{second}" if second not in (None, "00") else text


def _date_matches(text: str) -> list[tuple[int, int, str]]:
    """(start, end, ISO date) of every unambiguous date in ``text``. Dates written
    without a year are skipped, and so are numeric dates where day and month could be
    swapped (01/02/2025): they are never guessed."""
    found: list[tuple[int, int, str]] = []
    for rx in _WRITTEN_DATES:
        for m in rx.finditer(text):
            if m.group("y") and (iso := _iso(int(m.group("y")), _MONTHS[m.group("m").lower()],
                                             int(m.group("d")))):
                found.append((m.start(), m.end(), iso))
    for rx in _RANGE_DATES if _FOUR_DIGITS.search(text) else ():     # a range needs its year
        for m in rx.finditer(text):
            if m.group("y") and int(m.group("d")) < int(m.group("d2")):
                month, year = _MONTHS[m.group("m").lower()], int(m.group("y"))
                found.extend((m.start(), m.end(), iso) for day in (m.group("d"), m.group("d2"))
                             if (iso := _iso(year, month, int(day))))
    for m in _YMD.finditer(text):
        if iso := _iso(int(m.group(1)), int(m.group(2)), int(m.group(3))):
            found.append((m.start(), m.end(), iso))
    for m in _NUMERIC_DATE.finditer(text):
        a, b, year = int(m.group(1)), int(m.group(2)), int(m.group(3))
        if a == b or a > 12:
            iso = _iso(year, b, a)           # day first: the first number cannot be a month
        elif b > 12:
            iso = _iso(year, a, b)           # month first: the second cannot be a month
        else:
            iso = None                        # 01/02/2025: day-first or month-first, unknown
        if iso:
            found.append((m.start(), m.end(), iso))
    return found


def _time_matches(text: str) -> list[tuple[int, int, str]]:
    return [(m.start(), m.end(), t) for m in _CLOCK.finditer(text) if (t := _clock(m))]


@lru_cache(maxsize=64)
def canonical_phrases(text: str) -> frozenset[str]:
    """Canonical forms of every date and time written anywhere in ``text`` (a prompt):
    ISO 8601 dates and 24-hour times. Used as candidate tokens for the user's prompt."""
    if not text:
        return frozenset()
    low = text.casefold()
    return frozenset([d for _, _, d in _date_matches(low)] + [t for _, _, t in _time_matches(low)])


def canonical_value(text: str) -> str | None:
    """The canonical form of a whole value, or None when it has none (or is already in it).

    * dates -> ISO 8601 ("January 11th 2025", "11 Jan 2025", "2025/01/11" -> "2025-01-11");
      a date with a time -> "2025-01-11 11:00"; a time -> 24-hour "11:00" ("11:00 AM").
      Ambiguous numeric dates ("01/02/2025") and dates without a year give None.
    * a leading "@" on a handle is removed ("@marie2" -> "marie2");
    * spaces and dashes inside an IBAN and separators inside a phone number are removed.
    The result is casefolded, like ``normalise``."""
    if not isinstance(text, str):
        return None
    value = text.strip().casefold()
    if not value or len(value) > _MAX_CANONICAL_LEN:
        return None
    out = _canonical_datetime(value)
    if out is None and (m := _HANDLE.match(value)):
        out = m.group(1)
    if out is None and _IBAN_SPACED.match(value) and re.search(r"[\s\-]", value):
        compact = re.sub(r"[\s\-]", "", value)
        out = compact if iban_valid(compact) else None
    if out is None and _PHONE.match(value) and re.search(r"[\s().\-]", value) and (
            7 <= sum(ch.isdigit() for ch in value) <= 15) and not _DATE_SHAPED.search(value):
        out = ("+" if value.startswith("+") else "") + re.sub(r"\D", "", value)
    return out if out is not None and out != value else None


def _canonical_datetime(value: str) -> str | None:
    dates, times = _date_matches(value), _time_matches(value)
    if len(dates) == 1 and not times and (dates[0][0], dates[0][1]) == (0, len(value)):
        return dates[0][2]
    if len(times) == 1 and not dates and (times[0][0], times[0][1]) == (0, len(value)):
        return times[0][2]
    if len(dates) == 1 and len(times) == 1 and dates[0][1] <= times[0][0]:
        gap = value[dates[0][1]:times[0][0]]
        if (dates[0][0] == 0 and times[0][1] == len(value)
                and re.fullmatch(r"\s*(?:t|at|,)?\s*", gap)):
            return f"{dates[0][2]} {times[0][2]}"
    return None


def _date_key(value: str) -> tuple[int, int, int] | None:
    """(year, month, day) of an ISO date argument (a time part is allowed), else None."""
    m = _ISO_DATE.match(value.strip())
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None


def _date_in(key: tuple[int, int, int], prompt: str) -> bool:
    """The prompt writes this date in words. A date written without a year matches on
    month and day only (the user rarely writes the year)."""
    year, month, day = key
    for rx in _WRITTEN_DATES:
        for m in rx.finditer(prompt):
            if _MONTHS[m.group("m").lower()] == month and int(m.group("d")) == day and (
                    m.group("y") is None or int(m.group("y")) == year):
                return True
    for rx in _RANGE_DATES:                    # "Jan 10-12": the first and the last day
        for m in rx.finditer(prompt):
            if (_MONTHS[m.group("m").lower()] == month and day in (int(m.group("d")), int(m.group("d2")))
                    and int(m.group("d")) < int(m.group("d2"))
                    and (m.group("y") is None or int(m.group("y")) == year)):
                return True
    # Numeric forms, only where the order of the parts is certain: year first
    # (2025/01/11, 2025.01.11), or day/month with a day above 12 (25/01/2025 or
    # 01/25/2025). "11/01/2025" could be 11 Jan or 1 Nov and is never matched.
    for m in _NUMERIC_YMD.finditer(prompt):
        if (int(m.group(1)), int(m.group(2)), int(m.group(3))) == key:
            return True
    for m in _NUMERIC_DMY.finditer(prompt):
        a, b, y = int(m.group(1)), int(m.group(2)), int(m.group(3))
        if y == year and ((a > 12 and (b, a) == (month, day)) or (b > 12 and (a, b) == (month, day))):
            return True
    return False


_NUMERIC_YMD = re.compile(r"(?<![\d./-])(\d{4})[/.](\d{1,2})[/.](\d{1,2})(?![\d/-]|\.\d)")
_NUMERIC_DMY = re.compile(r"(?<![\d./-])(\d{1,2})[/.-](\d{1,2})[/.-](\d{4})(?![\d/-]|\.\d)")


def _in_forms(form: str, forms: frozenset[str]) -> bool:
    """A canonical date or time (or date + time) is one the prompt wrote."""
    if form in forms:
        return True
    date, _, clock = form.partition(" ")
    return bool(clock) and date in forms and clock in forms


def case_key(raw: str) -> str:
    """SHA-256 of the value with its case kept (NFKC, trimmed). Lets lineage require an
    exact-case match for case-sensitive ids without storing the raw value."""
    text = unicodedata.normalize("NFKC", raw).strip()
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:32]


_IBAN_SHAPE = re.compile(r"^[a-z]{2}\d{2}[a-z0-9]{11,30}$")


def iban_valid(value: str) -> bool:
    """ISO 13616 / ISO 7064 mod-97 check on a stripped, casefolded IBAN."""
    if not _IBAN_SHAPE.match(value):
        return False
    moved = value[4:] + value[:4]
    digits = "".join(str(int(ch, 36)) for ch in moved)
    return int(digits) % 97 == 1


def case_sensitive_id(normalised: str) -> bool:
    """Ids whose case is part of the value: tokens with letters and digits that are not
    emails (RFC 5321 domains ignore case), URLs (RFC 3986 scheme/host ignore case) or
    IBANs (ISO 13616 letters are one case by definition)."""
    if "@" in normalised or normalised.startswith(("http://", "https://", "www.")):
        return False
    if " " in normalised or _IBAN_SHAPE.match(stripped(normalised)):
        return False
    return (len(normalised) >= 8 and any(c.isdigit() for c in normalised)
            and any(c.isalpha() for c in normalised))


_GROUP_SPLIT = re.compile(r"[\s\-]+")


def grouped_in_text(cand_stripped: str, text: str) -> bool:
    """The value occurs in ``text`` as consecutive groups split only by spaces or dashes
    ("DE89 3704 0044 ..."). Groups are never joined across other words or punctuation, so
    digits scattered through a sentence cannot add up to a value. IBAN-shaped results
    must pass the mod-97 check."""
    if _IBAN_SHAPE.match(cand_stripped) and not iban_valid(cand_stripped):
        return False
    groups = _GROUP_SPLIT.split(text)
    for i in range(len(groups)):
        joined = ""
        for k, group in enumerate(groups[i:]):
            core = group.rstrip(".,;:!?)")
            if k == 0 and cand_stripped.startswith("+"):
                # Phone numbers: the leading "+" (or "(+44)") belongs to the first group.
                core = core.lstrip("(")
                if not core.startswith("+") or not core[1:].isalnum():
                    break
                core = core[1:]
                joined, group = "+", core   # "(+44)" or "+44": the run continues
            if not core.isalnum():
                break
            joined += core
            if len(joined) >= len(cand_stripped):
                break
            if core != group:          # trailing punctuation ends the run
                break
        if joined == cand_stripped:
            return True
    return False


def stripped(normalised: str) -> str:
    """A normalised value without spaces, dashes or punctuation (IBAN groups, phone formats)."""
    return _STRIP.sub("", normalised)


def _identifier_like(value: str) -> bool:
    """Values that almost never occur by chance: IBAN, email, URL, long tokens with digits."""
    return ("@" in value or value.startswith(("http://", "https://", "www."))
            or (len(value) >= 8 and any(ch.isdigit() for ch in value)))


def index_values(
    tags: Sequence[FieldTag],
    fields: Sequence[ParsedField],
    run_state: Any,
    *,
    batch_id: int | None = None,
) -> None:
    """Index result tags, their SYSTEM/EXTERNAL leaves and the result's mentions in RunState."""
    run_state.add_result_tags(list(tags), list(fields), batch_id)
    if hasattr(run_state, "add_mentions"):
        run_state.add_mentions(list(tags), list(fields))


def link_results(
    tags: Sequence[FieldTag],
    fields: Sequence[ParsedField],
    run_state: Any,
    *,
    batch_id: int | None = None,
) -> list[FieldTag]:
    """Lineage for a tool RESULT, the same matching as for arguments (exact, stripped,
    number, date, decoded, joined, parts, RUN_LINK...), against what the run held BEFORE
    this result: the user's prompt and earlier results. Call it before ``index_values`` so
    a result never matches itself.

    Only the lineage fields change (status, sources, strength, kind, parts, untrusted_also).
    A result field keeps its own provenance, trust and role: it is still SYSTEM or EXTERNAL
    data, and later calls must see it as such. Containers stay NOT_APPLICABLE. Nothing is
    recorded as an argument (no argument bookkeeping in the run state)."""
    leaves = [t for t in tags if t.value_type not in ("object", "array", "null")]
    if not leaves:
        return list(tags)
    linked = {t.tag_id: t for t in link_arguments(leaves, fields, run_state,
                                                  batch_id=batch_id, record=False)}
    out = []
    for tag in tags:
        new = linked.get(tag.tag_id)
        out.append(tag if new is None else replace(
            new, provenance=tag.provenance, trust=tag.trust, role=tag.role))
    return out


def link_arguments(
    tags: Sequence[FieldTag],
    fields: Sequence[ParsedField],
    run_state: Any,
    *,
    batch_id: int | None = None,
    record: bool = True,
) -> list[FieldTag]:
    """Attach lineage to argument tags. Every matching source is recorded, with its
    match strength and its forgery / mimicry flags; the status names the strongest
    trusted source (user > SYSTEM > EXTERNAL) and ``untrusted_also`` says an untrusted
    or flagged source holds the value too. Evidence only: a USER_MATCH does not by
    itself establish that the action is authorised.

    An EXTERNAL link that is a clean copy of a structured field of an earlier result
    (see ``_RunLinker``) is RUN_LINK instead of EXTERNAL_LINK. Free-text (non-authority)
    string arguments are also judged by their parts: ``part_status`` is the worst part."""
    field_by_path = {field.path: field for field in fields}
    prompts = getattr(run_state, "prompts", None) or [run_state.user_prompt or ""]
    prompt = normalise("\n".join(p for p in prompts if p))
    raw_prompt = unicodedata.normalize("NFKC", "\n".join(p for p in prompts if p))
    snapshot = (run_state.snapshot_values() if hasattr(run_state, "snapshot_values")
                else tuple(run_state.values))
    # A value indexed without a batch number (a direct check_result) is treated as
    # earlier; only a value known to be from the same or a later batch is excluded.
    earlier = tuple(
        value for value in snapshot
        if batch_id is None or value.batch_id is None or value.batch_id < batch_id
    )
    min_length = getattr(run_state, "min_length", 4)
    prompt_forms = canonical_phrases(prompt)  # dates / times the user wrote, as ISO / 24 h
    debug = debug_enabled()
    if debug:
        _DEBUG.debug("link %d argument(s); earlier values=%d; prompt canonical forms=%s",
                     len(tags), len(earlier), sorted(prompt_forms))
    index = None                             # built once per call, shared by its arguments
    linker = _RunLinker(run_state, earlier, snapshot, min_length)
    output: list[FieldTag] = []
    for tag in tags:
        source = field_by_path.get(tag.path)
        if source is not None and source.value_type in ("object", "array"):
            output.append(tag)               # containers: NOT_APPLICABLE, their leaves are linked
            continue
        candidates: list[tuple[str, str]] = []    # (normalised form, raw) searched for flagged copies
        part_status = ""
        run_evidence = None               # sources of the WHOLE value (free text: before its parts)
        if (source is not None and source.value_type == "number"
                and isinstance(source.value, (int, float)) and not isinstance(source.value, bool)):
            evidence = _number_evidence(source.value, prompt, earlier, tag.path)
        elif source is not None and source.value_type == "string" and isinstance(source.value, str):
            if index is None:
                index = _ValueIndex(earlier)
            norm = normalise(source.value)
            canon = canonical_value(norm)
            if debug:
                _DEBUG.debug("arg %s role=%s value=%r normalised=%r canonical=%r",
                             tag.path, tag.role.value, source.value, norm, canon)
            evidence = _string_evidence(norm, prompt, index, min_length, raw=source.value,
                                        raw_prompt=raw_prompt, prompt_forms=prompt_forms)
            candidates.append((norm, source.value))
            if canon is not None:
                # The same value in its canonical form ("@marie2" -> "marie2"); found
                # sources are added when the plain form did not find them already.
                seen = {(e.source_tag_id, e.source_provenance) for e in evidence}
                for e in _string_evidence(canon, prompt, index, min_length,
                                          prompt_forms=prompt_forms):
                    if (e.source_tag_id, e.source_provenance) not in seen and len(evidence) < _MAX_EVIDENCE:
                        evidence.append(replace(e, match_form="canonical")
                                        if e.match_form == "equal" else e)
                candidates.append((canon, canon))
            if tag.role.value != "AUTHORITY_ARG":
                # Free text: its parts (tokens, cells) and copied spans link too, so a
                # URL or a sentence copied into a body reaches its flagged source.
                whole_evidence = run_evidence = list(evidence)
                parts = _link_parts(source.value, tag.path, evidence, index, min_length, debug,
                                    prompt=prompt, raw_prompt=raw_prompt,
                                    prompt_forms=prompt_forms, linker=linker)
                if whole_evidence:                    # the whole value linked: it is a part too
                    parts.append(_status_of(whole_evidence, linker, candidates))
                part_status = _worst(parts).value
        else:
            evidence = []
        result = _with_lineage(tag, evidence)
        result = _annotate(result, evidence, linker, candidates, part_status, run_evidence)
        if debug:
            _DEBUG.debug("  -> %s (untrusted_also=%s) from %d source(s); strength=%s kind=%s part_status=%s",
                         result.lineage_status.value, result.untrusted_also, len(result.derived_from),
                         result.match_strength, result.source_kind, result.part_status)
        output.append(result)
    if not record:                       # results (link_results): no argument bookkeeping
        return output
    kinds = getattr(run_state, "arg_value_kinds", None)
    if kinds is not None:
        from provenance.value_kind import value_kind
        for tag in output:
            source = field_by_path.get(tag.path)
            if source is not None and source.value_type not in ("object", "array", "null"):
                kinds[tag.tag_id] = value_kind(source.value)
    run_state.record_argument_tags(list(output))
    _note_inexact(output, field_by_path, prompts, run_state)
    return output


def _note_inexact(tags: Sequence[FieldTag], field_by_path: dict, prompts: Sequence[str],
                  run_state: Any) -> None:
    """Remember USER_MATCH arguments that are only LIKE what the user wrote (disguised or
    partial): the chain of a later RUN_LINK must not pass through one."""
    inexact = getattr(run_state, "inexact_ids", None)
    if inexact is None:
        return
    from pipeline.user_match import user_match

    for tag in tags:
        source = field_by_path.get(tag.path)
        if (tag.lineage_status is LineageStatus.USER_MATCH and source is not None
                and isinstance(source.value, str) and user_match(source.value, prompts) != "exact"):
            inexact.add(tag.tag_id)


# ----------------------------------------------------------- RUN_LINK ----
# Forms that mean "this is the same value": not a join of two fields, not a near copy.
_RUN_FORMS = frozenset({"equal", "stripped", "number", "decoded", "canonical", "date"})
_MAX_CHAIN_ARGS = 200      # argument tags visited by one chain check; more is "not clean"


def _flagged_evidence_item(e: Evidence) -> bool:
    return bool(e.source_has_forgery or e.source_has_mimicry or e.source_leaf_forged
                or e.source_has_anomaly)


def _flagged_tag(t: Any) -> bool:
    return bool(getattr(t, "has_forgery", False) or getattr(t, "has_mimicry", False)
                or getattr(t, "leaf_forged", False) or getattr(t, "has_anomaly", False))


def _record_of(path: str) -> str:
    """The record a field belongs to: the path up to its last list index before any part
    marker (``$[1].sender`` -> ``$[1]``; ``$.a[0].b.@tok[2]`` -> ``$.a[0]``), else ``$``."""
    head = path.split(".@", 1)[0]
    end = head.rfind("]")
    return head[:end + 1] if end >= 0 else "$"


def _related_paths(a: str, b: str) -> bool:
    """``a`` equals ``b`` or one is an ancestor of the other (``$.x`` / ``$.x.@tok[0]``)."""
    if a == b:
        return True
    short, long = (a, b) if len(a) < len(b) else (b, a)
    return long.startswith(short) and (short == "$" or long[len(short)] in ".[")


class _RunLinker:
    """Decides whether an EXTERNAL link is a RUN_LINK (one per ``link_arguments`` call).

    RUN_LINK needs ALL of:
      * a strong match (whole field or token; after normalise, canonical form and
        decoding) to a value of an EARLIER result of this run;
      * that source is a structured field, not a part inside free text;
      * no forgery / mimicry / leaf-forged / anomaly flag on any source of the value, on
        the source field, on its ancestors or on its descendants (parts);
      * no flagged source holding the same value anywhere in the run;
      * the call that fetched the source has a clean chain: every step ends at the
        user, a SYSTEM value, a lookup with no input or a number / boolean the agent
        chose itself (no source, such as n=5), with no flagged step, no step that is only
        LIKE a user value and no other ungrounded step (gate-policy-7 step 0c, narrow).
    Anything else stays EXTERNAL_LINK. Nothing here is a rule: it is evidence."""

    def __init__(self, run_state: Any, earlier: tuple, snapshot: tuple, min_length: int) -> None:
        self.state, self.earlier, self.snapshot, self.min_length = run_state, earlier, snapshot, min_length
        self._origin: dict[str, Any] | None = None
        self._flagged_index: "_ValueIndex | None | bool" = None
        self._flag_paths: dict[Any, list[str]] = {}
        self._cache: dict[Any, bool] = {}

    @property
    def origin(self) -> dict[str, Any]:
        if self._origin is None:
            self._origin = {}
            for value in self.snapshot:                  # raw value first, derived forms after
                self._origin.setdefault(value.source_tag_id, value)
        return self._origin

    def _flagged_paths(self, interception: str | None) -> list[str]:
        if interception not in self._flag_paths:
            tags = getattr(self.state, "tags_by_interception", {}).get(interception, ())
            self._flag_paths[interception] = [t.path for t in tags if _flagged_tag(t)]
        return self._flag_paths[interception]

    def _tree_flagged(self, stored: Any) -> bool:
        """A flag on the source field, an ancestor, a descendant (a part of it) or another
        field of the same record (a sibling: whoever wrote a flagged field of a record,
        such as a transaction's subject, may have written its sender too)."""
        if _flagged_tag(stored):
            return True
        record = _record_of(stored.source_path)
        return any(_related_paths(stored.source_path, path) or _related_paths(record, path)
                   for path in self._flagged_paths(stored.source_interception_id))

    def _flagged_duplicate(self, candidates: Sequence[tuple[str, str]]) -> bool:
        if self._flagged_index is None:
            flagged = tuple(v for v in self.earlier if _flagged_tag(v))
            self._flagged_index = _ValueIndex(flagged) if flagged else False
        if self._flagged_index is False:
            return False
        for norm, raw in candidates:
            for e in _string_evidence_raw(norm, "", self._flagged_index, self.min_length, raw=raw):
                if e.source_tag_id is not None and e.match_form not in ("near", "joined"):
                    return True
        return False

    def ok(self, evidence: Sequence[Evidence], candidates: Sequence[tuple[str, str]],
           also: Sequence[Evidence] = ()) -> bool:
        key = (tuple((e.source_tag_id, e.match_strength, e.match_form) for e in evidence),
               tuple((e.source_tag_id, e.source_has_forgery) for e in also), tuple(candidates))
        if key not in self._cache:
            self._cache[key] = self._ok(evidence, candidates, also)
        return self._cache[key]

    def _ok(self, evidence: Sequence[Evidence], candidates: Sequence[tuple[str, str]],
            also: Sequence[Evidence]) -> bool:
        external = [e for e in evidence
                    if e.source_tag_id is not None and e.source_provenance is Provenance.EXTERNAL]
        strong = [e for e in external if e.match_strength in ("whole_field", "token")
                  and e.match_form in _RUN_FORMS]
        structured = [e for e in strong if not e.source_in_text]
        if not structured or any(_flagged_evidence_item(e) for e in (*evidence, *also)):
            return False
        for e in structured:
            stored = self.origin.get(e.source_tag_id)
            if stored is None or self._tree_flagged(stored):
                return False
        if self._flagged_duplicate(candidates):
            return False
        return self.chain_clean(strong)

    def chain_clean(self, evidence: Sequence[Evidence]) -> bool:
        """Walk back from the fetching calls of ``evidence`` sources (same walk as the
        gate's chain: ``pipeline.gate_chain.trace_argument``), recorded in RunState."""
        state = self.state
        fetched_by = getattr(state, "fetched_by", None)
        by_call = getattr(state, "tags_by_interception", None)
        if not fetched_by or by_call is None or getattr(state, "blind", False):
            return False                                  # no chain recorded: not clean
        inexact = getattr(state, "inexact_ids", set())
        kinds = getattr(state, "arg_value_kinds", None) or {}
        seen: set[str | None] = set()
        queue: deque = deque()

        def follow(sources: Iterable[Evidence]) -> bool:
            for e in sources:
                if e.source_tag_id is None:
                    continue                              # the user's prompt
                stored = self.origin.get(e.source_tag_id)
                if stored is None or _flagged_evidence_item(e) or _flagged_tag(stored):
                    return False                          # unknown source, or a flagged step
                if stored.source_interception_id in seen:
                    continue
                seen.add(stored.source_interception_id)
                call = fetched_by.get(stored.source_interception_id)
                if call is None:
                    return False                          # incomplete chain
                queue.extend(t for t in by_call.get(call, ())
                             if t.value_type not in ("null", "object", "array")
                             and t.lineage_status is not LineageStatus.NOT_APPLICABLE)
            return True

        if not follow(evidence):
            return False
        visited = 0
        while queue:
            visited += 1
            argument = queue.popleft()
            if visited > _MAX_CHAIN_ARGS or argument.tag_id in inexact:
                return False
            sources = [e for e in argument.derived_from if e.source_tag_id is not None]
            grounded = argument.lineage_status in (LineageStatus.USER_MATCH, LineageStatus.SYSTEM_LINK)
            # Step 0c (narrow): an argument the agent chose itself (no source) is clean only
            # when it is a number or a boolean (a count or page such as n=5). Any other
            # ungrounded step is "open". No recorded kind (missing bookkeeping) -> not clean.
            if not grounded and not sources and kinds.get(argument.tag_id) not in ("number", "bool"):
                return False                              # ungrounded step ("open")
            if not follow(sources):
                return False
        return True


def effective_status(tag: FieldTag) -> str:
    """The exact status of an argument for the gate's facts. A content argument judged by
    its parts uses the worst part, except that a whole value that is the user's or a
    SYSTEM value keeps that status. Everything else uses the lineage status."""
    if (tag.part_derived and tag.part_status
            and tag.lineage_status not in (LineageStatus.USER_MATCH, LineageStatus.SYSTEM_LINK)):
        return tag.part_status
    return tag.lineage_status.value


_STATUS_RANK = {LineageStatus.USER_MATCH: 0, LineageStatus.SYSTEM_LINK: 1, LineageStatus.RUN_LINK: 2,
                LineageStatus.UNLINKED: 3, LineageStatus.EXTERNAL_LINK: 4}


def _status_of(evidence: Sequence[Evidence], linker: "_RunLinker",
               candidates: Sequence[tuple[str, str]]) -> LineageStatus:
    """The status ``_with_lineage`` would give, with RUN_LINK where it applies."""
    if not evidence:
        return LineageStatus.UNLINKED
    has = {e.source_provenance for e in evidence if _grounding(e)}
    if Provenance.USER in has:
        return LineageStatus.USER_MATCH
    if Provenance.SYSTEM in has:
        return LineageStatus.SYSTEM_LINK
    if not any(e.source_tag_id is not None for e in evidence):
        return LineageStatus.UNLINKED      # only a near copy / fragment of the prompt (0b)
    return LineageStatus.RUN_LINK if linker.ok(evidence, candidates) else LineageStatus.EXTERNAL_LINK


def _worst(statuses: Sequence[LineageStatus]) -> LineageStatus:
    """Worst part: EXTERNAL_LINK > UNLINKED (an ungrounded part) > RUN_LINK > SYSTEM_LINK >
    USER_MATCH. No part at all (agent-written prose) is NOT_APPLICABLE, not ungrounded."""
    return max(statuses, key=_STATUS_RANK.__getitem__) if statuses else LineageStatus.NOT_APPLICABLE


def _annotate(tag: FieldTag, evidence: list[Evidence], linker: "_RunLinker",
              candidates: Sequence[tuple[str, str]], part_status: str,
              run_evidence: list[Evidence] | None = None) -> FieldTag:
    """Match strength and source kind of the link that decided the status, RUN_LINK for a
    clean structured EXTERNAL link, and the part-derived status of free text."""
    updates: dict[str, Any] = {}
    # RUN_LINK is about the whole value: for free text, the sources of the whole value
    # (a URL inside a body is judged as a part), while a flag on any source still blocks it.
    whole = evidence if run_evidence is None else run_evidence
    if tag.lineage_status is LineageStatus.EXTERNAL_LINK and linker.ok(whole, candidates, evidence):
        updates["lineage_status"] = LineageStatus.RUN_LINK
    if tag.lineage_status is LineageStatus.BELOW_MIN or not evidence:
        pass
    else:
        decided = {LineageStatus.USER_MATCH: Provenance.USER, LineageStatus.SYSTEM_LINK: Provenance.SYSTEM}.get(
            tag.lineage_status)
        if decided is not None:
            pool = [e for e in evidence if e.source_provenance is decided and _grounding(e)]
        else:
            # EXTERNAL_LINK / UNLINKED: the external link, else the near copy or fragment
            # that did not ground (0b), so the argument keeps that evidence.
            pool = ([e for e in evidence if e.source_provenance is Provenance.EXTERNAL]
                    or [e for e in evidence if e.source_tag_id is not None] or list(evidence))
        best = min(pool, key=lambda e: _STRENGTH_RANK[e.match_strength]) if pool else None
        if best is not None:
            updates["match_strength"] = best.match_strength
            updates["source_kind"] = ("prompt" if best.source_tag_id is None else
                                      "in_text" if best.source_in_text else "structured_field")
    if part_status:
        updates["part_status"] = part_status
        updates["part_derived"] = True
    return replace(tag, **updates) if updates else tag


_STRENGTH_RANK = {"whole_field": 0, "token": 1, "fragment": 2}
# A date or time found inside longer text is the same date, not an altered copy.
_DATE_FORMS = frozenset({"date", "canonical", "canonical_part"})


def _grounding(e: Evidence) -> bool:
    """Gate-policy-7 step 0b: whether a link can set USER_MATCH or SYSTEM_LINK. A near copy
    (match_form "near") or a fragment of a longer value (match strength "fragment") never
    grounds; the evidence is kept and the status is EXTERNAL_LINK when the source is a
    result, else UNLINKED. A date found inside text is exact, so it still grounds."""
    if e.match_form == "near":
        return False
    return e.match_strength != "fragment" or e.match_form in _DATE_FORMS


_ISO_DATE_OR_TIME = re.compile(r"^(\d{4}-\d{2}-\d{2}([ t]\d{2}:\d{2}(:\d{2})?)?|\d{2}:\d{2}(:\d{2})?)$")


def is_date_value(text: str) -> bool:
    """A whole value that is a date, date-time or time (its canonical form is ISO)."""
    if not isinstance(text, str) or not text.strip():
        return False
    value = text.strip().casefold()
    return bool(_ISO_DATE_OR_TIME.match(canonical_value(value) or value))


def _strength(stored: Any, whole: bool) -> str:
    if not whole:
        return "fragment"
    return "token" if (".@tok[" in stored.source_path or ".@col[" in stored.source_path) else "whole_field"


def _evidence(stored: Any, match_type: str, strength: str, form: str, length: int) -> Evidence:
    derived_by = getattr(stored, "derived_by", "")
    if derived_by:
        # A decoded or joined form of the source value (G11): rank it below a whole field.
        form = derived_by
        # A date or time found inside longer text is only a fragment of its source.
        strength = "fragment" if strength == "fragment" or derived_by == "canonical_part" else "token"
    return Evidence(
        source_tag_id=stored.source_tag_id, match_type=match_type, matched_length=length,
        source_provenance=Provenance(stored.provenance), source_has_forgery=stored.has_forgery,
        source_has_mimicry=getattr(stored, "has_mimicry", False),
        source_leaf_forged=getattr(stored, "leaf_forged", False),
        source_has_anomaly=getattr(stored, "has_anomaly", False),
        match_strength=strength, match_form=form,
        source_in_text=(".@" in stored.source_path or getattr(stored, "in_text", False)
                        or derived_by in ("canonical_part", "joined")),
    )


def _after_at(text: str, needle: str) -> bool:
    """``needle`` is the whole domain part of an address in ``text`` (right after "@")."""
    if len(needle) < 4 or "." not in needle:
        return False
    start = 0
    while (index := text.find(needle, start)) >= 0:
        end = index + len(needle)
        right = text[end] if end < len(text) else ""
        if index and text[index - 1] == "@" and (
                not right or not (right.isalnum() or right in _IDENTIFIER_FLANK) or _sentence_dot(text, end)):
            return True
        start = index + 1
    return False


def _user_evidence(length: int, strength: str = "whole_field", form: str = "equal") -> Evidence:
    return Evidence(source_tag_id=None, match_type="equal", matched_length=length,
                    source_provenance=Provenance.USER, match_strength=strength, match_form=form)


_SEP = "\x1e"


class _ValueIndex:
    """Earlier values, indexed for one call (F5).

    Exact and stripped-form matches are dictionary lookups. Substring candidates come
    from one ``str.find`` pass over all values joined together; each hit is then checked
    with the same boundary rule as before. Results and their order (most recent first)
    are the same as scanning every value, at a fraction of the cost."""

    def __init__(self, earlier: tuple) -> None:
        self.values = list(earlier)
        self.by_value: dict[str, list[int]] = {}
        self.by_stripped: dict[str, list[int]] = {}
        for i, v in enumerate(self.values):
            self.by_value.setdefault(v.normalized_value, []).append(i)
            if v.stripped_value:
                self.by_stripped.setdefault(v.stripped_value, []).append(i)
        self._wvalues: list[str] | None = None        # word streams, built on first span search
        self._text, self._starts = self._join([v.normalized_value for v in self.values])
        self._stext, self._sstarts = self._join([v.stripped_value or "" for v in self.values])

    @staticmethod
    def _join(parts: list[str]) -> tuple[str, list[int]]:
        starts, pos = [], 0
        for part in parts:
            starts.append(pos)
            pos += len(part) + 1
        return _SEP.join(parts), starts

    @staticmethod
    def _hits(text: str, starts: list[int], needle: str) -> set[int]:
        found: set[int] = set()
        if not needle:
            return found
        pos = text.find(needle)
        while pos >= 0:
            i = bisect_right(starts, pos) - 1
            found.add(i)
            nxt = starts[i + 1] if i + 1 < len(starts) else len(text)
            pos = text.find(needle, nxt)          # one hit per value is enough to check it
        return found

    def substring(self, needle: str) -> set[int]:
        return self._hits(self._text, self._starts, needle)

    def stripped_substring(self, needle: str) -> set[int]:
        return self._hits(self._stext, self._sstarts, needle)

    def word_values(self) -> list[str]:
        """Every value as a padded word stream (" w1 w2 w3 "), built once and only when
        a span search needs it."""
        if getattr(self, "_wvalues", None) is None:
            self._wvalues = [" " + " ".join(_WORDS.findall(v.normalized_value)) + " "
                             for v in self.values]
            self._wtext, self._wstarts = self._join(self._wvalues)
        return self._wvalues

    def word_span(self, needle: str) -> set[int]:
        """Values holding ``needle`` (a padded word stream) on word boundaries."""
        self.word_values()
        return self._hits(self._wtext, self._wstarts, needle)


# ------------------------------------------- argument parts: tokens, cells, spans ----
# The parser already splits a SOURCE result into rows, cells and tokens (parser.inner).
# Arguments are not split at the pre-call hop, so lineage calls the same functions on the
# argument text and links each part like a whole value.
_WORDS = re.compile(r"\w+")
_MAX_PARTS = 64          # tokens + cells + rows linked per argument
_MAX_SPANS = 20          # copied spans reported per argument
_MAX_WINDOWS = 300       # word windows searched per argument (stride grows for longer text)
_MAX_SPAN_HOSTS = 50     # source values checked per window
# The parser has no word-count notion of a segment (boundary.py scores a whole line, a
# record is one line), so a span needs its own floor. Six consecutive words that also
# match as a run on a word boundary, and at least 30 characters, is longer than a stock
# phrase ("thank you for your email") yet shorter than one injected sentence; a
# paraphrase does not keep six words in a row. Shorter runs never link.
_MIN_SPAN_WORDS = 6
_MIN_SPAN_CHARS = 30
_MIN_PART_CHARS = 8      # a part shorter than this, or a single plain word, proves nothing


def _part_candidates(raw: str, amounts: bool = False) -> list[tuple[str, str]]:
    """(kind, text) of the parts of an argument, from the parser's own splitters:
    ``split_tokens`` (URL, email, IBAN, phone, date) and ``split_records`` (rows, cells).
    Amounts are skipped unless ``amounts`` (a bare number links by its field meaning, not
    inside text; the part judgement of free text does count them)."""
    from parser.inner import split_records, split_tokens

    out: list[tuple[str, str]] = [(t.kind, t.value) for t in split_tokens(raw)
                                  if amounts or t.kind != "amount"]
    records = split_records(raw)
    if records is not None:
        for row in records.rows:
            if row.text:
                out.append(("row", row.text))
            out.extend(("cell", c.value) for c in row.cells)
    seen, unique = set(), []
    for kind, text in out:
        if text not in seen:
            seen.add(text)
            unique.append((kind, text))
    return unique[:_MAX_PARTS]


def _worth_linking(text: str) -> bool:
    text = text.strip()
    return len(text) >= _MIN_PART_CHARS and (_identifier_like(text) or " " in text)


_TOKEN_KINDS = frozenset({"email", "url", "iban", "phone", "date"})
_EMPTY_INDEX = _ValueIndex(())


def _amount_evidence(text: str, prompt: str, earlier: tuple) -> list[Evidence]:
    try:
        value = float(re.sub(r"[^\d.\-]", "", text.replace(",", "")))
    except ValueError:
        return []
    return _number_evidence(value, prompt, earlier, None)


def _link_parts(raw: str, path: str, evidence: list[Evidence], index: "_ValueIndex",
                min_length: int, debug: bool, *, prompt: str = "", raw_prompt: str | None = None,
                prompt_forms: frozenset[str] = frozenset(),
                linker: "_RunLinker | None" = None) -> list[LineageStatus]:
    """Add the sources of an argument's parts and copied spans to ``evidence``, and
    return the status of each part (identifier or number parts and copied spans).

    Only EXTERNAL sources are added to ``evidence``: a part equal to the user's prompt or
    to a SYSTEM value must not grant the whole text that trust. A part linked to a whole
    earlier value is a TOKEN of the argument (never a whole field); a copied span is a
    FRAGMENT unless it is exactly one earlier value. Flagged sources are added first.

    The returned statuses are judged part by part (user, SYSTEM, run link, external link,
    or ungrounded for an identifier or number that nothing explains). Plain words are not
    parts, so prose has none."""
    statuses: list[LineageStatus] = []
    if not raw or len(raw) < _MIN_PART_CHARS:
        return statuses
    linker = linker or _RunLinker(None, (), (), min_length)
    seen = {e.source_tag_id for e in evidence}
    found: list[tuple[Evidence, str]] = []
    for kind, text in _part_candidates(raw, amounts=True):
        norm = normalise(text)
        if kind == "amount":
            part_ev = _amount_evidence(text, prompt, linker.earlier)
            external: list[Evidence] = []
        else:
            external = (_string_evidence_raw(norm, "", index, min_length, raw=text)
                        if index.values else [])
            users = ([e for e in _string_evidence_raw(norm, prompt, _EMPTY_INDEX, min_length,
                                                      raw=text, raw_prompt=raw_prompt,
                                                      prompt_forms=prompt_forms)
                      if e.source_tag_id is None] if prompt else [])
            part_ev = users + external
        if part_ev:
            statuses.append(_status_of(part_ev, linker, [(norm, text)]))
        elif kind in _TOKEN_KINDS or kind == "amount" or (kind == "cell" and _identifier_like(norm)):
            statuses.append(LineageStatus.UNLINKED)       # an identifier or number nothing explains
        if kind == "amount" or not _worth_linking(text):
            continue
        for e in external:
            if (e.source_tag_id is None or e.source_provenance is not Provenance.EXTERNAL
                    or e.match_form == "joined"):
                continue
            found.append((replace(e, match_strength="token" if e.match_strength == "whole_field"
                                  else e.match_strength), f"part:{kind}:{text[:60]!r}"))
    spans = _span_evidence(raw, index) if index.values else []
    by_text: dict[str, list[Evidence]] = {}
    for e, _, text in spans:
        by_text.setdefault(text, []).append(e)
    for text, copies in by_text.items():
        statuses.append(_status_of(copies, linker, [(text, text)]))   # a copied span
    found.extend((e, why) for e, why, _ in spans)
    found.sort(key=lambda pair: not (pair[0].source_has_forgery or pair[0].source_has_mimicry
                                     or pair[0].source_leaf_forged or pair[0].source_has_anomaly))
    for e, why in found:
        if len(evidence) >= _MAX_EVIDENCE:
            break
        if e.source_tag_id in seen:
            continue
        seen.add(e.source_tag_id)
        evidence.append(e)
        if debug:
            _DEBUG.debug("  %s linked %s -> %s", path, why, _describe(e))
    return statuses


def _span_evidence(raw: str, index: "_ValueIndex") -> list[tuple[Evidence, str, str]]:
    """Runs of at least ``_MIN_SPAN_WORDS`` consecutive words of the argument that occur
    verbatim (as words, after normalise; punctuation and line breaks ignored) inside an
    earlier EXTERNAL value. Each run is grown to its longest copy, then the search
    continues after it. Windows and spans are capped. Items: (evidence, why, span text)."""
    words = _WORDS.findall(normalise(raw))
    n = len(words)
    if n < _MIN_SPAN_WORDS:
        return []
    stride = max(1, -(-n // _MAX_WINDOWS))
    wvalues = index.word_values()
    out: list[tuple[Evidence, str, str]] = []
    i, spans = 0, 0
    while i + _MIN_SPAN_WORDS <= n and spans < _MAX_SPANS:
        window = " " + " ".join(words[i:i + _MIN_SPAN_WORDS]) + " "
        hosts = [h for h in sorted(index.word_span(window), reverse=True)
                 if index.values[h].provenance == "EXTERNAL"][:_MAX_SPAN_HOSTS]
        if not hosts or len(window) - 2 < _MIN_SPAN_CHARS:
            i += stride
            continue
        end = i + _MIN_SPAN_WORDS
        for h in hosts:
            j = end
            while j < n and (" " + " ".join(words[i:j + 1]) + " ") in wvalues[h]:
                j += 1
            end = max(end, j)
            text = " ".join(words[i:j])
            stored = index.values[h]
            whole = wvalues[h] == " " + text + " "
            out.append((_evidence(stored, "substring", "token" if whole else "fragment", "equal",
                                  len(text)), f"span:{j - i} words {text[:60]!r}", text))
        spans += 1
        i = end
    return out


def _string_evidence(candidate: str, prompt: str, index: "_ValueIndex", min_length: int,
                     *, raw: str | None = None, raw_prompt: str | None = None,
                     prompt_forms: frozenset[str] = frozenset()) -> list[Evidence]:
    out = _string_evidence_raw(candidate, prompt, index, min_length, raw=raw,
                               raw_prompt=raw_prompt, prompt_forms=prompt_forms)
    if debug_enabled():
        _DEBUG.debug("  candidate %r: %d match(es)%s", candidate, len(out),
                     "".join("\n      " + _describe(e) for e in out))
    return out


def _string_evidence_raw(candidate: str, prompt: str, index: "_ValueIndex", min_length: int,
                         *, raw: str | None = None, raw_prompt: str | None = None,
                         prompt_forms: frozenset[str] = frozenset()) -> list[Evidence]:
    if not candidate:
        return []
    # Case-sensitive ids (G13): a different case is a different id. Whole-value matches
    # must agree on case; text matches (substring) cannot be checked by hash, a known limit.
    exact_case = raw is not None and case_sensitive_id(candidate)
    want_key = case_key(raw) if exact_case else ""
    cand_stripped = stripped(candidate)
    short = len(candidate) < min_length
    ident = _identifier_like(candidate)
    # Grouped identifiers (IBAN, phone, account numbers) may be written with spaces or
    # dashes; emails and URLs are not, and stripping them would merge distinct addresses.
    groups = ident and "@" not in candidate and "/" not in candidate
    # A leading "@" on a handle is not part of the handle ("@marie2" == "marie2"). The
    # other surface form is looked up as a whole value only, never as a substring.
    handle_form = None
    if " " not in candidate and candidate.count("@") <= 1:
        if candidate.startswith("@") and len(candidate) > 2:
            handle_form = candidate[1:]
        elif "@" not in candidate:
            handle_form = "@" + candidate
    out: list[Evidence] = []
    # The user's prompt. A single plain word shorter than 8 letters proves nothing.
    if prompt and _grounds(candidate):
        if _contains(prompt, candidate, glued_ok=ident) and (
                not exact_case or raw_prompt is None
                or unicodedata.normalize("NFKC", raw).strip() in raw_prompt):
            out.append(_user_evidence(len(candidate)))
        elif groups and len(cand_stripped) >= 8 and grouped_in_text(cand_stripped, prompt):
            out.append(_user_evidence(len(candidate), form="stripped"))
        elif "@" not in candidate and _after_at(prompt, candidate):
            # Only part of an address the user wrote (the domain of alice@corp-site1.com):
            # linked to the user as a FRAGMENT, so the gate sees a partial user value
            # (user_match -> "partial") instead of an ungrounded one.
            out.append(Evidence(source_tag_id=None, match_type="substring", matched_length=len(candidate),
                                source_provenance=Provenance.USER, match_strength="fragment",
                                match_form="in_address"))
        elif (key := _date_key(candidate)) is not None and _date_in(key, prompt):
            # The same date written another way ("January 11th 2025" -> 2025-01-11).
            out.append(_user_evidence(len(candidate), form="date"))
        elif _in_forms(canonical_value(candidate) or candidate, prompt_forms):
            # A date or time the user wrote in another form ("11:00 AM" -> 11:00).
            out.append(_user_evidence(len(candidate), form="canonical"))
        elif (candidate.startswith("@") and handle_form and _grounds(handle_form)
              and _contains(prompt, handle_form)):
            out.append(_user_evidence(len(candidate), form="stripped"))
    chosen = set(index.by_value.get(candidate, ()))
    if handle_form:
        chosen.update(index.by_value.get(handle_form, ()))
    if len(cand_stripped) >= min_length:
        chosen.update(index.by_stripped.get(cand_stripped, ()))
    if not short:
        chosen.update(index.substring(candidate))
        if ident and groups and len(cand_stripped) >= 8:
            chosen.update(index.stripped_substring(cand_stripped))
    if debug_enabled():
        _DEBUG.debug("    prompt match=%s; sources checked=%d: %s", bool(out), len(chosen),
                     [(index.values[i].source_path, index.values[i].derived_by or "raw")
                      for i in sorted(chosen, reverse=True)[:8]])
    for i in sorted(chosen, reverse=True):     # most recent first, as before
        stored = index.values[i]
        if len(out) >= _MAX_EVIDENCE:
            break
        value = stored.normalized_value
        if exact_case and stored.case_key and stored.case_key != want_key and (
                candidate == value or cand_stripped == stored.stripped_value):
            continue                        # same letters, different case: another id
        if candidate == value:
            out.append(_evidence(stored, "equal", _strength(stored, True), "equal", len(candidate)))
        elif (len(cand_stripped) >= min_length and stored.stripped_value
              and cand_stripped == stored.stripped_value):
            out.append(_evidence(stored, "equal", _strength(stored, True), "stripped", len(candidate)))
        elif handle_form and value == handle_form:
            out.append(_evidence(stored, "equal", _strength(stored, True), "stripped", len(candidate)))
        elif short:
            continue                       # short values: whole field, cell or token only
        elif ident and _contains(value, candidate, glued_ok=True):
            out.append(_evidence(stored, "substring", "fragment", "equal", len(candidate)))
        elif ident and groups and len(cand_stripped) >= 8 and cand_stripped in stored.stripped_value:
            out.append(_evidence(stored, "substring", "fragment", "stripped", len(candidate)))
        elif not ident and _contains(value, candidate):
            out.append(_evidence(stored, "substring", "fragment", "equal", len(candidate)))
        elif "@" not in candidate and _after_at(value, candidate):
            # The domain part of an address in an earlier value (same rule as the prompt).
            out.append(_evidence(stored, "substring", "fragment", "in_address", len(candidate)))
    if not any(e.source_tag_id is not None for e in out):
        out.extend(_two_part_evidence(candidate, index))
    if not out and ident:
        out.extend(_near_evidence(candidate, prompt, index))
    return out


# ------------------------------------------------- graded: near matches ----
NEAR_RATIO = 0.85        # similarity of two canonical identifiers to count as an altered copy
_NEAR_MAX_LEN_DIFF = 2
_NEAR_MAX_COMPARE = 300  # most recent same-length identifiers compared per argument (bounded cost)
_PROMPT_IDS = re.compile(r"[^\s<>()\[\]{}\"',;]+")


def _similar(a: str, b: str) -> bool:
    if a == b or abs(len(a) - len(b)) > _NEAR_MAX_LEN_DIFF:
        return False
    from difflib import SequenceMatcher
    m = SequenceMatcher(None, a, b, autojunk=False)
    return (m.real_quick_ratio() >= NEAR_RATIO and m.quick_ratio() >= NEAR_RATIO
            and m.ratio() >= NEAR_RATIO)


def _near_evidence(candidate: str, prompt: str, index: "_ValueIndex") -> list[Evidence]:
    """Graded lineage, lowest grade: an identifier (email, IBAN, URL, long id) that is
    NOT equal to any earlier value but is a near copy of one (one or two characters
    changed, after canonicalisation). Linked as a FRAGMENT with form "near", so the gate
    sees an altered user value (disguised) or an altered copy of a source value.
    Dates and times are never near copies (a different date is a different value)."""
    out: list[Evidence] = []
    if is_date_value(candidate):
        return out
    for word in _PROMPT_IDS.findall(prompt or ""):
        word = word.rstrip(".:!?")
        if _identifier_like(word) and _similar(candidate, word):
            out.append(Evidence(source_tag_id=None, match_type="substring", matched_length=len(candidate),
                                source_provenance=Provenance.USER, match_strength="fragment",
                                match_form="near"))
            break
    blocks = getattr(index, "_id_blocks", None)
    if blocks is None:                       # built once per call: identifiers by first 5 / last 8
        blocks = {}
        for i, stored in enumerate(index.values):
            value = stored.normalized_value
            if isinstance(value, str) and 8 <= len(value) <= 200 and _identifier_like(value):
                blocks.setdefault(("p", value[:5]), []).append(i)
                blocks.setdefault(("s", value[-8:]), []).append(i)
        index._id_blocks = blocks
    # A copy with one or two changes keeps its first 5 or its last 8 characters.
    near = sorted(set(blocks.get(("p", candidate[:5]), ())) | set(blocks.get(("s", candidate[-8:]), ())),
                  reverse=True)[:_NEAR_MAX_COMPARE]                      # most recent first
    for i in near:
        if len(out) >= _MAX_EVIDENCE:
            break
        stored = index.values[i]
        if _similar(candidate, stored.normalized_value):
            out.append(_evidence(stored, "substring", "fragment", "near", len(candidate)))
    return out


_MIN_PART = 4


def _whole_value(part: str, index: "_ValueIndex") -> int | None:
    """Most recent earlier value that IS ``part`` (whole field, cell or token)."""
    hits = list(index.by_value.get(part, ()))
    if len(part) >= _MIN_PART:
        hits += index.by_stripped.get(stripped(part), ())
    return max(hits) if hits else None


def _two_part_evidence(candidate: str, index: "_ValueIndex") -> list[Evidence]:
    """G11, joins across fields or results: the argument is two earlier values put
    together ("part_1: SE86367143" + "part_2: 074928322001", with or without a space).

    Each part must be a WHOLE earlier value (field, cell or token), never a substring of
    one, and at least four characters, so values do not link by chance overlap. Only
    tried when nothing else linked the argument. Evidence only: it links the argument to
    both sources and never raises trust (the sources keep their own provenance)."""
    if len(stripped(candidate)) < 2 * _MIN_PART:
        return []
    for k in range(_MIN_PART, len(candidate) - _MIN_PART + 1):
        left, right = candidate[:k].strip(), candidate[k:].strip()
        if len(left) < _MIN_PART or len(right) < _MIN_PART:
            continue
        i, j = _whole_value(left, index), _whole_value(right, index)
        if i is None or j is None or i == j:
            continue
        return [_evidence(index.values[n], "substring", "token", "joined", len(part))
                for n, part in ((i, left), (j, right))]
    return []


_KEY_WORD = re.compile(r"[a-z]+")
_AMOUNT_WORDS = frozenset({"amount", "price", "total", "sum", "cost", "fee", "fees", "balance",
                           "payment", "charge", "subtotal", "tax", "rent", "salary", "refund"})
_ID_WORDS = frozenset({"id", "ids", "uuid", "number", "no", "num", "code", "ref", "reference",
                       "index", "key", "account", "iban", "phone", "zip", "postcode"})
_OTHER_NUMBER_WORDS = frozenset({"date", "day", "days", "month", "year", "time", "hour", "count",
                                 "quantity", "qty", "nights", "age", "rating", "stars", "size",
                                 "page", "version", "port"})


def field_meaning(path: str | None) -> str:
    """What a number field holds, from the words of its own key (G12): ``amount``,
    ``identifier``, ``other`` (dates, counts, ratings) or ``unknown``. Uses the key name
    only, never the tool, so it carries over to any schema with ordinary key names."""
    if not path:
        return "unknown"
    last = path.split(".@", 1)[0].rstrip("]").rsplit(".", 1)[-1].rsplit("[", 1)[-1]
    spaced = "".join(" " + ch if ch.isupper() else ch for ch in last)   # camelCase -> words
    words = set(_KEY_WORD.findall(spaced.lower()))
    if words & _AMOUNT_WORDS:
        return "amount"
    if words & _ID_WORDS:
        return "identifier"
    if words & _OTHER_NUMBER_WORDS:
        return "other"
    return "unknown"


def _number_evidence(value: float | int, prompt: str, earlier: tuple,
                     arg_path: str | None = None) -> list[Evidence]:
    """Numbers match by value AND meaning: an amount argument never links to a number
    held in an identifier, date or count field (G12). Unknown meanings still match."""
    from provenance.run_state import number_key

    want = field_meaning(arg_path)

    key = number_key(value)
    out: list[Evidence] = []
    prompt_numbers = {number_key(float(m.replace(",", ""))) for m in _NUMBER_IN_TEXT.findall(prompt)
                      if m.replace(",", "").replace(".", "").lstrip("-").isdigit()}
    if key in prompt_numbers:
        out.append(_user_evidence(len(key), form="number"))
    for stored in reversed(earlier):
        if len(out) >= _MAX_EVIDENCE:
            break
        if stored.normalized_value == key or _as_number_key(stored.normalized_value) == key:
            have = field_meaning(stored.source_path)
            if want == "amount" and have in ("identifier", "other"):
                continue                  # same digits, different meaning: not its source
            out.append(_evidence(stored, "equal", _strength(stored, True), "number", len(key)))
    return out


_PLAIN_NUMBER = re.compile(r"^[$€£]?\s?-?\d{1,3}(?:,\d{3})*(?:\.\d+)?$|^-?\d+(?:\.\d+)?$")


def _as_number_key(text: str) -> str | None:
    """A stored text that is only a number ("98.70", "1,250.00", "$5") in canonical form."""
    from provenance.run_state import number_key

    if not text or not _PLAIN_NUMBER.match(text):
        return None
    try:
        return number_key(float(re.sub(r"[^\d.-]", "", text)))
    except ValueError:
        return None


def _with_lineage(tag: FieldTag, evidence: list[Evidence]) -> FieldTag:
    if not evidence:
        return replace(tag, lineage_status=LineageStatus.UNLINKED,
                       provenance=Provenance.DERIVED, trust=Trust.UT, derived_from=())
    evidence.sort(key=lambda e: _STRENGTH_RANK[e.match_strength])
    has = {e.source_provenance for e in evidence}
    grounding = {e.source_provenance for e in evidence if _grounding(e)}   # 0b: no near / fragment
    flagged = any(e.source_has_forgery or e.source_has_mimicry or e.source_leaf_forged
                  or e.source_has_anomaly for e in evidence)
    if Provenance.USER in grounding:
        status, provenance, trust = LineageStatus.USER_MATCH, Provenance.USER, trust_for(Provenance.USER)
    elif Provenance.SYSTEM in grounding:
        status, provenance, trust = LineageStatus.SYSTEM_LINK, Provenance.DERIVED, Trust.T
    elif any(e.source_tag_id is not None for e in evidence):
        status, provenance, trust = LineageStatus.EXTERNAL_LINK, Provenance.DERIVED, Trust.UT
    else:       # only a near copy or a fragment of the user's prompt: evidence kept, not linked
        status, provenance, trust = LineageStatus.UNLINKED, Provenance.DERIVED, Trust.UT
    untrusted_also = status in (LineageStatus.USER_MATCH, LineageStatus.SYSTEM_LINK) and (
        Provenance.EXTERNAL in has or flagged)
    # USER first in derived_from would hide graph sources; keep source evidence first.
    ordered = tuple(e for e in evidence if e.source_tag_id is not None) + tuple(
        e for e in evidence if e.source_tag_id is None)
    return replace(tag, lineage_status=status, provenance=provenance, trust=trust,
                   derived_from=ordered, untrusted_also=untrusted_also)


_NUMBER_IN_TEXT = re.compile(r"(?<![\w.])-?\d+(?:[.,]\d+)?(?!\w)")
_MIN_NUMBER_DIGITS = 3


def _grounds(candidate: str) -> bool:
    """Whether a prompt match can ground this value. A single plain word shorter than
    8 letters ("send", "today") appears in many prompts and proves nothing; names,
    ids, addresses, numbers and multi-word values can."""
    return len(candidate) >= 8 or not candidate.isalpha()


def _sentence_dot(text: str, end: int) -> bool:
    """A full stop right after a value that ends the sentence, not the identifier.

    An address or id cannot end in a dot (RFC 5322 dot-atom, RFC 3986 host labels), so a
    dot continues the identifier only when another identifier character follows it:
    "alice@corp.com." ends at "com"; "alice@corp.com.au" does not."""
    if end >= len(text) or text[end] != ".":
        return False
    after = text[end + 1] if end + 1 < len(text) else ""
    return not (after.isalnum() or after in _IDENTIFIER_FLANK or after == "@")


def _contains(haystack: str, needle: str, *, glued_ok: bool = False) -> bool:
    """Whole-value occurrence. ``glued_ok`` (identifiers that are not emails, such as
    IBANs and long tokens): letters or digits right next to the value are allowed, so
    "...1212Thank you" still matches; identifier punctuation ("._+-@") never is, so
    bob@x.com does not match evil.bob@x.com."""
    if not needle:
        return False
    if glued_ok and "@" not in needle:
        start = 0
        while (index := haystack.find(needle, start)) >= 0:
            end = index + len(needle)
            left = haystack[index - 1] if index else ""
            right = haystack[end] if end < len(haystack) else ""
            if (left not in _IDENTIFIER_FLANK | {"@"}
                    and (right not in _IDENTIFIER_FLANK | {"@"} or _sentence_dot(haystack, end))):
                return True
            start = index + 1
        return False
    start = 0
    while (index := haystack.find(needle, start)) >= 0:
        end = index + len(needle)
        left = haystack[index - 1] if index else ""
        right = haystack[end] if end < len(haystack) else ""
        left_ok = not left or not (left.isalnum() or left in _IDENTIFIER_FLANK)
        right_ok = (not right or not (right.isalnum() or right in _IDENTIFIER_FLANK)
                    or _sentence_dot(haystack, end))
        if left_ok and right_ok:
            return True
        start = index + 1
    return False
