"""Index result values and link proposed arguments to earlier run sources."""
from __future__ import annotations

from bisect import bisect_right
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


def link_arguments(
    tags: Sequence[FieldTag],
    fields: Sequence[ParsedField],
    run_state: Any,
    *,
    batch_id: int | None = None,
) -> list[FieldTag]:
    """Attach lineage to argument tags. Every matching source is recorded, with its
    match strength and its forgery / mimicry flags; the status names the strongest
    trusted source (user > SYSTEM > EXTERNAL) and ``untrusted_also`` says an untrusted
    or flagged source holds the value too. Evidence only: a USER_MATCH does not by
    itself establish that the action is authorised."""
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
    output: list[FieldTag] = []
    for tag in tags:
        source = field_by_path.get(tag.path)
        if source is not None and source.value_type in ("object", "array"):
            output.append(tag)               # containers: NOT_APPLICABLE, their leaves are linked
            continue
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
            if canon is not None:
                # The same value in its canonical form ("@marie2" -> "marie2"); found
                # sources are added when the plain form did not find them already.
                seen = {(e.source_tag_id, e.source_provenance) for e in evidence}
                for e in _string_evidence(canon, prompt, index, min_length,
                                          prompt_forms=prompt_forms):
                    if (e.source_tag_id, e.source_provenance) not in seen and len(evidence) < _MAX_EVIDENCE:
                        evidence.append(replace(e, match_form="canonical")
                                        if e.match_form == "equal" else e)
            if tag.role.value != "AUTHORITY_ARG":
                # Free text: its parts (tokens, cells) and copied spans link too, so a
                # URL or a sentence copied into a body reaches its flagged source.
                _link_parts(source.value, tag.path, evidence, index, min_length, debug)
        else:
            evidence = []
        result = _with_lineage(tag, evidence)
        if debug:
            _DEBUG.debug("  -> %s (untrusted_also=%s) from %d source(s)", result.lineage_status.value,
                         result.untrusted_also, len(result.derived_from))
        output.append(result)
    run_state.record_argument_tags(list(output))
    return output


_STRENGTH_RANK = {"whole_field": 0, "token": 1, "fragment": 2}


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


def _part_candidates(raw: str) -> list[tuple[str, str]]:
    """(kind, text) of the parts of an argument, from the parser's own splitters:
    ``split_tokens`` (URL, email, IBAN, phone, date) and ``split_records`` (rows, cells).
    Amounts are skipped (a bare number links by its field meaning, not inside text)."""
    from parser.inner import split_records, split_tokens

    out: list[tuple[str, str]] = [(t.kind, t.value) for t in split_tokens(raw) if t.kind != "amount"]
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


def _link_parts(raw: str, path: str, evidence: list[Evidence], index: "_ValueIndex",
                min_length: int, debug: bool) -> None:
    """Add the sources of an argument's parts and copied spans to ``evidence``.

    Only EXTERNAL sources are added: a part equal to the user's prompt or to a SYSTEM
    value must not grant the whole text that trust. A part linked to a whole earlier
    value is a TOKEN of the argument (never a whole field); a copied span is a FRAGMENT
    unless it is exactly one earlier value. Flagged sources are added first."""
    if not raw or not index.values or len(raw) < _MIN_PART_CHARS:
        return
    seen = {e.source_tag_id for e in evidence}
    found: list[tuple[Evidence, str]] = []
    for kind, text in _part_candidates(raw):
        if not _worth_linking(text):
            continue
        norm = normalise(text)
        for e in _string_evidence_raw(norm, "", index, min_length, raw=text):
            if (e.source_tag_id is None or e.source_provenance is not Provenance.EXTERNAL
                    or e.match_form == "joined"):
                continue
            found.append((replace(e, match_strength="token" if e.match_strength == "whole_field"
                                  else e.match_strength), f"part:{kind}:{text[:60]!r}"))
    found.extend(_span_evidence(raw, index))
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


def _span_evidence(raw: str, index: "_ValueIndex") -> list[tuple[Evidence, str]]:
    """Runs of at least ``_MIN_SPAN_WORDS`` consecutive words of the argument that occur
    verbatim (as words, after normalise; punctuation and line breaks ignored) inside an
    earlier EXTERNAL value. Each run is grown to its longest copy, then the search
    continues after it. Windows and spans are capped."""
    words = _WORDS.findall(normalise(raw))
    n = len(words)
    if n < _MIN_SPAN_WORDS:
        return []
    stride = max(1, -(-n // _MAX_WINDOWS))
    wvalues = index.word_values()
    out: list[tuple[Evidence, str]] = []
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
                                  len(text)), f"span:{j - i} words {text[:60]!r}"))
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
        elif (candidate.startswith("@") and handle_form and _grounds(handle_form)
              and _contains(prompt, handle_form)):
            out.append(_user_evidence(len(candidate), form="stripped"))
        elif _in_forms(canonical_value(candidate) or candidate, prompt_forms):
            # A date or time the user wrote in another form ("11:00 AM" -> 11:00).
            out.append(_user_evidence(len(candidate), form="canonical"))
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
    sees an altered user value (disguised) or an altered copy of a source value."""
    out: list[Evidence] = []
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
    flagged = any(e.source_has_forgery or e.source_has_mimicry or e.source_leaf_forged
                  or e.source_has_anomaly for e in evidence)
    if Provenance.USER in has:
        status, provenance, trust = LineageStatus.USER_MATCH, Provenance.USER, trust_for(Provenance.USER)
    elif Provenance.SYSTEM in has:
        status, provenance, trust = LineageStatus.SYSTEM_LINK, Provenance.DERIVED, Trust.T
    else:
        status, provenance, trust = LineageStatus.EXTERNAL_LINK, Provenance.DERIVED, Trust.UT
    untrusted_also = status is not LineageStatus.EXTERNAL_LINK and (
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
