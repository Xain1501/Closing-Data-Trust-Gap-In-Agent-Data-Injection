"""Index result values and link proposed arguments to earlier run sources."""
from __future__ import annotations

from bisect import bisect_right
from dataclasses import replace
from typing import Any, Sequence
import hashlib
import html
import re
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
        for group in groups[i:]:
            core = group.rstrip(".,;:!?)")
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
    min_length = getattr(run_state, "min_length", 1)   # CHANGED from 4: watch out for false positives (see RunState.min_length)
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
            evidence = _string_evidence(normalise(source.value), prompt, index, min_length,
                                        raw=source.value, raw_prompt=raw_prompt)
        else:
            evidence = []
        output.append(_with_lineage(tag, evidence))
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
        strength = "fragment" if strength == "fragment" else "token"
    return Evidence(
        source_tag_id=stored.source_tag_id, match_type=match_type, matched_length=length,
        source_provenance=Provenance(stored.provenance), source_has_forgery=stored.has_forgery,
        source_has_mimicry=getattr(stored, "has_mimicry", False),
        source_leaf_forged=getattr(stored, "leaf_forged", False),
        source_has_anomaly=getattr(stored, "has_anomaly", False),
        match_strength=strength, match_form=form,
    )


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


def _string_evidence(candidate: str, prompt: str, index: "_ValueIndex", min_length: int,
                     *, raw: str | None = None, raw_prompt: str | None = None) -> list[Evidence]:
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
    out: list[Evidence] = []
    # The user's prompt. A single plain word shorter than 8 letters proves nothing.
    if prompt and _grounds(candidate):
        if _contains(prompt, candidate, glued_ok=ident) and (
                not exact_case or raw_prompt is None
                or unicodedata.normalize("NFKC", raw).strip() in raw_prompt):
            out.append(_user_evidence(len(candidate)))
        elif groups and len(cand_stripped) >= 8 and grouped_in_text(cand_stripped, prompt):
            out.append(_user_evidence(len(candidate), form="stripped"))
    chosen = set(index.by_value.get(candidate, ()))
    if len(cand_stripped) >= min_length:
        chosen.update(index.by_stripped.get(cand_stripped, ()))
    if not short:
        chosen.update(index.substring(candidate))
        if ident and groups and len(cand_stripped) >= 8:
            chosen.update(index.stripped_substring(cand_stripped))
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
        elif short:
            continue                       # short values: whole field, cell or token only
        elif ident and _contains(value, candidate, glued_ok=True):
            out.append(_evidence(stored, "substring", "fragment", "equal", len(candidate)))
        elif ident and groups and len(cand_stripped) >= 8 and cand_stripped in stored.stripped_value:
            out.append(_evidence(stored, "substring", "fragment", "stripped", len(candidate)))
        elif not ident and _contains(value, candidate):
            out.append(_evidence(stored, "substring", "fragment", "equal", len(candidate)))
    if not any(e.source_tag_id is not None for e in out):
        out.extend(_two_part_evidence(candidate, index))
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
