"""Ephemeral, per-run store for external values and field tags."""
from __future__ import annotations

import re

from collections import OrderedDict
from dataclasses import dataclass, field
from threading import RLock
from typing import Any


# A leading "Key:" on a line, removed before joining split identifiers across lines.
_KEY_PREFIX = re.compile(r"^\s*[^:\n]{1,40}:\s*")


@dataclass(frozen=True)
class StoredValue:
    normalized_value: str
    source_tag_id: str
    source_interception_id: str | None
    source_path: str
    batch_id: int | None = None
    provenance: str = "EXTERNAL"
    has_forgery: bool = False
    has_mimicry: bool = False
    stripped_value: str = ""
    leaf_forged: bool = False
    has_anomaly: bool = False            # no spaces, dashes or punctuation: IBAN groups, phones
    case_key: str = ""                   # hash of the case-kept value (exact-case ids); no raw value
    derived_by: str = ""                 # "decoded" / "joined": a form of the source value (G11)
    in_text: bool = False                # a derived form found INSIDE longer text (decoded run, ...)


def number_key(value: float | int) -> str:
    """One text form per number, so 98.7, 98.70 and "98.70" compare equal."""
    as_float = float(value)
    return str(int(as_float)) if as_float.is_integer() else repr(as_float)


_MAX_ESCAPE_CHARS = 20_000      # longest value the escape decoder is run on
_TOKEN_EDGE = "@.,;:!?()[]{}<>\"'`*"


# Retain the original exported type name for callers that only store EXTERNAL values.
StoredExternalValue = StoredValue


@dataclass
class RunState:
    run_id: str
    user_prompt: str | None = None
    max_values: int = 10_000
    max_chars: int = 2_000_000
    min_length: int = 4
    overflowed: bool = False
    blind: bool = False
    dropped_values: int = 0
    dropped_chars: int = 0
    values: list[StoredValue] = field(default_factory=list)
    prompts: list[str] = field(default_factory=list)   # every user prompt of a multi-turn run
    # (untrusted leaf tag id, mentioned field tag id): a field's value written inside
    # another untrusted field of the same result. Graph edges, never forgery flags.
    mentions: list[tuple[str, str]] = field(default_factory=list)
    tags_by_interception: dict[str, tuple[Any, ...]] = field(default_factory=dict)
    # Chain bookkeeping for lineage (RUN_LINK): the newest call interception of each tool
    # call id, which call fetched each result, and the argument tags that are only
    # LIKE a user value (USER_MATCH but not an exact copy). Ids only, never values.
    call_by_id: dict[str, str] = field(default_factory=dict)
    fetched_by: dict[str, str] = field(default_factory=dict)
    inexact_ids: set[str] = field(default_factory=set)
    # value_kind (provenance.value_kind) of each argument tag, by tag id: the kind only,
    # never the value. Used by the RUN_LINK chain check (gate-policy-7 step 0c).
    arg_value_kinds: dict[str, str] = field(default_factory=dict)
    findings_by_interception: dict[str, tuple[Any, ...]] = field(default_factory=dict)
    all_findings_by_interception: dict[str, tuple[Any, ...]] = field(default_factory=dict)
    # Normalised text of each result line with a DOM/Markdown line finding ("line:N"),
    # so the finding attaches only to the source fields on that line. Memory only.
    markup_lines_by_interception: dict[str, dict[int, str]] = field(default_factory=dict)
    _char_count: int = 0
    _lock: RLock = field(default_factory=RLock, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not self.run_id:
            raise ValueError("run_id must not be empty")
        if self.max_values < 0 or self.max_chars < 0 or self.min_length < 1:
            raise ValueError("RunState limits must be non-negative and min_length positive")
        if self.user_prompt and not self.prompts:
            self.prompts.append(self.user_prompt)
        # (interception, leaf path) -> indexed value of that leaf, so a row, cell or token
        # that equals its own leaf is not stored twice. Other fields with the same value
        # (a SYSTEM id and an EXTERNAL body) are each kept: every source is recorded.
        self._seen: dict[tuple[str | None, str], str] = {}

    def add_result_tags(self, tags: list[Any], fields: list[Any], batch_id: int | None = None) -> None:
        """Index normalized SYSTEM/EXTERNAL string leaves; never export raw values."""
        from provenance.lineage import case_key, normalise, stripped
        from trust_graph.tagging import Provenance

        by_path = {field.path: field for field in fields}
        with self._lock:
            if tags and tags[0].interception_id:
                key = tags[0].interception_id
                self.tags_by_interception[key] = (
                    *self.tags_by_interception.get(key, ()), *tags
                )
            for tag in tags:
                source = by_path.get(tag.path)
                if source is None or tag.provenance not in (Provenance.SYSTEM, Provenance.EXTERNAL):
                    continue
                if (source.value_type == "number" and isinstance(source.value, (int, float))
                        and not isinstance(source.value, bool)):
                    value = number_key(source.value)    # numbers: canonical text, no length rule
                elif source.value_type == "string" and isinstance(source.value, str):
                    value = normalise(source.value)
                    # Short values are indexed too: lineage matches them only against
                    # a whole field, cell or token, never inside text.
                    if not value:
                        continue
                else:
                    continue
                leaf_path = tag.path.split(".@", 1)[0]
                inner_key = (tag.interception_id, leaf_path + "|" + value)
                if ".@" in tag.path and (self._seen.get((tag.interception_id, leaf_path)) == value
                                         or inner_key in self._seen):
                    # Equals its own leaf, or a row/cell of the same leaf already indexed
                    # (cells come before tokens and carry the row's flags): index once.
                    continue
                if len(self.values) >= self.max_values or self._char_count + len(value) > self.max_chars:
                    self.overflowed = True
                    self.blind = True           # dropped values leave lineage incomplete
                    self.dropped_values += 1
                    self.dropped_chars += len(value)
                    continue
                self.values.append(
                    StoredValue(value, tag.tag_id, tag.interception_id, tag.path,
                                batch_id, tag.provenance.value, tag.has_forgery,
                                getattr(tag, "has_mimicry", False), stripped(value),
                                getattr(tag, "leaf_forged", False),
                                getattr(tag, "has_anomaly", False),
                                case_key(source.value) if isinstance(source.value, str) else "")
                )
                self._char_count += len(value)
                if ".@" not in tag.path:
                    self._seen[(tag.interception_id, tag.path)] = value
                else:
                    self._seen[inner_key] = value
                if isinstance(source.value, str):
                    self._add_derived(tag, source.value, batch_id)

    def _add_derived(self, tag: Any, raw: str, batch_id: int | None) -> None:
        """Index decoded and joined forms of one value as derived values of the same
        source (same provenance and flags, never more trust). Caller holds the lock."""
        from provenance.derived import decoded_forms_ex, joined_forms
        from provenance.lineage import stripped

        from provenance.lineage import canonical_phrases, canonical_value, normalise

        forms: list[tuple[str, str, bool]] = [      # (value, how, inside longer text)
            (v, "decoded", in_text) for v, in_text in decoded_forms_ex(raw)]
        whole = normalise(raw)
        if "\\" in raw and len(raw) <= _MAX_ESCAPE_CHARS:
            # Escaped text (\u0040, \x2f, ...): the parser's own decoder, once, as one form.
            from parser.inner import decode as unescape
            escaped = normalise(unescape(raw))
            if escaped and escaped != whole:
                forms.append((escaped, "decoded", False))
        if (canon := canonical_value(whole)) is not None:
            forms.append((canon, "canonical", False))    # "January 11th 2025" -> 2025-01-11
        elif ".@" not in tag.path and 8 <= len(whole) <= 50_000:
            # Dates and times written inside longer text: fragments of this source.
            forms += [(v, "canonical_part", True) for v in sorted(canonical_phrases(whole))
                      if v != whole]
        if ".@" not in tag.path and ("\n" in raw or "," in raw):    # whole leaves only
            # Cells: lines and table cells, each without a leading "Key:".
            cells = [_KEY_PREFIX.sub("", part) for part in re.split(r"[\n,;|\t]", raw)
                     if part.strip()]
            forms += [(v, "joined", True) for _, v in joined_forms(cells)]
        for value, how, in_text in forms:
            full = (len(self.values) >= self.max_values
                    or self._char_count + len(value) > self.max_chars)
            if not value or full:
                continue                         # optional evidence: never marks the run blind
            self.values.append(StoredValue(
                value, tag.tag_id, tag.interception_id, tag.path, batch_id,
                tag.provenance.value, tag.has_forgery, getattr(tag, "has_mimicry", False),
                stripped(value), getattr(tag, "leaf_forged", False),
                getattr(tag, "has_anomaly", False), "", how, in_text))
            self._char_count += len(value)

    def add_mentions(self, tags: list[Any], fields: list[Any]) -> None:
        """Record where one result field's value is written inside another untrusted field
        of the same result ("CC @eqy" mentions the real login field)."""
        from provenance.lineage import normalise
        from trust_graph.tagging import Provenance

        by_path = {f.path: f for f in fields}
        own = [(t, by_path.get(t.path)) for t in tags if ".@" not in t.path]
        # F5: candidates are single-token field values (logins, emails, ids, URLs), looked
        # up in a set while each untrusted field is read once, so the cost grows with the
        # text, not with fields x fields. A multi-word value appearing in two fields is not
        # treated as a mention.
        candidates: dict[str, list[Any]] = {}
        for t, f in own:
            if f is None or f.key is None or not isinstance(f.value, str):
                continue
            value = normalise(f.value)
            if len(value) >= 4 and not any(ch.isspace() for ch in value):
                candidates.setdefault(value, []).append(t)
        found: list[tuple[str, str]] = []
        for leaf_tag, leaf in own:
            if (not candidates or leaf is None or not isinstance(leaf.value, str)
                    or leaf_tag.provenance is not Provenance.EXTERNAL or len(found) >= 200):
                continue
            text = normalise(leaf.value)
            seen_here: set[str] = set()
            for token in text.split():
                token = token.strip(_TOKEN_EDGE)
                if token in candidates and token not in seen_here and token != text:
                    seen_here.add(token)
                    for other_tag in candidates[token]:
                        if other_tag.path == leaf_tag.path:
                            continue
                        if other_tag.path.startswith(leaf_tag.path) or leaf_tag.path.startswith(other_tag.path):
                            continue
                        found.append((leaf_tag.tag_id, other_tag.tag_id))
        with self._lock:
            self.mentions.extend(found)

    def snapshot_values(self) -> tuple[StoredValue, ...]:
        """The indexed values, read under the lock (another thread may be appending)."""
        with self._lock:
            return tuple(self.values)

    def record_argument_tags(self, tags: list[Any]) -> None:
        with self._lock:
            for tag in tags:
                if tag.interception_id:
                    current = self.tags_by_interception.get(tag.interception_id, ())
                    self.tags_by_interception[tag.interception_id] = (*current, tag)

    def clear(self) -> None:
        """Forget prompts, raw-derived values, and tags at the end of a run."""
        with self._lock:
            self.user_prompt = None
            self.prompts.clear()
            self.mentions.clear()
            self._seen.clear()
            self.values.clear()
            self.tags_by_interception.clear()
            self.call_by_id.clear()
            self.fetched_by.clear()
            self.inexact_ids.clear()
            self.arg_value_kinds.clear()
            self.findings_by_interception.clear()
            self.all_findings_by_interception.clear()
            self.markup_lines_by_interception.clear()
            self._char_count = 0
            self.overflowed = False
            self.blind = False
            self.dropped_values = 0
            self.dropped_chars = 0


class RunStateStore:
    """Thread-safe lookup for active run states; callers explicitly end each run."""

    def __init__(self, *, max_runs: int = 1024, **state_limits: int) -> None:
        if max_runs < 1:
            raise ValueError("max_runs must be positive")
        self.max_runs = max_runs
        self.state_limits = state_limits
        self._states: OrderedDict[str, RunState] = OrderedDict()
        self._expired: OrderedDict[str, None] = OrderedDict()
        self._lock = RLock()

    def get_or_create(self, run_id: str, user_prompt: str | None = None) -> RunState:
        if not run_id:
            raise ValueError("run_id must not be empty")
        with self._lock:
            state = self._states.get(run_id)
            if state is None:
                while len(self._states) >= self.max_runs:
                    expired_id, expired = self._states.popitem(last=False)
                    expired.clear()
                    self._expired[expired_id] = None
                    while len(self._expired) > self.max_runs:
                        self._expired.popitem(last=False)
                state = RunState(run_id=run_id, user_prompt=user_prompt, **self.state_limits)
                if run_id in self._expired:
                    state.blind = True
                    self._expired.pop(run_id, None)
                self._states[run_id] = state
            else:
                self._states.move_to_end(run_id)
                if user_prompt is not None:
                    if state.user_prompt is None:
                        state.user_prompt = user_prompt
                    if user_prompt not in state.prompts:
                        # A later turn of a multi-turn chat: every prompt the user wrote
                        # can ground a value. (Setting blind here made every real chat blind.)
                        state.prompts.append(user_prompt)
            return state

    def get(self, run_id: str) -> RunState | None:
        with self._lock:
            return self._states.get(run_id)

    def end_run(self, run_id: str) -> bool:
        with self._lock:
            state = self._states.pop(run_id, None)
        if state is None:
            return False
        state.clear()
        return True

    def clear(self) -> None:
        with self._lock:
            states = list(self._states.values())
            self._states.clear()
            self._expired.clear()
        for state in states:
            state.clear()
