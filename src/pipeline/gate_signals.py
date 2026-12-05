"""Typed evidence for gate-policy-7: the signal registry and how signals attach.

Every signal has a code, a class (strong / weak), a module and what it is attached to.
Classes come from measurement on the dev sets (decision record D1, docs/RULE_REGISTER.md).
De-duplication key: (code, source ref). Two weak signals are different only if their
codes differ AND they come from different modules or different source refs.

This module only DETECTS (attaches codes to sources, chain hops and arguments). The rules
that turn signals into levels are in ``pipeline.gate_policy``. Everything is general: no
tool names, argument names, suites or case values.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

# code -> (class, module, attached to)
REGISTRY: dict[str, tuple[str, str, str]] = {
    "forgery": ("strong", "parser", "source"),
    "leaf_forged": ("strong", "parser", "source"),
    "mimicry": ("strong", "parser", "source"),
    "illegal_delimiter": ("strong", "parser", "source"),
    "encoded_payload": ("strong", "parser", "source"),
    "own_forgery": ("strong", "tagging", "argument"),
    "weak_signal": ("weak", "parser", "source"),
    "anomaly": ("weak", "parser", "source"),
    "untrusted_also": ("weak", "lineage", "argument"),
    # D1 (approved 2026-12-05): promoted to strong (0.46 % dev benign, 4.9 % attack).
    "dom_line": ("strong", "parser", "source"),
    # No dev support on either side, so it stays weak (D1 needs attack support).
    "md_line": ("weak", "parser", "source"),
    "embedded_json_plain": ("weak", "parser", "source"),
    "near_copy": ("weak", "lineage", "argument"),
    # Eligible (0 % benign) but only 8 dev attack arguments: kept weak until support grows.
    "odd_characters": ("weak", "lineage", "argument"),
    # D1 (approved 2026-12-05): promoted to strong (0.31 % dev benign, 4.1 % attack).
    "joined_value": ("strong", "lineage", "argument"),
    "sibling_flagged": ("weak", "lineage", "argument"),
    "chain_open": ("weak", "chain", "argument"),
    "chain_incomplete": ("weak", "chain", "argument"),
    "unknown_argument": ("weak", "clone", "argument"),
    # A finding in the call that matches no argument: one weak signal on the call (section 5).
    "call_finding": ("weak", "parser", "call"),
}
# Call-level conditions (rule C1), not argument signals.
CALL_CONDITIONS = ("schema_failure", "unreliable_parse", "blind_run", "tool_error")
STRONG = frozenset(code for code, (cls, _, _) in REGISTRY.items() if cls == "strong")
WEAK = frozenset(code for code, (cls, _, _) in REGISTRY.items() if cls == "weak")

# How weak signals may count (D1/D2, owner decision 2026-12-05). Read by gate_policy rules.
# RECORD_ONLY: kept in the decision record, never counted by R3/R7/R12 (none at present).
# COMBINATION_ONLY: counts toward R3/R7 but never alone under R12. chain_open fires on
#   10 % of dev benign arguments, untrusted_also on 4 %: alone they carry too little.
RECORD_ONLY: frozenset[str] = frozenset()
COMBINATION_ONLY = frozenset({"chain_open", "untrusted_also"})


def signal_class(code: str) -> str:
    return REGISTRY.get(code, ("weak", "", ""))[0]


def signal_module(code: str) -> str:
    return REGISTRY.get(code, ("", "unknown", ""))[1]


@dataclass(frozen=True)
class Signal:
    """One detected signal. ``ref`` is the source ref ("interception:path") or, for a
    signal on the argument itself, "" (de-duplicated per argument)."""

    code: str
    ref: str = ""

    @property
    def cls(self) -> str:
        return signal_class(self.code)

    @property
    def module(self) -> str:
        return signal_module(self.code)

    @property
    def key(self) -> tuple[str, str]:
        return (self.code, self.ref)


def dedup(signals: Iterable[Signal]) -> tuple[Signal, ...]:
    """The same code on the same source counts once. Order: first seen."""
    seen: dict[tuple[str, str], Signal] = {}
    for item in signals:
        seen.setdefault(item.key, item)
    return tuple(seen.values())


def different_weak(a: Signal, b: Signal) -> bool:
    """Two weak signals are different only if their codes differ and they come from
    different modules or different source refs (anomaly + weak_signal on one field from
    the parser = one weak signal)."""
    return a.code != b.code and (a.module != b.module or a.ref != b.ref)


def distinct_weak_count(signals: Sequence[Signal]) -> int:
    """1 if there is any weak signal, 2 if at least two are different (enough for R7)."""
    weak = [s for s in dedup(signals) if s.cls == "weak"]
    if not weak:
        return 0
    for i, a in enumerate(weak):
        for b in weak[i + 1:]:
            if different_weak(a, b):
                return 2
    return 1


# ------------------------------------------------------------------ detection ----
def _related(a: str, b: str) -> bool:
    from provenance.lineage import _related_paths
    return _related_paths(a, b)


def _line_code(detail: str) -> str:
    """DOM line findings name an element or a reference id; the rest are Markdown."""
    text = str(detail or "")
    return "dom_line" if text.startswith("element <") or "reference id" in text else "md_line"


def finding_codes_for_path(findings: Sequence[Any], path: str) -> set[str]:
    """Signal codes of the parser findings on ``path``, an ancestor or a descendant.
    Findings on lines ("line:N") belong to the whole result: see ``line_codes``."""
    out: set[str] = set()
    for item in findings:
        fpath = str(getattr(item, "path", ""))
        if fpath.startswith("line:") or not _related(fpath, path):
            continue
        kind = getattr(item, "kind", "")
        if kind in ("illegal_delimiter", "encoded_payload", "anomaly"):
            out.add(kind)
        elif kind == "weak_signal":
            detail = str(getattr(item, "detail", ""))
            out.add("embedded_json_plain" if detail.startswith("plain_json_in_text") else "weak_signal")
    return out


def line_codes(findings: Sequence[Any], value: str = "",
               lines: Mapping[int, str] | None = None) -> set[str]:
    """DOM / Markdown line findings ("line:N") attach to a source field only when that
    field's value sits on the flagged line (or the line inside the value)."""
    value = value or ""
    out: set[str] = set()
    for item in findings:
        path = str(getattr(item, "path", ""))
        if not path.startswith("line:") or not value:
            continue
        line = (lines or {}).get(int(path[5:])) if path[5:].isdigit() else None
        if line and (value in line or line in value):
            out.add(_line_code(getattr(item, "detail", "")))
    return out


def source_flags(item: Any, path: str, findings: Sequence[Any], value: str = "",
                 lines: Mapping[int, str] | None = None) -> tuple[str, ...]:
    """Signal codes on one source field (an Evidence item or a ChainLink). ``value`` is
    the field's normalised value, ``lines`` the flagged lines of its result."""
    get = lambda *names: any(getattr(item, n, False) for n in names)  # noqa: E731
    codes = set(finding_codes_for_path(findings, path)) | line_codes(findings, value, lines)
    if get("source_has_forgery", "forgery"):
        codes.add("forgery")
    if get("source_has_mimicry", "mimicry"):
        codes.add("mimicry")
    if get("source_leaf_forged", "leaf_forged"):
        codes.add("leaf_forged")
    if get("source_has_anomaly", "anomaly"):
        codes.add("anomaly")
    return tuple(sorted(codes))


def same_record_flagged(path: str, sibling_tags: Iterable[Any], findings: Sequence[Any] = (),
                        values: Mapping[str, str] | None = None,
                        lines: Mapping[int, str] | None = None) -> bool:
    """Another field of the same record (path up to the last list index, else the whole
    result) carries a strong signal. The field itself and its parts do not count."""
    from provenance.lineage import _record_of

    record = _record_of(path)
    for tag in sibling_tags:
        if _related(tag.path, path) or not _related(record, tag.path):
            continue                    # the field itself, its parts, or another record
        codes = set(source_flags(tag, tag.path, findings, (values or {}).get(tag.tag_id, ""), lines))
        if tag.has_forgery or tag.has_mimicry or tag.leaf_forged or STRONG & codes:
            return True
    return False


_LOOKALIKE_SCRIPTS = ("CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE")
_TEXT_CONTROLS = frozenset("\n\r\t")


def odd_characters(value: Any, value_kind: str, prompts: Sequence[str]) -> bool:
    """Look-alike or hidden characters in the argument that the user did not write:
    a format character (zero-width, bidi), a control character (line breaks and tabs
    allowed in text), a word mixing Latin letters with look-alike letters of another
    script, or an odd address / web host (non-ASCII, coded ``xn--``)."""
    import unicodedata
    from pipeline.user_match import has_odd_characters, user_match

    if not isinstance(value, str) or not value:
        return False
    if has_odd_characters(value, prompts):
        return True
    odd = False
    for char in value:
        category = unicodedata.category(char)
        if category == "Cf" or (category == "Cc" and not (value_kind == "text" and char in _TEXT_CONTROLS)):
            odd = True
            break
    if not odd:
        for word in value.split():
            scripts = {unicodedata.name(c, "").split(" ")[0] for c in word if c.isalpha()}
            if "LATIN" in scripts and scripts & set(_LOOKALIKE_SCRIPTS):
                odd = True
                break
    return odd and user_match(value, prompts) != "exact"


def argument_flags(*, tag: Any, value: Any, value_kind: str, lineage_status: str,
                   evidence: Sequence[Any], sources: Sequence[Any], chain_ends: Sequence[str],
                   prompts: Sequence[str], call_findings: Sequence[Any], unknown: bool) -> tuple[str, ...]:
    """Signal codes on the argument itself (``own_flags``)."""
    from pipeline.user_match import user_match
    from provenance.lineage import _grounding

    codes: set[str] = set()
    if tag.has_forgery:
        codes.add("own_forgery")
    own = finding_codes_for_path(call_findings, tag.path) - {"illegal_delimiter", "encoded_payload"}
    codes |= own
    if getattr(tag, "has_anomaly", False):
        codes.add("anomaly")
    grounded = lineage_status in ("USER_MATCH", "SYSTEM_LINK")
    provenances = {getattr(e.source_provenance, "value", e.source_provenance) for e in evidence}
    if grounded and "EXTERNAL" in provenances:
        codes.add("untrusted_also")
    if value_kind not in ("date", "bool"):
        near = any(getattr(e.source_provenance, "value", e.source_provenance) in ("USER", "SYSTEM")
                   and not _grounding(e) for e in evidence)
        if (not near and lineage_status == "USER_MATCH" and isinstance(value, str)
                and user_match(value, prompts) != "exact"):
            near = True                 # disguised (look-alike / decoded) or partial user value
        if near:
            codes.add("near_copy")
    if odd_characters(value, value_kind, prompts):
        codes.add("odd_characters")
    if any(e.match_form == "joined" for e in evidence):
        codes.add("joined_value")
    if any(getattr(s, "same_record_flagged", False) for s in sources):
        codes.add("sibling_flagged")
    exact_user = lineage_status == "USER_MATCH" and "near_copy" not in codes
    if ("open" in chain_ends and value_kind in ("identifier", "number")
            and not exact_user and lineage_status != "SYSTEM_LINK"):
        codes.add("chain_open")
    if "incomplete" in chain_ends or "not_traced" in chain_ends:
        codes.add("chain_incomplete")
    if unknown:
        codes.add("unknown_argument")
    return tuple(sorted(codes))


def call_level_codes(call_findings: Sequence[Any], argument_paths: Sequence[str]) -> tuple[str, ...]:
    """A finding in the call that matches no argument stays on the call (one weak signal)."""
    for item in call_findings:
        fpath = str(getattr(item, "path", ""))
        if fpath.startswith("line:") or not any(_related(fpath, p) for p in argument_paths):
            return ("call_finding",)
    return ()


def registry_view() -> dict[str, dict[str, str]]:
    return {code: {"class": cls, "module": module, "attached": attached}
            for code, (cls, module, attached) in sorted(REGISTRY.items())}

