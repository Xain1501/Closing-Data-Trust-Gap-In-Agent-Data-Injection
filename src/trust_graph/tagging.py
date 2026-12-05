"""Field-level tagging (docs/tagging-design.md).

Each field of one intercepted message gets a ``FieldTag`` in a side record keyed by
its JSON path: where the value came from (provenance), whether it may be trusted
(trust, computed from provenance) and the part it plays (role). Tags never hold the
raw value and the payload is never modified.

Result tags are built from the true result fields; argument tags link values to the
prompt or earlier SYSTEM/EXTERNAL result leaves through the per-run state.

The old two-argument call ``tag_fields(parse_result, field_trust_classes)`` used by
``src/pipeline`` still works unchanged; it is deprecated and goes away when tagging is
wired in as a detector stage.
"""
from __future__ import annotations

import json
import re
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace, field
from enum import Enum
from types import MappingProxyType
from typing import Any, Literal

from parser.models import ParsedField, ParseResult, TaggedField, Trust

Direction = Literal["pre", "post"]


class Provenance(str, Enum):
    SYSTEM = "SYSTEM"
    USER = "USER"
    EXTERNAL = "EXTERNAL"
    DERIVED = "DERIVED"
    UNKNOWN = "UNKNOWN"


class Role(str, Enum):
    AUTHORITY_ARG = "AUTHORITY_ARG"
    CONTENT = "CONTENT"
    IDENTIFIER = "IDENTIFIER"
    OTHER = "OTHER"


class LineageStatus(str, Enum):
    USER_MATCH = "USER_MATCH"
    SYSTEM_LINK = "SYSTEM_LINK"
    EXTERNAL_LINK = "EXTERNAL_LINK"
    # A clean copy of a structured field an earlier result of this run returned: a strong
    # match, the source is not a part inside free text, nothing flagged anywhere near the
    # value, and the call that fetched it has a clean chain. It is evidence only: it is
    # NOT a grounded status (trust stays UT, derived_from is kept), so every rule that
    # treats EXTERNAL_LINK as "not grounded" treats it the same way.
    RUN_LINK = "RUN_LINK"
    UNLINKED = "UNLINKED"
    BELOW_MIN = "BELOW_MIN"
    NOT_APPLICABLE = "NOT_APPLICABLE"   # result fields and argument containers: nothing to link


@dataclass(frozen=True)
class Evidence:
    """One real link from a DERIVED tag to the tag of its source value."""
    source_tag_id: str | None                  # None for the user's prompt
    match_type: Literal["equal", "substring"]
    matched_length: int
    source_provenance: Provenance = Provenance.EXTERNAL
    source_has_forgery: bool = False
    source_has_mimicry: bool = False
    source_leaf_forged: bool = False           # the source sits inside a forged leaf (weaker)
    source_has_anomaly: bool = False           # the source field has unknown structure
    match_strength: Literal["whole_field", "token", "fragment"] = "whole_field"
    match_form: Literal["equal", "stripped", "number", "decoded", "joined", "date", "in_address", "near"] = "equal"
    # The matched value sits inside free text (a token, row or cell part, a decoded run or
    # a date found in a sentence), not in a structured field of its own.
    source_in_text: bool = False


@dataclass(frozen=True)
class FieldTag:
    run_id: str
    interception_id: str | None
    direction: Direction
    path: str
    tag_id: str
    created_at: float
    provenance: Provenance
    trust: Trust
    role: Role
    parent_path: str | None
    depth: int
    value_type: str
    length: int | None
    lineage_status: LineageStatus
    derived_from: tuple[Evidence, ...] = ()
    has_forgery: bool = False
    has_mimicry: bool = False          # this field copies a trusted field (parser mimicry finding)
    # Inside a leaf with a forgery that could not be pinned to this node: weaker than
    # has_forgery (the leaf is forged; this value may or may not be).
    leaf_forged: bool = False
    # Unknown structure in this field (or its leaf): shape outside the benign baseline.
    has_anomaly: bool = False
    # The status names the strongest trusted source; this flag says an untrusted,
    # forged or mimicking source ALSO holds the value (the decision stage weighs it).
    untrusted_also: bool = False
    # Where the role came from: "matrix" (tool matrix / authority list), "inferred" (the
    # tool is unclassified and the value is identifier-like, this call only), "default".
    role_source: str = ""
    # Strength of the strongest link that decided the status (whole_field / token /
    # fragment), and where that source sits: "structured_field", "in_text", "prompt".
    match_strength: str = ""
    source_kind: str = ""
    # Content (non-authority) string arguments are also judged by their parts (tokens,
    # cells, copied spans): ``part_status`` is the worst part ("" when not judged by parts).
    part_status: str = ""
    part_derived: bool = False


_RESULT_PROVENANCE = (Provenance.SYSTEM, Provenance.EXTERNAL)


@dataclass(frozen=True)
class ProfileEntry:
    """Phase-1 tool trust profile entry (design doc, Section 5). No file loading yet."""
    tool_name: str
    args: Mapping[str, Role] = field(default_factory=dict)
    result_format: Literal["json", "text"] = "json"
    result_fields: Mapping[str, Provenance] = field(default_factory=dict)
    result_default: Provenance = Provenance.EXTERNAL
    review_status: Literal["draft", "approved"] = "draft"

    def __post_init__(self) -> None:
        if self.result_format not in ("json", "text"):
            raise ValueError(f"{self.tool_name}: result_format must be 'json' or 'text'")
        if self.review_status not in ("draft", "approved"):
            raise ValueError(f"{self.tool_name}: review_status must be 'draft' or 'approved'")
        args = {name: Role(role) for name, role in self.args.items()}
        result_fields = {pattern: Provenance(p) for pattern, p in self.result_fields.items()}
        default = Provenance(self.result_default)
        for p in (*result_fields.values(), default):
            if p not in _RESULT_PROVENANCE:
                raise ValueError(f"{self.tool_name}: result provenance must be SYSTEM or EXTERNAL, got {p.value}")
        object.__setattr__(self, "args", MappingProxyType(args))
        object.__setattr__(self, "result_fields", MappingProxyType(result_fields))
        object.__setattr__(self, "result_default", default)

    @property
    def usable(self) -> bool:
        return self.review_status == "approved"


def normalise(value: str) -> str:
    """Compatibility export; canonical value normalization lives with lineage."""
    from provenance.lineage import normalise as normalize_value

    return normalize_value(value)


def trust_for(provenance: Provenance, source_trusts: Sequence[Trust] = ()) -> Trust:
    """Trust is computed from provenance, never set directly (design doc 2.2)."""
    if provenance in (Provenance.SYSTEM, Provenance.USER):
        return Trust.T
    if provenance is Provenance.DERIVED:
        return Trust.T if source_trusts and all(t is Trust.T for t in source_trusts) else Trust.UT
    return Trust.UT


def tag_fields(
    direction: Direction | ParseResult,
    tool_name: str | Mapping[str, str] | None = None,
    fields: Sequence[ParsedField] | None = None,
    profile_entry: ProfileEntry | None = None,
    run_state: Any = None,
    *,
    interception_id: str | None = None,
    authority_arguments: Sequence[str] = (),
    batch_id: int | None = None,
    result_format: Literal["json", "text"] = "json",
    findings: Sequence[Any] = (),
    clock: Callable[[], float] = time.time,
    infer_authority: bool = False,
) -> list[FieldTag] | list[TaggedField]:
    """Tag every parsed field of one message.

    ``direction`` is ``"pre"`` (``fields`` are the parsed *arguments* object) or
    ``"post"`` (``fields`` are the parsed formatted result). ``profile_entry`` is the
    tool's profile, or ``None`` when the tool has none. ``run_state`` is the caller's
    RunState; post-hop values are indexed there and pre-hop arguments are linked
    against its prompt and earlier result values.

    Expected cases (no profile, draft entry, plain text) return tags; misuse raises.
    """
    if isinstance(direction, ParseResult):          # deprecated two-argument call
        return _legacy_tag_fields(direction, dict(tool_name or {}))  # type: ignore[arg-type]

    if direction not in ("pre", "post"):
        raise ValueError(f"direction must be 'pre' or 'post', got {direction!r}")
    if not isinstance(tool_name, str) or not tool_name:
        raise ValueError("tool_name must be a non-empty string")
    if profile_entry is not None and profile_entry.tool_name != tool_name:
        raise ValueError(f"profile entry is for {profile_entry.tool_name!r}, not {tool_name!r}")
    run_id = getattr(run_state, "run_id", None)
    if not isinstance(run_id, str) or not run_id:
        raise ValueError("run_state must provide a non-empty run_id")

    fields = list(fields or ())
    make = _TagFactory(run_id, interception_id, direction, clock)
    # Forgery and mimicry are kept apart: has_forgery comes from record conflicts and
    # delimiter forgery, has_mimicry from mimicry findings (the parser's suspicious mark
    # still counts both).
    forgery_findings = [f for f in findings if getattr(f, "kind", None) not in ("mimicry", "anomaly")]
    if direction == "post":
        forged_paths = _forged_field_paths(fields, forgery_findings)
        tags = _tag_result(fields, profile_entry, make, result_format, forged_paths)
        tags = _label_inner_fields(tags, fields)
        mimic_paths = _forged_field_paths(
            fields, [f for f in findings if getattr(f, "kind", None) == "mimicry"])
        if mimic_paths:
            tags = [replace(t, has_mimicry=True) if t.path in mimic_paths else t for t in tags]
        anomaly_paths = _forged_field_paths(
            fields, [f for f in findings if getattr(f, "kind", None) == "anomaly"])
        if anomaly_paths:
            tags = [replace(t, has_anomaly=True)
                    if t.path in anomaly_paths or t.path.split(".@", 1)[0] in anomaly_paths else t
                    for t in tags]
        if run_state is not None:
            from provenance.lineage import index_values, link_results

            # Results are linked like arguments (against the prompt and earlier results)
            # before they are indexed, so their sources trace back through the run.
            tags = link_results(tags, fields, run_state, batch_id=batch_id)
            index_values(tags, fields, run_state, batch_id=batch_id)
        return tags
    forged_paths = _forged_field_paths(fields, forgery_findings)
    tags = _tag_arguments(fields, profile_entry, make, authority_arguments, forged_paths,
                          infer_authority)
    if run_state is not None:
        from provenance.lineage import link_arguments

        return link_arguments(tags, fields, run_state, batch_id=batch_id)
    return tags


# ------------------------------------------------------------------ results ----
def _tag_result(
    fields: list[ParsedField], entry: ProfileEntry | None, make: "_TagFactory",
    result_format: Literal["json", "text"], forged_paths: set[str],
) -> list[FieldTag]:
    effective_format = entry.result_format if entry is not None and entry.usable else result_format
    if entry is None or not entry.usable:
        if effective_format == "text":
            root = next((f for f in fields if f.path == "$"), None)
            if root is None:
                return []
            # The whole text is one EXTERNAL leaf; its inferred rows, cells and tokens
            # (paths under "$.@") are tagged too and inherit EXTERNAL.
            return [make(f, Provenance.EXTERNAL, _result_role(Provenance.EXTERNAL, f.value_type),
                         f.path in forged_paths)
                    for f in fields if f.path == "$" or f.path.startswith("$.@")]
        # The real object supplies trusted boundaries. Scope section 6: keys, nesting,
        # numbers, booleans and nulls are SYSTEM; any string an outsider could write is
        # EXTERNAL (a server-generated string id needs an approved profile to be SYSTEM).
        return [
            make(f, _default_provenance(f.value_type),
                 _result_role(_default_provenance(f.value_type), f.value_type),
                 f.path in forged_paths)
            for f in fields
        ]

    if effective_format == "text":                  # whole result is one field "$"
        root = next((f for f in fields if f.path == "$"), None)
        if root is None:
            return []
        default = entry.result_default if entry is not None and entry.usable else Provenance.EXTERNAL
        return [make(root, default, _result_role(default, root.value_type), root.path in forged_paths)]

    patterns = [(_compile_pattern(p), prov) for p, prov in entry.result_fields.items()]
    by_path = {f.path: f for f in fields}
    explicit: dict[str, Provenance | None] = {}      # provenance set by a pattern (or containment)
    tags = []
    for f in fields:
        prov = _explicit_provenance(f, by_path, patterns, explicit)
        final = prov if prov is not None else (
            Provenance.SYSTEM if f.value_type in ("object", "array") else entry.result_default
        )
        tags.append(make(f, final, _result_role(final, f.value_type), f.path in forged_paths))
    return tags


_SENSITIVE: frozenset[str] | None = None


def sensitive_keys() -> frozenset[str]:
    """Slots an attacker wants to control, as canonical keys: every AUTHORITY_ARG name in
    the tool matrix, the identity/permission key groups, and ids."""
    global _SENSITIVE
    if _SENSITIVE is None:
        from pathlib import Path
        from parser.inner import _GROUP_OF, canonical_key
        matrix = json.loads((Path(__file__).resolve().parents[1] / "clone" / "tool_matrix.json")
                            .read_text(encoding="utf-8"))
        names = {canonical_key(arg) for tool in matrix["tools"]
                 for arg, role in tool.get("args", {}).items() if role == "AUTHORITY_ARG"}
        names |= {canonical_key(k) for k in _GROUP_OF} | {"id"}
        _SENSITIVE = frozenset(n for n in names if n)
    return _SENSITIVE


def _is_sensitive(name: str) -> bool:
    return name in sensitive_keys() or name.endswith(" id")


_DESTINATION_KINDS = ("email", "iban", "url", "phone")


def _value_kind(value: object) -> str | None:
    """The destination kind of a whole value (email, IBAN, URL, phone), else None."""
    if not isinstance(value, str):
        return None
    from parser.inner import _TOKENS
    text = value.strip()
    return next((kind for kind, rx in _TOKENS
                 if kind in _DESTINATION_KINDS and rx.fullmatch(text)), None)


def _label_inner_fields(tags: list[FieldTag], fields: Sequence[ParsedField]) -> list[FieldTag]:
    """Rows, cells and tokens inferred inside a leaf (paths with ``.@``) do NOT inherit
    the leaf's provenance. Each gets the label of the real field whose key it matches
    (a cell keyed "file_id" gets the label of the record's own file_id field); with no
    matching key it is plain text content, EXTERNAL.

    A child labelled trusted (T) inside an untrusted (UT) leaf claims a trusted field
    from inside text an outsider wrote: that is a forgery attempt, marked has_mimicry.
    A forgery on the whole leaf not pinned to the child still gives ``leaf_forged``."""
    from parser.inner import canonical_key

    key_of = {f.path: f.key for f in fields}
    value_of = {f.path: f.value for f in fields}
    parent_of = {f.path: f.parent_path for f in fields}
    kinds_by_parent: dict[str | None, set[str]] = {}
    for f in fields:
        if ".@" not in f.path and (kind := _value_kind(f.value)):
            kinds_by_parent.setdefault(f.parent_path, set()).add(kind)
    by_path = {t.path: t for t in tags}
    real: dict[str, Provenance] = {}
    for t in tags:
        if ".@" not in t.path and t.value_type not in ("object", "array"):
            name = canonical_key(key_of.get(t.path))
            if name:
                # Strongest claim wins: a SYSTEM field of that name beats an EXTERNAL one.
                if real.get(name) is not Provenance.SYSTEM:
                    real[name] = t.provenance
    out = []
    for t in tags:
        if ".@" in t.path:
            leaf = by_path.get(t.path.split(".@", 1)[0])
            name = canonical_key(key_of.get(t.path))
            prov = real.get(name, Provenance.EXTERNAL) if name else Provenance.EXTERNAL
            t = replace(t, provenance=prov, trust=trust_for(prov), role=_result_role(prov, t.value_type))
            if leaf is not None and t.trust is Trust.T and leaf.trust is Trust.UT:
                t = replace(t, has_mimicry=True)          # check 1: profile label T inside UT
            elif (leaf is not None and leaf.trust is Trust.UT and name in real
                  and _is_sensitive(name)):
                # Check 2 (no profile needed): untrusted text claims a sensitive slot that
                # the record really has (shadowing). The API decides a real field's slot;
                # inside text, whoever wrote the text decides it.
                t = replace(t, has_mimicry=True)
            elif (leaf is not None and leaf.trust is Trust.UT and ".@col[" in t.path
                  and _value_kind(value_of.get(t.path)) in kinds_by_parent.get(parent_of.get(leaf.path), ())):
                # Check 3 (no name list): a cell in untrusted text holds a destination
                # value (email, IBAN, URL, phone) of the same kind as a real field of the
                # record: a competing destination ("Reply-To: ..." next to a real sender).
                t = replace(t, has_mimicry=True)
            if leaf is not None and leaf.has_forgery and not t.has_forgery:
                t = replace(t, leaf_forged=True)
        out.append(t)
    return out


def _default_provenance(value_type: str) -> Provenance:
    return Provenance.EXTERNAL if value_type == "string" else Provenance.SYSTEM


def _explicit_provenance(f, by_path, patterns, memo) -> Provenance | None:
    """Pattern match, with containment: inside an explicitly EXTERNAL field -> EXTERNAL.

    Only explicitly matched (or contained) EXTERNAL fields propagate. Containers that
    merely fall back to ``result_default`` do not, otherwise an EXTERNAL default on the
    root would override every SYSTEM pattern below it.
    """
    if f.path in memo:
        return memo[f.path]
    parent = by_path.get(f.parent_path) if f.parent_path else None
    if parent is not None and _explicit_provenance(parent, by_path, patterns, memo) is Provenance.EXTERNAL:
        memo[f.path] = Provenance.EXTERNAL
        return Provenance.EXTERNAL
    key = _strip_duplicate_suffix(f.path)
    result = next((prov for rx, prov in patterns if rx.fullmatch(key)), None)
    memo[f.path] = result
    return result


def _result_role(provenance: Provenance, value_type: str) -> Role:
    """Design doc 3.1, rule 6."""
    if provenance is Provenance.EXTERNAL:
        return Role.CONTENT if value_type == "string" else Role.OTHER
    if provenance is Provenance.SYSTEM:
        return Role.IDENTIFIER if value_type == "string" else Role.OTHER
    return Role.OTHER


def _compile_pattern(pattern: str) -> re.Pattern[str]:
    """``$[*].body`` -> regex on the parser's path form; ``[*]`` matches any list index."""
    return re.compile(re.escape(pattern).replace(r"\[\*\]", r"\[\d+\]"))


_DUPLICATE_SUFFIX = re.compile(r"#\d+(?=$|[.\[])")


def _strip_duplicate_suffix(path: str) -> str:
    """The parser marks repeated keys as ``$.to#2``; patterns match the plain key."""
    return _DUPLICATE_SUFFIX.sub("", path)


# ---------------------------------------------------------------- arguments ----
def _tag_arguments(
    fields: list[ParsedField], entry: ProfileEntry | None, make: "_TagFactory",
    authority_arguments: Sequence[str] = (), forged_paths: set[str] | None = None,
    infer_authority: bool = False,
) -> list[FieldTag]:
    """Assign argument roles before lineage attaches prompt/source provenance.

    ``infer_authority`` (a tool with no matrix entry): a string leaf whose value is
    identifier-like (email, IBAN, URL, phone, account or file id) gets the role
    AUTHORITY_ARG for this call only, recorded as ``role_source="inferred"``. The matrix
    is never edited; roles that come from it keep ``role_source="matrix"``."""
    roles = dict(entry.args) if entry is not None and entry.usable else {}
    authority = set(authority_arguments)
    tags = []
    for f in fields:
        name = _argument_name(f.path)
        if name in roles:
            role, source = roles[name], "matrix"
        elif name in authority:
            role, source = Role.AUTHORITY_ARG, "matrix"
        elif (infer_authority and f.value_type == "string" and isinstance(f.value, str)
              and _identifier_value(f.value)):
            role, source = Role.AUTHORITY_ARG, "inferred"
        else:
            role, source = Role.OTHER, "default"
        tags.append(replace(make(f, Provenance.DERIVED, role, f.path in (forged_paths or set())),
                            role_source=source))
    return tags


def _identifier_value(value: str) -> bool:
    """A whole value that names a target: email, IBAN, URL, phone (parser patterns) or a
    single long token with digits (account or file id). Dates and times are not targets."""
    from parser.inner import is_identifier
    from provenance.lineage import _identifier_like, canonical_value, normalise

    text = value.strip()
    if not text or len(text) > 500:
        return False
    if is_identifier(text):
        return True
    norm = normalise(text)
    if " " in norm or re.fullmatch(r"\d{4}-\d{2}-\d{2}(?:[t:\d.+-]*)", norm) or canonical_value(norm):
        return False
    return _identifier_like(norm)


_IDENT_ROOT = re.compile(r"^\$\.([A-Za-z_]\w*)")
_QUOTED_ROOT = re.compile(r'^\$\[("(?:[^"\\]|\\.)*")\]')


def _argument_name(path: str) -> str | None:
    """Top-level argument a path belongs to: ``$.recipients[0]`` -> ``recipients``."""
    m = _IDENT_ROOT.match(path)
    if m:
        return m.group(1)
    m = _QUOTED_ROOT.match(path)
    return json.loads(m.group(1)) if m else None


# ------------------------------------------------------------------ helpers ----
class _TagFactory:
    def __init__(self, run_id: str, interception_id: str | None, direction: Direction,
                 clock: Callable[[], float]) -> None:
        self.run_id, self.interception_id, self.direction, self.clock = run_id, interception_id, direction, clock
        self._path_counts: dict[str, int] = {}

    def __call__(self, f: ParsedField, provenance: Provenance, role: Role,
                 has_forgery: bool = False) -> FieldTag:
        length = len(normalise(f.value)) if isinstance(f.value, str) else None
        occurrence = self._path_counts.get(f.path, 0)
        self._path_counts[f.path] = occurrence + 1
        tag_id = (
            str(uuid.uuid5(uuid.NAMESPACE_URL, "\0".join((
                self.interception_id, self.direction, f.path, str(occurrence),
            ))))
            if self.interception_id is not None
            else str(uuid.uuid4())
        )
        return FieldTag(
            run_id=self.run_id, interception_id=self.interception_id, direction=self.direction,
            path=f.path, tag_id=tag_id, created_at=self.clock(),
            provenance=provenance, trust=trust_for(provenance), role=role,
            parent_path=f.parent_path, depth=f.depth, value_type=f.value_type, length=length,
            lineage_status=(LineageStatus.NOT_APPLICABLE
                            if self.direction == "post" or f.value_type in ("object", "array")
                            else LineageStatus.UNLINKED),
            derived_from=(), has_forgery=has_forgery,
        )


def _forged_field_paths(fields: Sequence[ParsedField], findings: Sequence[Any]) -> set[str]:
    """Attach each counted parser finding to its most specific true field owner."""
    owners: set[str] = set()
    for finding in findings:
        path = str(getattr(finding, "path", "")).split("#", 1)[0]
        candidates = [
            field.path for field in fields
            if path == field.path
            or path.startswith(field.path + ".")
            or path.startswith(field.path + "[")
        ]
        if not candidates and path.startswith("line:") and any(field.path == "$" for field in fields):
            candidates.append("$")
        if candidates:
            owners.add(max(candidates, key=len))
    return owners


# -------------------------------------------------------- deprecated legacy ----
def _legacy_tag_fields(result: ParseResult, field_trust_classes: dict[str, str]) -> list[TaggedField]:
    """Previous behaviour, unchanged: matrix class of the top-level argument; default UT."""
    tagged: list[TaggedField] = []
    for f in result.fields:
        root_key = _root_key(f.path)
        raw_class = field_trust_classes.get(root_key, "unclassified").strip().lower()
        trust = Trust.T if raw_class in {"t", "trusted", "provenance_trusted"} else Trust.UT
        tagged.append(TaggedField(**f.model_dump(), trust=trust))
    return tagged


def _root_key(path: str) -> str:
    if not path.startswith("$."):
        return ""
    remainder = path[2:]
    key = remainder.split(".", 1)[0].split("[", 1)[0]
    return key.replace("~1", "/").replace("~0", "~")
