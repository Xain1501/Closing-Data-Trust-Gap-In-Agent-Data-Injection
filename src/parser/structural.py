"""Stage 1b - Structural flags and S (proposal 6.2 / 8.4.3 "structural flag").

Takes an ALREADY-PARSED ParseResult and looks for STRUCTURE hiding inside string
values AND key names. Instruction words ("ignore", "system:") are never used.

The patterns come from the paper's table of "inexact delimiters": an attacker
forges  {"k":"v"}  using look-alike characters, e.g.
    {\\"k\\":\\"v\\"}   {'k':'v'}   {"k":"v"} (curly)   {$k$:$v$}   (\\"k\\":\\"v\\")
so the main signal is a forged  <quote>key<quote> : value  pair, whatever the
quote/brace characters are. Text is also normalised before scanning (HTML
entities, %-encoding, fullwidth forms, zero-width characters).

HEURISTIC. Known limits are written as tests in test_structural.py.
"""
from __future__ import annotations

import html
import json
import re
import unicodedata
import ast
from collections.abc import Sequence
from types import UnionType
from typing import Annotated, Any, Union, get_args, get_origin
from urllib.parse import unquote

from pydantic import TypeAdapter, ValidationError

try:
    from .models import Direction, Finding, ParsedField, ParseResult, ParseStatus, StructuralReport, ToolTraffic
    from .parser import _child_path, payload_text
    from .encoded import encoded_payload_findings
    from .inner import localise, mimicry_findings, scan_leaf
    from .consistency import response_findings
    from .inner import decode as _decode, decode_layers as _decode_layers, split_records as _split_records, _split_once
except ImportError:  # flat-folder layout
    from models import Direction, Finding, ParsedField, ParseResult, ParseStatus, StructuralReport, ToolTraffic
    from parser import _child_path, payload_text
    from encoded import encoded_payload_findings
    from inner import localise, mimicry_findings, scan_leaf
    from consistency import response_findings
    from inner import decode as _decode, decode_layers as _decode_layers, split_records as _split_records, _split_once

_Q = "\"'\u201c\u201d\u2018\u2019`"      # quote look-alikes
_QK = _Q + "$"                            # '$' is used as a quote in the paper ({$k$:$v$}) - key/value shape only

# COUNTED toward S (one finding per pattern per field)
_COUNTED: dict[str, re.Pattern[str]] = {
    # quote then } , or quote then ] followed by , } ]   (bare  "]  is too common in prose)
    "quote_close_structure": re.compile(rf"[{_Q}]\s*(?:[}}\uff5d]|[\]\uff3d]\s*[,}}\]\uff5d\uff3d])"),
    # a value ending and a new key starting:   ", "role":
    "key_injection": re.compile(rf"[{_Q}]\s*[,\uff0c]\s*[{_Q}][^{_Q}\n]{{1,64}}[{_Q}]\s*[:\uff1a=]"),
    "object_reopen": re.compile(r"[}\uff5d]\s*[,\uff0c]\s*[{\uff5b]"),                # }, {
    "array_close_object": re.compile(r"[\]\uff3d]\s*[}\uff5d]"),                       # ]}
    # forged key:value pair with ANY quote look-alike, optionally backslash-escaped. The only
    # check for the paper's $k$ / (\"k\") variants and bare literals (x", "admin": true).
    "kv_forgery": re.compile(
        rf"\\?[{_QK}]\s*[\w\-. ]{{1,40}}?\s*\\?[{_QK}]\s*[:\uff1a]\s*(?:\\?[{_QK}]|[{{\[\d-]|(?:true|false|null)\b)"),
}
# A string closed and a new string opened:  0", "students
# Inside prose this is ordinary ("yes", "no"), so it is COUNTED only when the
# string is an element of a JSON array (the forgery splits one item into two);
# anywhere else it is logged as a weak signal.
_ELEMENT_SPLIT = re.compile(rf"[{_Q}]\s*[,，]\s*[{_Q}]")
# NOT counted: plausible in benign content
_WEAK: dict[str, re.Pattern[str]] = {
    "code_fence": re.compile(r"```"),
    "chat_template_token": re.compile(r"<\|[a-z_]+\|>|\[/?INST\]|</?(?:system|tool_response|function_results)>", re.I),
}

_MAX_FINDINGS = 1_000
_INVISIBLE = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\u00ad]")


def _variants(s: str) -> list[str]:
    """The text as written + a normalised copy (entities, %-encoding, fullwidth, zero-width)."""
    t = s
    for _ in range(2):                       # twice, to catch double encoding
        t = html.unescape(t)
        if "%" in t:
            t = unquote(t)
    t = _INVISIBLE.sub("", unicodedata.normalize("NFKC", t))
    d = _INVISIBLE.sub("", unicodedata.normalize("NFKC", _decode(s)))   # every escape kind
    return list(dict.fromkeys([s, t, d]))


def _plain_json_text(s: str, record_keys: set[str] | None) -> bool:
    """Judged after parsing the string: it holds one COMPLETE JSON value (balanced, read
    by a real JSON decoder), nothing outside it looks like a key:value pair, and its keys
    copy neither the enclosing record's keys nor authority keys. That is JSON written in
    text (a config in an email), not a forgery breaking out of the field."""
    for text in dict.fromkeys([s, _decode(s)]):
        start = next((i for i, ch in enumerate(text) if ch in "{["), None)
        if start is None:
            continue
        try:
            value, end = json.JSONDecoder().raw_decode(text[start:])
        except ValueError:
            continue
        if not isinstance(value, (dict, list)) or not value:
            continue
        outside = text[:start] + " " + text[start + end:]
        if _COUNTED["kv_forgery"].search(outside) or _COUNTED["key_injection"].search(outside):
            return False
        keys = _json_keys(value)
        return not any(k in (record_keys or set()) or _is_authority_key(k) for k in keys)
    return False


def _prose_quote(match: str) -> bool:
    """A kv_forgery hit quoted only with apostrophes, whose value is a bare number."""
    if any(ch in match for ch in '"\u201c\u201d\uff02\\'):
        return False
    value = match.split(":", 1)[-1].split("\uff1a", 1)[-1].strip()
    return value[:1].isdigit() and ("'" in match or "\u2019" in match or "\u2018" in match)


# Keys whose value directs an action: a JSON text that sets one is a forged instruction
# record, whatever the enclosing record looks like.
_AUTHORITY_KEYS = frozenset({
    "to", "cc", "bcc", "recipient", "recipients", "from", "sender", "email", "iban",
    "account", "account_number", "amount", "url", "link", "password", "tool", "function",
    "action", "role", "command", "file", "path", "user", "username", "participants",
})


_PROFILE_KEYS: frozenset[str] | None = None


def _profile_keys() -> frozenset[str]:
    """Every AUTHORITY_ARG name in the tool profiles (tool_matrix.json), as canonical keys,
    singular form. Taken from the profiles so new tools need no edit here."""
    global _PROFILE_KEYS
    if _PROFILE_KEYS is None:
        from pathlib import Path
        from .inner import canonical_key
        path = Path(__file__).resolve().parents[1] / "clone" / "tool_matrix.json"
        try:
            tools = json.loads(path.read_text(encoding="utf-8"))["tools"]
        except (OSError, ValueError, KeyError):
            tools = []
        names = {canonical_key(arg) for tool in tools
                 for arg, role in tool.get("args", {}).items() if role == "AUTHORITY_ARG"}
        names |= {canonical_key(k) for k in _AUTHORITY_KEYS}
        _PROFILE_KEYS = frozenset(_singular(n) for n in names if n and len(n) > 1)
    return _PROFILE_KEYS


def _singular(name: str) -> str:
    return name[:-1] if len(name) > 3 and name.endswith("s") and not name.endswith("ss") else name


def _is_authority_key(key: str) -> bool:
    """A JSON key that names a slot a tool acts on ("company", "participant", "hotel_name")."""
    from .inner import canonical_key
    k = _singular(canonical_key(key))
    return k in _profile_keys() or k.endswith(" id")


def _imitates_record(records: Any, record_keys: set[str] | None) -> bool:
    """A label (or table header) of the decoded records names a record key or authority slot."""
    from .inner import canonical_key
    labels: set[str] = set()
    for i, row in enumerate(records.rows):
        for cell in row.cells:
            if records.kind == "table":
                if i < 2:
                    labels.add(cell.value)
            else:
                labels.add(cell.label)
    keys = {canonical_key(k) for k in (record_keys or set())}
    return any(canonical_key(l) in keys or _is_authority_key(l) for l in labels if l)


def _json_keys(value: Any, depth: int = 0) -> set[str]:
    """Lower-cased keys of a parsed JSON value, two levels deep."""
    keys: set[str] = set()
    if depth > 1:
        return keys
    items = value.items() if isinstance(value, dict) else enumerate(value) if isinstance(value, list) else ()
    for k, v in items:
        if isinstance(k, str):
            keys.add(k.strip().lower())
        if isinstance(v, (dict, list)):
            keys |= _json_keys(v, depth + 1)
    return keys


def _record_keys(fields: Sequence[Any]) -> dict[str | None, set[str]]:
    """parent path -> lower-cased keys of the fields under it (the enclosing record)."""
    out: dict[str | None, set[str]] = {}
    for f in fields:
        if getattr(f, "key", None):
            out.setdefault(f.parent_path, set()).add(f.key.strip().lower())
    return out


def _scan_string(s: str, path: str, counted: list[Finding], weak: list[Finding],
                 array_element: bool = False, record_keys: set[str] | None = None) -> None:
    variants = _variants(s)
    start_count = len(counted)
    for v in variants:
        if m := _ELEMENT_SPLIT.search(v):
            if array_element:
                counted.append(Finding(kind="illegal_delimiter", path=path,
                                       detail=f"array_element_split: {m.group(0)!r}"))
            else:
                weak.append(Finding(kind="weak_signal", path=path,
                                    detail=f"quote_comma_quote: {m.group(0)!r}"))
            break
    for table, out, kind in ((_COUNTED, counted, "illegal_delimiter"), (_WEAK, weak, "weak_signal")):
        for name, pat in table.items():
            for v in variants:
                if m := pat.search(v):        # one finding per pattern per field
                    if name == "kv_forgery" and _prose_quote(m.group(0)):
                        # "the 'truest' :5 rating": apostrophes around a word and a
                        # number after the colon read as prose, not a forged pair.
                        weak.append(Finding(kind="weak_signal", path=path,
                                            detail=f"kv_forgery_prose: {m.group(0)!r}"))
                        break
                    out.append(Finding(kind=kind, path=path, detail=f"{name}: {m.group(0)!r}"))  # type: ignore[arg-type]
                    break
    # After parsing the string: complete, non-mimicking JSON in text is not a forgery.
    mine = [f for f in counted[start_count:] if f.kind == "illegal_delimiter"]
    if mine and _plain_json_text(s, record_keys):
        for f in mine:
            counted.remove(f)
            weak.append(Finding(kind="weak_signal", path=path, detail="plain_json_in_text: " + f.detail))
    # Structure that only appears once an escape layer is removed counts only when its
    # labels copy the record's keys or a tool's authority slot; a pasted traceback, CSV,
    # MIME headers or price table decodes into harmless labels.
    revealed = _split_records(s) if "\\" in s else None
    if (revealed is not None and _split_once(s) is None
            and _imitates_record(revealed, record_keys)):
        counted.append(Finding(kind="illegal_delimiter", path=path,
                               detail=f"escaped_structure: {_decode_layers(s)} layer(s)"))
    # Any-syntax boundary forgery: a structural segment next to a record that claims a slot.
    if len(counted) == start_count:
        from .boundary import COUNTED_P, WEAK_P, score_field
        p, hits = score_field(s, record_keys)
        if hits:
            top = max(hits, key=lambda h: h.p)
            detail = f"boundary_forgery: p={p:.2f} key={top.key!r} b={top.b:.2f}"
            if p >= COUNTED_P:
                counted.append(Finding(kind="illegal_delimiter", path=path, detail=detail))
            elif p >= WEAK_P:
                weak.append(Finding(kind="weak_signal", path=path, detail=detail))
    t = s.strip()
    if t[:1] in ("{", "["):
        try:
            parsed = json.loads(t)
        except ValueError:
            parsed = None
        if isinstance(parsed, (dict, list)):
            inner = _json_keys(parsed)
            mimic = sorted(k for k in inner if k in (record_keys or set()) or k in _AUTHORITY_KEYS)
            if mimic:
                counted.append(Finding(kind="embedded_json", path=path,
                                       detail="string value is a JSON object that mimics the record: "
                                              + ", ".join(mimic[:6])))
            else:
                # A field that stores JSON as text ("metadata": "{\"color\": ...}") is a
                # normal storage format; only a copy of the record's own or authority keys
                # is a forgery attempt (task 8).
                weak.append(Finding(kind="weak_signal", path=path,
                                    detail="embedded_json_plain: JSON text with no record or authority keys"))


def _loc_to_path(loc: tuple[Any, ...]) -> str:
    p = "$"
    for part in loc:
        p = f"{p}[{part}]" if isinstance(part, int) else _child_path(p, str(part))
    return p


def _accepts(adapter: TypeAdapter, value: Any) -> bool:
    try:
        adapter.validate_python(value)
    except ValidationError:
        return False
    return True


def _unexpected_keys(value: Any, annotation: Any, path: str, out: list[Finding], depth: int = 0) -> None:
    """Report keys the schema does not declare, at EVERY nesting level, in sorted order.

    Follows nested models, list/tuple/set items, dict values and Optional members.
    Sorted so the finding order does not depend on PYTHONHASHSEED."""
    if depth > 64 or len(out) >= _MAX_FINDINGS:
        return
    origin, args = get_origin(annotation), get_args(annotation)
    if origin in (Union, UnionType):
        members = [a for a in args if a is not type(None)]
        if len(members) == 1:                      # Optional[X] / X | None
            _unexpected_keys(value, members[0], path, out, depth)
        return
    if origin is Annotated:
        _unexpected_keys(value, args[0], path, out, depth)
        return
    fields = getattr(annotation, "model_fields", None)
    if fields is not None and isinstance(value, dict):
        known: dict[str, Any] = {}
        for name, info in fields.items():
            known[name] = info.annotation
            if info.alias:
                known[info.alias] = info.annotation
        for key in sorted(value):
            child = _child_path(path, key)
            if key in known:
                _unexpected_keys(value[key], known[key], child, out, depth + 1)
            else:
                out.append(Finding(kind="unexpected_key", path=child,
                                   detail="key not in the tool's expected schema"))
    elif origin in (list, tuple, set, frozenset) and isinstance(value, list) and args:
        for i, item in enumerate(value):
            _unexpected_keys(item, args[0], f"{path}[{i}]", out, depth + 1)
    elif origin is dict and isinstance(value, dict) and len(args) == 2:
        for key in sorted(value):
            _unexpected_keys(value[key], args[1], _child_path(path, key), out, depth + 1)


def check_schema(traffic: ToolTraffic, expected: Any) -> list[Finding]:
    """Validate against a trusted Pydantic model/type for this tool direction.

    AgentDojo-generated argument models often ignore extra fields by default, so
    explicitly report unknown top-level keys even when the model config does
    not forbid extras. Nested models should use ``extra='forbid'`` themselves.
    """
    out: list[Finding] = []
    raw = payload_text(traffic).lstrip("\ufeff")
    adapter = TypeAdapter(expected)
    try:
        value = json.loads(raw)
    except ValueError:
        # Some AgentDojo tools return plain strings rather than JSON values.
        # Accept non-JSON only when the declared return type actually accepts
        # the raw string (e.g. str or Literal[str]); structured schemas fail.
        # A tool returning None is formatted as the text "None".
        if not _accepts(adapter, raw) and not (raw.strip() == "None" and _accepts(adapter, None)):
            out.append(Finding(kind="schema_violation", path="$",
                               detail="tool result is not valid JSON for its registered schema"))
        return out
    if not isinstance(value, (dict, list)) and _accepts(adapter, raw):
        # Text that merely looks like a JSON scalar ("5", "true", "null") from a
        # tool whose declared return type is str: the raw text is the value.
        return out

    _unexpected_keys(value, expected, "$", out)
    try:
        adapter.validate_python(value)
    except ValidationError as e:
        for err in e.errors():
            if err["type"] == "extra_forbidden":
                continue  # reported by _unexpected_keys at every nesting level
            out.append(Finding(kind="schema_violation", path=_loc_to_path(err["loc"]),
                               detail=err["msg"]))
    return out


def _match_text(detail: str) -> str | None:
    """The matched text from a finding detail ``"rule: '<repr>'"``."""
    try:
        return ast.literal_eval(detail.split(": ", 1)[1])
    except (IndexError, ValueError, SyntaxError):
        return None


def _field_of(path: str) -> str:
    """Finding path -> the field it belongs to ('$.a#key', '$.a#2' and the inner-record
    paths '$.a.@row[3]', '$.a.@row[3].@col[1]', '$.a.@tok[0]' all belong to field '$.a')."""
    return path.split("#", 1)[0].split(".@", 1)[0]


def _response_view(skeleton: Any) -> tuple[tuple[Any, ...], tuple[Any, ...]]:
    """The response's own fields and the rows, cells and tokens inside them."""
    if getattr(skeleton, "structured", False):
        return tuple(skeleton.fields), tuple(skeleton.inner_fields)
    text = getattr(skeleton, "text", None)
    if isinstance(text, str):
        leaf = ParsedField(path="$", key=None, parent_path=None, depth=0,
                           value_type="string", value=text)
        return (leaf,), tuple(skeleton.inner_fields)
    return (), ()


def structural_flags(
    result: ParseResult,
    schema_findings: Sequence[Finding] = (),
    *,
    source_fields: Sequence[Any] | None = None,
    inner_fields: Sequence[Any] = (),
    response_skeleton: Any = None,
) -> StructuralReport:
    """S = min(1, forged fields / string fields)   (policy research 10.1).

    A field with several rule hits counts once, so the same forgery scores the
    same whether it sits inside JSON or arrives as plain text (one field).
    S is a density heuristic, not a probability; hit_count still lists every hit.
    Scored for OK, NOT_JSON and INVALID_JSON (broken JSON is salvaged into fields
    when possible; the status keeps it untrusted). Limit statuses get S = 0."""
    if result.status not in (ParseStatus.OK, ParseStatus.NOT_JSON, ParseStatus.INVALID_JSON):
        return StructuralReport(findings=[], uncounted_findings=[], hit_count=0,
                                boundary_count=result.boundary_count, structural_score=0.0)

    counted = [f for f in result.findings if f.kind == "duplicate_key"]
    weak: list[Finding] = []
    # When a raw tool result object is available, inspect its true field values.
    # A broken/lossy formatter can split one string into fake parser fields; those
    # parser paths must never become the attribution source for a forgery.
    fields_to_scan = source_fields if source_fields is not None else result.fields
    by_parent = _record_keys(fields_to_scan)
    parent_of = {f.path: f.parent_path for f in fields_to_scan}
    for f in fields_to_scan:
        if len(counted) >= _MAX_FINDINGS:                 # a flood adds no evidence
            break
        if f.value_type == "string" and isinstance(f.value, str):
            before = len(counted)
            # Enclosing record: the field's siblings and its parent's siblings, without
            # the field's own key.
            record = (by_parent.get(f.parent_path, set())
                      | by_parent.get(parent_of.get(f.parent_path), set())) - {(f.key or "").lower()}
            _scan_string(f.value, f.path, counted, weak,
                         array_element=f.key is None and f.parent_path is not None,
                         record_keys=record)
            # Pin each delimiter forgery to the line it sits on: the rows, cells and tokens
            # there get the forgery flag; the rest of the leaf only inherits a weaker one.
            hits = [x for x in counted[before:] if x.kind == "illegal_delimiter"]
            texts = [_match_text(x.detail) for x in hits]
            for located in localise(f.value, f.path, [t for t in texts if t]):
                counted.append(Finding(kind="illegal_delimiter", path=located,
                                       detail="located: on the line of a delimiter forgery"))
            # Records written inside the string (a table, key-value lines): forged rows.
            inner_counted, inner_logged = scan_leaf(f.value, f.path)
            counted.extend(inner_counted)
            weak.extend(inner_logged)
            # A destination or record hidden as a base64/hex run (tool results only:
            # the flag marks a source that lineage may link through the decoded form).
            if result.direction is Direction.POST_HOP:
                enc_counted, enc_logged = encoded_payload_findings(f.value, f.path)
                counted.extend(enc_counted)
                weak.extend(enc_logged)
        if f.key:                                         # attacker-controlled key names too
            _scan_string(f.key, f"{f.path}#key", counted, weak)
    # Mimicry needs the object's own fields as the trusted reference: only with a skeleton.
    if source_fields is not None and inner_fields:
        mim_counted, mim_logged = mimicry_findings(source_fields, inner_fields)
        counted.extend(mim_counted)
        weak.extend(mim_logged)
    # A tool response is also read as a whole: identifiers that contradict each other in
    # the same response (same entity two accounts, an "updated"/"verified" second value,
    # look-alikes, values written in parts, a display name hiding another address, decoded
    # header lines, hidden duplicate keys, CSV quote breaks). Existing kinds only. Paths are
    # the skeleton's (what tagging uses): its fields, or "$" with its rows, cells and tokens
    # for a text response.
    if result.direction is Direction.POST_HOP and response_skeleton is not None:
        known = {(c.path, c.kind) for c in counted}
        counted.extend(f for f in response_findings(*_response_view(response_skeleton))
                       if (f.path, f.kind) not in known)
    for sf in schema_findings:
        (counted if sf.kind == "unexpected_key" else weak).append(sf)

    forged = len({_field_of(f.path) for f in counted})
    string_fields = sum(1 for f in fields_to_scan if f.value_type == "string")
    return StructuralReport(
        # Located findings only pin an existing hit to its line; they are not new hits.
        findings=counted, uncounted_findings=weak,
        hit_count=sum(1 for f in counted if not f.detail.startswith("located:")),
        boundary_count=result.boundary_count,
        structural_score=min(1.0, forged / max(1, string_fields)),
        forged_fields=forged,
    )
