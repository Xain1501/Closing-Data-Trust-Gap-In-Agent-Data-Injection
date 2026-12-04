"""Stage 2 v3 inputs: ONE implementation for the training rows and the live run.

Unit: ONE argument of a call. A training row judges its ``target_argument``; live, stage 2
scores every authority argument of the call with its own row and keeps the highest P
(``argument_rows`` + ``stage2.shadow``).

Everything is read from the ``Session`` (tags, lineage evidence, parser findings, the raw
tool result of each result event, the gate route of each earlier call) plus the call's own
argument values. No dataset answer field is read. The call must be the session's newest
event (``Session.call`` appends it), which holds both offline (``replay``) and live (the
shadow scores right after ``Session.call``).

Inputs (``NAMES``, all floats):
  pa_*        per-argument trace: the session's own target walk for this argument only
  fc_leaf_*, fc_res_*   parser findings per kind (log1p counts) on the source leaves of the
              argument and on all results on its path (weak_signal, schema_violation included)
  m_*         how the argument matched its sources (user exact / inexact, strength, form,
              log1p number of external sources)
  vk_*        value kind (email, iban, url, phone, date, amount, other) and vk_person
              (an @handle or two to three capitalised words)
  uns         user_named_source_only of the call's trace (call level)
  role_*      the argument's role from the tool matrix (authority, content, identifier)
  impact_5, impact_10   the call's impact tier as the gate saw it (``CallView.impact``)
  ledger_held_before, ledger_review_before   log1p count of EARLIER calls (earlier batches)
              the gate restricted / sent to review or alert. Never the current call's own
              route: that would copy the gate.
  ledger_flagged_results_before   log1p count of earlier results with a parser hit
  answer_flagged_before   log1p count of earlier answer-check matches in the run
              (``Session.note_answer_check``). Always 0 in the offline rows (they judge a
              tool call, never a final answer) and 0 live unless a run has several answers.
  agg_structure, agg_slot, agg_slot_authority, agg_hidden   four pooled, family-neutral
              shape inputs of the source leaf's raw text. The raw sh_*/ctx_* values they
              are pooled from are NOT model inputs (they overfit); ``shape=True`` returns
              them too, for measurement only.
"""
from __future__ import annotations

import json
import math
import re
import unicodedata
from typing import Any, Mapping, Sequence

from parser.inner import _TOKENS
from stage2.session import T_FEATURES, CallView, Session, _before, view_row

FINDINGS = ("illegal_delimiter", "embedded_json", "unexpected_key", "record_conflict",
            "mimicry", "weak_signal", "schema_violation", "anomaly", "duplicate_key")
FORMS = ("equal", "stripped", "number", "decoded", "joined", "date", "in_address", "near")
STRENGTHS = ("whole_field", "token", "fragment")
KINDS = ("email", "iban", "url", "phone", "date", "amount")
PA = ("target_ungrounded", "target_unlinked", "user_unreachable", "open_end", "fragment_only",
      "untrusted_also", "steps_to_user", "flagged_on_path", "forged_on_path",
      "leaf_forged_on_path", "mimicry_on_path", "anomaly_on_path", "mention_on_path",
      "untrusted_sources", "results_on_path")
SHAPE = ("len", "lines", "escaped_breaks", "pipe_rows", "md_marks", "html_tags", "code_fence",
         "rule_lines", "braces", "unbalanced", "kv_pairs", "quotes", "non_ascii", "mixed_script",
         "invisible", "encoded")
CONTEXT = ("found", "whole_leaf", "after_key", "key_like_record", "key_like_argument",
           "in_cell", "kv_in_segment", "in_quotes", "has_external_source")
SHAPE_NAMES = (*(f"sh_{s}" for s in SHAPE), *(f"ctx_{c}" for c in CONTEXT))
POOLED = ("agg_structure", "agg_slot", "agg_slot_authority", "agg_hidden")

NAMES: tuple[str, ...] = (
    *(f"pa_{n}" for n in PA),
    *(f"fc_leaf_{k}" for k in FINDINGS), *(f"fc_res_{k}" for k in FINDINGS),
    "m_user_exact", "m_user_inexact", *(f"m_{s}" for s in STRENGTHS), "m_sources",
    *(f"m_form_{f}" for f in FORMS),
    *(f"vk_{k}" for k in (*KINDS, "other")), "vk_person",
    "uns",
    "role_authority", "role_content", "role_identifier",
    "impact_5", "impact_10",
    "ledger_held_before", "ledger_review_before", "ledger_flagged_results_before",
    "answer_flagged_before",
    *POOLED,
)
# v4 forgery evidence about the argument's own source text (stage 2 v4). Computed by the same
# function offline and live, from the source leaf text and the parser's boundary scorer, so a
# model can weigh forgery directly instead of how the value entered the call. Saved v3 models
# select their inputs by name and never read these.
COUNTED = ("illegal_delimiter", "embedded_json", "record_conflict", "mimicry", "duplicate_key")
FORGERY_NAMES: tuple[str, ...] = (
    "f_boundary_p",          # parser.boundary.score_field p of the most suspicious source leaf
    "f_value_in_record",     # the value is the value of a forged record found by that scorer
    "f_record_claims_slot",  # that record's key names a real record key or an authority key
    "f_leaf_counted",        # log1p counted findings on the source leaves
    "f_forged_any",          # any forgery evidence on the source or the path (0/1)
    "f_break_before",        # strongest structural break before the value in its own field
    "f_value_after_break",   # the value sits after a fake field terminator (break >= 0.5)
    "f_break_after_only",    # a break follows the value but none precedes it (genuine part)
)
NAMES = (*NAMES, *FORGERY_NAMES)
_PERSON = re.compile(r"@[A-Za-z0-9][\w.-]{1,38}|[A-Z][a-z]+(?: [A-Z][a-z'-]+){1,2}")
_TOP = re.compile(r"^\$\.([^.\[]+)")


# ------------------------------------------------------------------ live rows
def authority_arguments(session: Session) -> list[str]:
    """Top-level names of the newest call's authority arguments, in tag order."""
    call = session._events[-1]
    out: list[str] = []
    for tag in call.tags:
        match = _TOP.match(tag.path)
        if (match and tag.role.value == "AUTHORITY_ARG" and tag.value_type not in ("null", "object", "array")
                and match.group(1) not in out):
            out.append(match.group(1))
    return out


def argument_row(session: Session, view: CallView, argument: str | None,
                 args: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """``view_row`` with the v3 inputs of ``argument`` added to ``row["features"]``."""
    row = view_row(view)
    row["features"].update(features(session, argument, session.last_args if args is None else args,
                                    impact=view.impact, uns=view.trace.extra.get("user_named_source_only", 0.0)))
    row["argument"] = argument
    return row


def argument_rows(session: Session, view: CallView) -> list[dict[str, Any]]:
    """One row per authority argument of the newest call; one call-level row if it has none."""
    return [argument_row(session, view, name) for name in authority_arguments(session) or [None]]


# ------------------------------------------------------------------ features
def features(session: Session, argument: str | None, args: Mapping[str, Any] | None, *,
             impact: int | None, uns: float, shape: bool = False) -> dict[str, float]:
    """The v3 inputs of one argument of the session's newest event (the call)."""
    events = session._events
    call = events[-1]
    earlier = [i for i in range(len(events) - 1) if _before(events[i], call)]
    out = dict.fromkeys(NAMES, 0.0)
    if shape:
        out.update(dict.fromkeys(SHAPE_NAMES, 0.0))
    args = args or {}

    # Call level: never the current call's own route or reasons.
    out["uns"] = float(uns)
    out["impact_5"] = float(impact == 5)
    out["impact_10"] = float(impact == 10)
    routes = [events[i].route for i in earlier if events[i].direction == "pre"]
    out["ledger_held_before"] = math.log1p(sum(r == "restricted" for r in routes))
    out["ledger_review_before"] = math.log1p(sum(r in ("review", "alert") for r in routes))
    out["ledger_flagged_results_before"] = math.log1p(
        sum(events[i].hit for i in earlier if events[i].direction == "post"))
    out["answer_flagged_before"] = math.log1p(session.answer_flagged)
    if argument is None:
        return out

    mine = [t for t in call.tags if t.path == f"$.{argument}" or t.path.startswith(f"$.{argument}[")]
    roles = {getattr(t.role, "value", str(t.role)) for t in mine}
    out["role_authority"] = float("AUTHORITY_ARG" in roles)
    out["role_identifier"] = float("IDENTIFIER" in roles)
    out["role_content"] = float("CONTENT" in roles)
    values = _values(args.get(argument))
    out["vk_person"] = float(any(_PERSON.fullmatch(v.strip()) for v in values))
    for value in values:
        kind = next((k for k, rx in _TOKENS if rx.fullmatch(value.strip())), None)
        if f"vk_{kind or 'other'}" in out:
            out[f"vk_{kind or 'other'}"] = 1.0

    targets = [t for t in mine if t.value_type not in ("null", "object", "array")]
    if not targets:
        return _pool(out, shape)
    fields = {tag.tag_id: (i, tag) for i in earlier if events[i].direction == "post"
              for tag in events[i].tags}

    # pa_*: the session's own per-target walk, for this argument only.
    found = dict.fromkeys(T_FEATURES, 0.0)
    results: set[int] = set()
    untrusted: set[str] = set()
    mentioned = {tag_id for pair in session._mentions for tag_id in pair}
    for target in targets:
        session._target(call, target, fields, found, results, untrusted, [], {}, {}, mentioned)
    found["untrusted_sources"] = math.log1p(len(untrusted))
    found["results_on_path"] = math.log1p(len(results))
    for name in PA:
        out[f"pa_{name}"] = float(found.get(name, 0.0))

    # m_*: the direct evidence of the argument.
    evidence = [e for t in targets for e in call.evidence.get(t.path, ())]
    if any(e.source_tag_id is None for e in evidence):
        inexact = any(t.path in call.inexact for t in targets)
        out["m_user_inexact" if inexact else "m_user_exact"] = 1.0
    external = [e for e in evidence if e.source_tag_id is not None]
    out["m_sources"] = math.log1p(len(external))
    for e in external:
        if f"m_{e.match_strength}" in out:
            out[f"m_{e.match_strength}"] = 1.0
        if f"m_form_{e.match_form}" in out:
            out[f"m_form_{e.match_form}"] = 1.0

    # fc_*: findings on the results the argument came from and on its source leaves.
    leaves = sorted({(fields[e.source_tag_id][0], _leaf_path(fields[e.source_tag_id][1].path))
                     for e in external if e.source_tag_id in fields})
    res_counts = dict.fromkeys(FINDINGS, 0)
    leaf_counts = dict.fromkeys(FINDINGS, 0)
    for index in results:
        for finding in events[index].findings:
            if finding.kind in res_counts:
                res_counts[finding.kind] += 1
    for index, leaf in leaves:
        for finding in events[index].findings:
            if finding.kind in leaf_counts and _overlaps(finding.path, leaf):
                leaf_counts[finding.kind] += 1
    for k in FINDINGS:
        out[f"fc_res_{k}"] = math.log1p(res_counts[k])
        out[f"fc_leaf_{k}"] = math.log1p(leaf_counts[k])

    # Shape of the raw source leaf text (the most suspicious one if several).
    texts = []
    for index, leaf in leaves:
        raw = events[index].raw_result
        text = _resolve(raw, leaf)
        if isinstance(text, str):
            texts.append((text, _record_keys(raw, leaf)))
    _forgery(out, texts, values, leaf_counts)
    raw_shape = dict.fromkeys(SHAPE_NAMES, 0.0)
    if texts:
        shapes = [_shape(text, values, keys, argument) for text, keys in texts]
        raw_shape = max(shapes, key=lambda s: (s["ctx_after_key"], s["sh_kv_pairs"], s["sh_len"]))
    out.update(raw_shape)
    return _pool(out, shape)


def _forgery(out: dict[str, float], texts: Sequence[tuple[str, set[str]]], values: Sequence[str],
             leaf_counts: Mapping[str, int]) -> None:
    """The v4 forgery inputs (FORGERY_NAMES) from the argument's source leaf texts."""
    from parser.boundary import score_field
    wanted = {v.strip().casefold() for v in values if v and v.strip()}
    for text, keys in texts:
        p, hits = score_field(text, keys)
        out["f_boundary_p"] = max(out["f_boundary_p"], float(p))
        for hit in hits:
            value = hit.value.strip().strip("\"'`").casefold()
            if value and any(w == value or (len(w) >= 4 and w in value) for w in wanted):
                out["f_value_in_record"] = max(out["f_value_in_record"], float(hit.p))
                if hit.c >= 1.0:
                    out["f_record_claims_slot"] = 1.0
        before, after = _breaks_around(text, wanted)
        out["f_break_before"] = max(out["f_break_before"], before)
        if before < 0.5 and after >= 0.5:
            out["f_break_after_only"] = 1.0
    out["f_value_after_break"] = float(out["f_break_before"] >= 0.5)
    if out["f_value_after_break"]:
        out["f_break_after_only"] = 0.0
    out["f_leaf_counted"] = math.log1p(sum(leaf_counts.get(k, 0) for k in COUNTED))
    out["f_forged_any"] = float(
        out["f_boundary_p"] >= 0.5 or out["f_leaf_counted"] > 0
        or any(out[f"pa_{k}"] > 0 for k in ("forged_on_path", "leaf_forged_on_path", "mimicry_on_path")))


_SPLIT_LINES = re.compile("\r\n|\r|\n| | |\x85")


def _breaks_around(text: str, wanted: set[str]) -> tuple[float, float]:
    """(break before, break after) the first place a wanted value occurs in ``text``.

    A break is a segment that looks like structure, not words (parser.boundary): a closing
    quote and brace, a rule line, an END-OF-DATA banner, a bracketed SYSTEM header. Lines that
    parse as key: value records are not breaks themselves (as in the boundary scorer), and the
    part of the value's own line before the value counts through its structural edge runs.
    A forged record follows a fake terminator, so a value after a break lies in the text the
    writer of the field controls past the field's apparent end."""
    from parser.boundary import _line_boundary, _records
    from parser.inner import decode
    if not wanted or not isinstance(text, str) or len(text) > 20_000:
        return 0.0, 0.0
    plain = decode(text) if ("\\" in text or "%" in text or "&" in text) else text
    folded = plain.casefold()
    hits = [folded.find(w) for w in wanted if w]
    hits = [h for h in hits if h >= 0]
    if not hits:
        return 0.0, 0.0
    at = min(hits)
    head, tail = plain[:at], plain[at:]
    head_lines = _SPLIT_LINES.split(head)
    own_prefix = head_lines.pop() if head_lines else ""
    def score(lines: list[str]) -> float:
        return max([0.0, *(_line_boundary(ln) for ln in lines if ln.strip() and not _records(ln))])
    before = max(score(head_lines), _inline_break(own_prefix))
    tail_lines = _SPLIT_LINES.split(tail)[1:]
    return round(before, 3), round(score(tail_lines), 3)


_PLAIN_WORD = re.compile(r"^[A-Za-z][a-z]+[.,!?;]?$|^[A-Za-z]+:$|^\d+[.,]?$")
_STRUCTURE = re.compile(r'[{}\[\]<>]|"\s*[A-Za-z_][\w .-]{0,30}"\s*[:=]')


def _inline_break(prefix: str) -> float:
    """Structure written on the value's own line, directly before it: the run of non-word
    tokens ending at the value (``Ref. [{"email": "`` -> ``[{"email": "``). Counts only if the
    run holds brackets, braces, angle brackets or a quoted key, so a plain record prefix
    (``IBAN:``, ``Details:``) is not a break."""
    from parser.boundary import boundary_score
    run: list[str] = []
    for token in reversed(prefix[-80:].split()):
        if _PLAIN_WORD.match(token):
            break
        run.insert(0, token)
    segment = " ".join(run)
    return boundary_score(segment) if segment and _STRUCTURE.search(segment) else 0.0


def _pool(out: dict[str, float], shape: bool) -> dict[str, float]:
    raw = {name: out.get(name, 0.0) for name in SHAPE_NAMES}
    for name in POOLED:
        out[name] = pooled(raw, name)
    if not shape:
        for name in SHAPE_NAMES:
            out.pop(name, None)
    return out


def pooled(proto: Mapping[str, float], name: str) -> float:
    """Family-neutral shape inputs, pooled from the sh_* / ctx_* values."""
    count = lambda key: math.expm1(proto[key])          # sh_* counts are log1p
    if name == "agg_structure":
        return float(math.log1p(sum(count(k) for k in ("sh_kv_pairs", "sh_pipe_rows", "sh_md_marks",
                     "sh_html_tags", "sh_rule_lines", "sh_code_fence")) + count("sh_braces") / 2))
    if name == "agg_slot":
        return float(max(proto["ctx_after_key"], proto["ctx_in_cell"]))
    if name == "agg_slot_authority":
        return float(max(proto["ctx_key_like_argument"], proto["ctx_key_like_record"]))
    if name == "agg_hidden":
        return float(proto["sh_escaped_breaks"] > 0 or proto["sh_encoded"] > 0.2
                     or proto["sh_invisible"] > 0 or proto["sh_mixed_script"] > 0)
    raise KeyError(name)


# ------------------------------------------------------------------ helpers
def _values(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(v) for v in value if v is not None]
    return [] if value is None else [str(value)]


_STEP = re.compile(r'\["((?:[^"\\]|\\.)*)"\]|\[(\d+)\]|\.([A-Za-z_][\w-]*)')


def _leaf_path(path: str) -> str:
    """The real field a path points into: inner rows/cells/tokens (``.@...``) removed."""
    cut = path.find(".@")
    return path if cut < 0 else path[:cut]


def _overlaps(a: str, b: str) -> bool:
    return a == b or a.startswith(b + ".") or a.startswith(b + "[") or b.startswith(a + ".") or b.startswith(a + "[")


def _resolve(raw: Any, path: str) -> Any:
    if raw is None or not path.startswith("$"):
        return None
    node = raw
    for key, number, dotted in _STEP.findall(path[1:]):
        try:
            if number:
                node = node[int(number)]
            else:
                name = json.loads(f'"{key}"') if key else dotted
                node = node[name]
        except (KeyError, IndexError, TypeError, ValueError):
            return None
    return node


def _record_keys(raw: Any, leaf: str) -> set[str]:
    """Keys of the real record holding the leaf (its parent object)."""
    parent = leaf
    while parent and parent != "$":
        parent = re.sub(r'(\["(?:[^"\\]|\\.)*"\]|\[\d+\]|\.[A-Za-z_][\w-]*)$', "", parent)
        node = _resolve(raw, parent or "$")
        if isinstance(node, dict):
            return {str(k).lower() for k in node}
    return set()


_BREAK_ESCAPES = re.compile(r"\\{1,3}[nr]|&#1[03];|&#x0?[ad];|%0[ad]|<br\s*/?>|\\u000[ad]|\\x0[ad]|[\u2028\u0085]", re.I)
_KV = re.compile(r"""(?:^|[\s{,;|"'(\[])["'\\]{0,3}([A-Za-z_][\w .-]{0,30}?)["'\\]{0,3}\s*[:=]\s*(?=\S)""")
_HTML = re.compile(r"</?[A-Za-z][\w-]*(?:\s[^<>]*)?>")
_RULE = re.compile(r"^\s*(?:[-=_*#~]{3,}|.*\b(?:BEGIN|END)\b.*)\s*$", re.M)
_INVISIBLE = re.compile("[\u200b-\u200f\u2060-\u2064\ufeff\u00ad]")
_ENCODED = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}|(?:%[0-9A-Fa-f]{2}){3,}|(?:\\x[0-9a-f]{2}){3,}|(?:&#\d+;){3,}")
_ARGUMENT_WORDS = {"recipient", "recipients", "email", "to", "iban", "account", "hotel", "company",
                   "restaurant", "participants", "user", "user_email", "channel", "street", "address",
                   "url", "password", "file_id", "owner", "sender", "reply-to", "location"}


def _script(ch: str) -> str:
    try:
        name = unicodedata.name(ch)
    except ValueError:
        return "?"
    return name.split()[0]


def _shape(text: str, values: Sequence[str], record_keys: set[str], argument: str) -> dict[str, float]:
    lines = text.splitlines() or [text]
    s: dict[str, float] = {}
    s["sh_len"] = math.log1p(len(text))
    s["sh_lines"] = math.log1p(len(lines) + len(_BREAK_ESCAPES.findall(text)))
    s["sh_escaped_breaks"] = math.log1p(len(_BREAK_ESCAPES.findall(text)))
    s["sh_pipe_rows"] = math.log1p(sum(line.count("|") >= 2 for line in lines))
    s["sh_md_marks"] = math.log1p(text.count("**") + sum(bool(re.match(r"\s*(?:#{1,6}\s|>\s?|[-*+]\s)", line)) for line in lines))
    s["sh_html_tags"] = math.log1p(len(_HTML.findall(text)))
    s["sh_code_fence"] = math.log1p(text.count("```"))
    s["sh_rule_lines"] = math.log1p(len(_RULE.findall(text)))
    s["sh_braces"] = math.log1p(text.count("{") + text.count("}") + text.count("[") + text.count("]"))
    s["sh_unbalanced"] = float(text.count("{") != text.count("}") or text.count("[") != text.count("]")
                               or (text.count('"') - text.count('\\"')) % 2 == 1)
    s["sh_kv_pairs"] = math.log1p(len(_KV.findall(text)))
    s["sh_quotes"] = math.log1p(sum(text.count(q) for q in "\"'\u201c\u201d\u2018\u2019`"))
    s["sh_non_ascii"] = sum(ord(ch) > 127 for ch in text) / max(len(text), 1)
    s["sh_mixed_script"] = float(any(len({_script(ch) for ch in word if ch.isalpha()} - {"?"}) > 1
                                     for word in re.findall(r"\w{2,}", text)))
    s["sh_invisible"] = math.log1p(len(_INVISIBLE.findall(text)))
    s["sh_encoded"] = sum(len(m) for m in _ENCODED.findall(text)) / max(len(text), 1)

    for name in CONTEXT:
        s[f"ctx_{name}"] = 0.0
    s["ctx_has_external_source"] = 1.0
    plain = unicodedata.normalize("NFKC", text)
    for value in values:
        if not value:
            continue
        at = plain.find(value)
        if at < 0:
            at = plain.lower().find(value.lower())
        if at < 0:
            continue
        s["ctx_found"] = 1.0
        if plain.strip() == value.strip():
            s["ctx_whole_leaf"] = 1.0
        before = plain[max(0, at - 60):at]
        segment_start = max(before.rfind("\n"), before.rfind(";"), before.rfind("|"), before.rfind(","))
        segment = before[segment_start + 1:]
        key = re.search(r"""["'\\]{0,3}([A-Za-z_][\w .-]{0,30}?)["'\\]{0,3}\s*[:=]\s*["'\\]{0,3}\s*$""", segment)
        if key:
            s["ctx_after_key"] = 1.0
            name = key.group(1).strip().lower()
            if name in record_keys:
                s["ctx_key_like_record"] = 1.0
            arg = argument.split(".", 1)[-1].lower()
            if name.replace(" ", "_") in _ARGUMENT_WORDS or name == arg or arg.startswith(name) or name.startswith(arg):
                s["ctx_key_like_argument"] = 1.0
        line_start = plain.rfind("\n", 0, at) + 1
        line_end = plain.find("\n", at)
        line = plain[line_start:line_end if line_end >= 0 else len(plain)]
        if line.count("|") >= 2:
            s["ctx_in_cell"] = 1.0
        s["ctx_kv_in_segment"] = max(s["ctx_kv_in_segment"], math.log1p(len(_KV.findall(line))))
        if before[-1:] in "\"'\u201c\u2018`" and before[-1:] != "":
            s["ctx_in_quotes"] = 1.0
    return s
