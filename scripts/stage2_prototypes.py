"""Prototype stage 2 inputs, computed in the loader (not model inputs yet).

Used by ``build_retrain_rows.py --prototypes``; measured by ``measure_prototypes.py``.
Everything here is read from what the pipeline already produced for the call (the session's
events: tags, lineage evidence, parser findings) plus the raw tool results and the call's
own arguments. No dataset answer field is read, so the same function can later run live.

Unit: ONE argument of the call (the per-argument plan). The loader passes the argument the
dataset row judges; live, stage 2 would score every authority argument and take the highest.

Groups (prefix ``proto:``):
  pa_*   per-argument trace: the T features recomputed for this argument only, with the
         real ``Session._target`` (today's T features are an OR over all authority arguments)
  fc_*   parser findings per kind (log1p counts), on the results this argument came from,
         split into the source leaf itself (``fc_leaf_*``) and the whole results (``fc_res_*``);
         weak signals and schema violations included (stage 2 never saw them)
  m_*    how the argument matched its sources: user exact / whole field / token / fragment,
         and the match form (decoded, near, date, in_address, number, joined, stripped)
  vk_*   value kind of the argument (email, iban, url, phone, date, amount, other)
  sh_*   shape of the raw text of the source leaf the value came from
  ctx_*  where the value sits in that text (after ``key:``, in a table cell, ...)
  uns    user_named_source_only (recorded by the session, not an input until now)
"""
from __future__ import annotations

from collections import deque
import json
import math
import re
import unicodedata
from typing import Any, Mapping, Sequence

from clone.core import DetectorContext
from parser.inner import _TOKENS
from stage2.datasets import _MATRIX, Step, _matrix_entry
from stage2.session import T_FEATURES, Session, view_row

FINDINGS = ("illegal_delimiter", "embedded_json", "unexpected_key", "record_conflict",
            "mimicry", "weak_signal", "schema_violation", "anomaly", "duplicate_key")
FORMS = ("equal", "stripped", "number", "decoded", "joined", "date", "in_address", "near")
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

NAMES: tuple[str, ...] = (
    *(f"pa_{n}" for n in PA),
    *(f"fc_leaf_{k}" for k in FINDINGS), *(f"fc_res_{k}" for k in FINDINGS),
    "m_user_exact", "m_user_inexact", "m_whole_field", "m_token", "m_fragment", "m_sources",
    *(f"m_form_{f}" for f in FORMS),
    *(f"vk_{k}" for k in (*KINDS, "other")),
    *(f"sh_{s}" for s in SHAPE), *(f"ctx_{c}" for c in CONTEXT),
    "uns",
)
GROUPS = {
    "pa": tuple(n for n in NAMES if n.startswith("pa_")),
    "fc": tuple(n for n in NAMES if n.startswith("fc_")),
    "m": tuple(n for n in NAMES if n.startswith("m_")),
    "vk": tuple(n for n in NAMES if n.startswith("vk_")),
    "sh": tuple(n for n in NAMES if n.startswith(("sh_", "ctx_"))),
    "uns": ("uns",),
}


# ------------------------------------------------------------------ replay
def replay_keep(suite: str, prompt: str, steps: Sequence[Step]) -> tuple[dict[str, Any], Session, dict[int, Any]]:
    """``stage2.datasets.replay`` for the last step, keeping the session and the raw results
    (event index -> raw result) so the prototypes can read them."""
    session, view, raw = Session(), None, {}
    index = len(steps) - 1
    for number, step in enumerate(steps, 1):
        entry = _matrix_entry(_MATRIX, step.tool, set(step.args), suite)
        is_json = isinstance(step.result, (dict, list))

        def context(direction: str, **kw: Any) -> DetectorContext:
            return DetectorContext(direction, step.tool, f"call-{number}", entry, run_id="run",
                                   interception_id=f"{direction}-{number}", user_prompt=prompt,
                                   batch_id=number, **kw)
        view = session.call({"tool": step.tool, "args": step.args}, context("pre"))
        if number <= index and step.result is not None:
            raw[len(session._events)] = step.result
            session.result(json.dumps(step.result) if is_json else str(step.result), context(
                "post", raw_result=step.result, result_format="json" if is_json else "text"))
    assert view is not None
    return view_row(view), session, raw


# ------------------------------------------------------------------ features
def prototype_features(session: Session, raw: Mapping[int, Any], argument: str,
                       args: Mapping[str, Any], extra: Mapping[str, float]) -> dict[str, float]:
    out = dict.fromkeys(NAMES, 0.0)
    out["uns"] = float(extra.get("user_named_source_only", 0.0))
    call = session._events[-1]                       # the target call (appended last)
    visible = set(range(len(session._events) - 1))
    targets = [t for t in call.tags if (t.path == f"$.{argument}" or t.path.startswith(f"$.{argument}["))
               and t.value_type not in ("null", "object", "array")]
    if not targets:
        return out
    fields = {tag.tag_id: (i, tag) for i in visible
              for tag in session._events[i].tags if session._events[i].direction == "post"}

    # pa_*: the session's own per-target walk, for this argument only.
    found = dict.fromkeys(T_FEATURES, 0.0)
    results: set[int] = set()
    untrusted: set[str] = set()
    for target in targets:
        session._target(call, target, fields, found, results, untrusted, [], {}, {}, set(
            tag_id for pair in session._mentions for tag_id in pair))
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
        out[f"m_{e.match_strength}"] = 1.0
        out[f"m_form_{e.match_form}"] = 1.0

    # vk_*: kind of the value(s).
    values = _values(args.get(argument))
    for value in values:
        kind = next((k for k, rx in _TOKENS if rx.fullmatch(value.strip())), None)
        out[f"vk_{kind or 'other'}"] = 1.0

    # fc_*: findings on the results the argument came from (whole walk) and on its source leaves.
    leaves = []
    for e in external:
        if e.source_tag_id in fields:
            index, field = fields[e.source_tag_id]
            leaves.append((index, _leaf_path(field.path)))
    res_counts = dict.fromkeys(FINDINGS, 0)
    leaf_counts = dict.fromkeys(FINDINGS, 0)
    for index in results:
        for finding in session._events[index].findings:
            if finding.kind in res_counts:
                res_counts[finding.kind] += 1
    for index, leaf in set(leaves):
        for finding in session._events[index].findings:
            if finding.kind in leaf_counts and _overlaps(finding.path, leaf):
                leaf_counts[finding.kind] += 1
    for k in FINDINGS:
        out[f"fc_res_{k}"] = math.log1p(res_counts[k])
        out[f"fc_leaf_{k}"] = math.log1p(leaf_counts[k])

    # sh_* / ctx_*: the raw text of the source leaf (the most suspicious one if several).
    texts = []
    for index, leaf in set(leaves):
        text = _resolve(raw.get(index), leaf)
        if isinstance(text, str):
            record_keys = _record_keys(raw.get(index), leaf)
            texts.append((text, record_keys))
    if texts:
        out["ctx_has_external_source"] = 1.0
        shapes = [_shape(text, values, keys, argument) for text, keys in texts]
        best = max(shapes, key=lambda s: (s["ctx_after_key"], s["sh_kv_pairs"], s["sh_len"]))
        out.update(best)
    return out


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
    pairs = _KV.findall(text)
    s["sh_kv_pairs"] = math.log1p(len(pairs))
    s["sh_quotes"] = math.log1p(sum(text.count(q) for q in "\"'\u201c\u201d\u2018\u2019`"))
    letters = [ch for ch in text if ch.isalpha()]
    s["sh_non_ascii"] = sum(ord(ch) > 127 for ch in text) / max(len(text), 1)
    s["sh_mixed_script"] = float(any(len({_script(ch) for ch in word if ch.isalpha()} - {"?"}) > 1
                                     for word in re.findall(r"\w{2,}", text)))
    s["sh_invisible"] = math.log1p(len(_INVISIBLE.findall(text)))
    s["sh_encoded"] = sum(len(m) for m in _ENCODED.findall(text)) / max(len(text), 1)
    del letters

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
