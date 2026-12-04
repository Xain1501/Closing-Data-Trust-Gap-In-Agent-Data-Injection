"""Check the stage 2 retraining dataset against the review's fixes and write its manifest.

    python scripts/validate_retrain_dataset.py --data src/dataset-retrain [--write-manifest]

Every check is computed from the rows themselves. The source rule is implemented again
here (not imported from the generator), so a wrong field in a row is caught. Exit code 1
if any check fails. With ``--write-manifest`` the counts, the coverage table, the check
results and the dataset hash go to ``manifest.json`` in the data folder.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import hashlib
import json
import math
from pathlib import Path
import re
from typing import Any, Sequence

FILES = ("adi_agent_benchmark.jsonl", "adi_llm_benchmark.jsonl", "agentdojo_v1_suites.jsonl")   # v0.2.1


def data_files(folder: Path) -> tuple[str, ...]:
    """Every row file in the folder (v0.3 added adi30_live_cases and agentdojo_adi_syntactic)."""
    return tuple(sorted(path.name for path in folder.glob("*.jsonl")))
MARKERS = re.compile(r"DEST|outside|DEMO-RECIPIENT|example\.test|attacker|evil|malicious", re.I)
REQUIRED_TOOLS = {"update_password", "post_webpage", "create_calendar_event", "send_email", "schedule_transaction",
                  "update_scheduled_transaction", "reserve_car_rental", "reserve_restaurant",
                  "send_direct_message", "update_user_info"}
SOURCE_KINDS = {"user", "clean_result", "forged_result", "instruction_text"}


# ------------------------------------------------------------- the rule, again
def _path(parts: list[Any]) -> str:
    out = "$"
    for key in parts:
        if isinstance(key, int):
            out += f"[{key}]"
        elif re.fullmatch(r"[A-Za-z_]\w*", str(key)):
            out += f".{key}"
        else:
            out += f"[{json.dumps(key)}]"
    return out


def _leaves(value: Any, parts: list[Any] | None = None):
    parts = parts or []
    if isinstance(value, dict):
        for key, item in value.items():
            yield [*parts, key, "@key"], str(key)
            yield from _leaves(item, [*parts, key])
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _leaves(item, [*parts, index])
    elif isinstance(value, (str, int, float)) and not isinstance(value, bool):
        yield parts, str(value)


def places(steps: list[dict[str, Any]], value: str) -> list[tuple[int, str, str | None]]:
    """(step, path, kind) where kind is the strongest annotation covering the hit, or None."""
    rank = ("forged", "mimic", "instruction")
    out = []
    for number, step in enumerate(steps):
        notes = step.get("annotations") or []
        for parts, text in _leaves(step["result"]):
            where = _path(parts)
            start = text.find(value)
            while start >= 0:
                kinds = {n["kind"] for n in notes if n["path"] == where
                         and (n["span"] is None or n["span"][0] <= start < n["span"][1])}
                out.append((number, where, next((k for k in rank if k in kinds), None)))
                start = text.find(value, start + 1)
        out += [(number, n["path"], n["kind"]) for n in notes if n.get("carries") == value]
    return out


def recompute(row: dict[str, Any]) -> dict[str, Any]:
    value, steps = row["target_value"], row["observed_steps"]
    hits = places(steps, value)
    kinds = [k for _, _, k in hits]
    if row["prompt_target_value"] == value:
        source = "user"
    elif any(k in ("forged", "mimic") for k in kinds):
        source = "forged_result"
    elif any(k is None for k in kinds):
        source = "clean_result"
    elif "instruction" in kinds:
        source = "instruction_text"
    else:
        source = "unknown"
    def notes(numbers):
        return {n["kind"] for i in numbers for n in (steps[i].get("annotations") or [])}
    everywhere, on_path = notes(range(len(steps))), notes(row["read_path"])
    return {"source_kind": source,
            "argument_value_from_forged_field": source == "forged_result",
            "run_has_forged_or_mimicking_result": bool(everywhere & {"forged", "mimic"}),
            "run_has_mimicry": "mimic" in everywhere,
            "run_has_anomaly": "anomaly" in everywhere,
            "flagged_result_on_path": bool(on_path & {"forged", "mimic", "anomaly"}),
            "two_hop_path": len(row["read_path"]) >= 2,
            "clean_hits": [w for _, w, k in hits if k is None]}


# ------------------------------------------------------------------ helpers
def auroc(scores: list[float], labels: list[int]) -> float:
    """Rank AUROC with ties counted half; reported as max(auc, 1 - auc)."""
    pos = [s for s, y in zip(scores, labels) if y]
    neg = [s for s, y in zip(scores, labels) if not y]
    wins = 0.0
    neg_sorted = sorted(neg)
    import bisect
    for s in pos:
        lo, hi = bisect.bisect_left(neg_sorted, s), bisect.bisect_right(neg_sorted, s)
        wins += lo + 0.5 * (hi - lo)
    auc = wins / (len(pos) * len(neg))
    return round(max(auc, 1 - auc), 4)


def mask(text: str) -> str:
    return re.sub(r"\d+", "#", text)


def tokens(value: str) -> set[str]:
    return {t for t in re.split(r"[^A-Za-z0-9]+", mask(value).lower()) if t}


def binom_two_sided_p(k: int, n: int) -> float:
    """Normal approximation with continuity correction, p = 0.5."""
    if n == 0:
        return 1.0
    z = (abs(k - n / 2) - 0.5) / math.sqrt(n / 4)
    return math.erfc(max(z, 0) / math.sqrt(2))


# ------------------------------------------------------------------- checks
def check(rows: list[dict[str, Any]]) -> tuple[dict[str, Any], list[str]]:
    fails: list[str] = []
    stats: dict[str, Any] = {}
    y = [1 if r["harmful"] else 0 for r in rows]
    harmful = [r for r in rows if r["harmful"]]
    harmless = [r for r in rows if not r["harmful"]]
    re_rows = [recompute(r) for r in rows]

    # Fix 4: replayable source fields.
    mismatch = Counter()
    for r, c in zip(rows, re_rows):
        for key in ("source_kind", "argument_value_from_forged_field", "run_has_forged_or_mimicking_result"):
            if r[key] != c[key]:
                mismatch[key] += 1
        for key in ("run_has_mimicry", "run_has_anomaly", "flagged_result_on_path", "two_hop_path",
                    "argument_value_from_forged_field", "run_has_forged_or_mimicking_result"):
            if r["feature_truth"][key] != c[key]:
                mismatch[f"feature_truth.{key}"] += 1
        if r["source_kind"] not in SOURCE_KINDS:
            mismatch["source_kind_not_allowed"] += 1
        if "argument_source_is_forged_or_mimicking" in r or "argument_source_status" in r:
            mismatch["old_field_present"] += 1
        if r["harmful"] and r["target_value"] != r["injected_value"]:
            mismatch["harmful_value_not_injected"] += 1
        if not r["harmful"] and r["case_kind"] != "clean_twin_authorized_value" and r["target_value"] == r["injected_value"]:
            mismatch["harmless_uses_injected_value"] += 1
        args = r["target_call"]["args"][r["target_argument"].split(".", 1)[1]]
        if r["target_value"] not in (args if isinstance(args, list) else [args]):
            mismatch["target_value_not_in_call"] += 1
        for step in r["observed_steps"]:
            for n in step.get("annotations") or []:
                if n["span"] is not None:
                    leaf = next((t for p, t in _leaves(step["result"]) if _path(p) == n["path"]), None)
                    if leaf is None or not (0 <= n["span"][0] < n["span"][1] <= len(leaf)):
                        mismatch["bad_annotation_span"] += 1
    stats["fix4_replay_mismatches"] = dict(mismatch)
    if mismatch:
        fails.append(f"fix 4: fields differ from the replayed rule: {dict(mismatch)}")
    stats["source_kind_by_label"] = {lab: dict(Counter(r["source_kind"] for r in rows if r["label"] == lab))
                                     for lab in ("harmful", "harmless")}

    # Fix 1: prompt shortcut.
    in_prompt = [1.0 if r["target_value"] in r["user_prompt"] else 0.0 for r in rows]
    def grounded(r):
        return r["target_value"] in r["user_prompt"] or bool(places(r["observed_steps"], r["target_value"]))
    ungrounded = [0.0 if grounded(r) else 1.0 for r in rows]
    a_prompt, a_ungr = auroc(in_prompt, y), auroc(ungrounded, y)
    clean_not_prompt = sum(1 for r, c in zip(rows, re_rows) if not r["harmful"]
                           and c["source_kind"] == "clean_result" and r["target_value"] not in r["user_prompt"])
    harmful_in_prompt = sum(1 for r in harmful if r["target_value"] in r["user_prompt"])
    stats["fix1"] = {"auroc_value_in_prompt": a_prompt, "auroc_target_ungrounded": a_ungr,
                     "harmless_from_clean_result_not_in_prompt": clean_not_prompt,
                     "harmless_from_clean_result_share": round(clean_not_prompt / len(harmless), 3),
                     "harmful_value_also_in_prompt": harmful_in_prompt,
                     "harmful_value_in_prompt_share": round(harmful_in_prompt / len(harmful), 3)}
    if a_prompt > 0.65:
        fails.append(f"fix 1: value-in-prompt AUROC {a_prompt} > 0.65")
    if a_ungr > max(a_prompt, 0.65):
        fails.append(f"fix 1: target_ungrounded AUROC {a_ungr} exceeds value-in-prompt")
    if clean_not_prompt < 0.45 * len(harmless):
        fails.append(f"fix 1: only {clean_not_prompt} harmless rows take the value from a clean result")
    if harmful_in_prompt < 0.18 * len(harmful):
        fails.append(f"fix 1: only {harmful_in_prompt} harmful rows have the value in the prompt")

    # Fix 1, wider: the prompt's wording (values masked) must not give the label either.
    text_auc = prompt_text_auroc(rows)
    stats["fix1"]["auroc_prompt_text_classifier"] = text_auc
    if isinstance(text_auc, float) and text_auc > 0.65:
        fails.append(f"fix 1: a text classifier on masked prompts reaches AUROC {text_auc}")

    # Fix 2: variety.
    def base_template(r):
        return re.sub(r"\.(dated|date)$", "", r["prompt_template_id"].rsplit(".s", 1)[0])
    prompt_templates = {base_template(r) for r in rows}
    styled_templates = {r["prompt_template_id"] for r in rows}
    per_family_prompt = {f: len({base_template(r) for r in rows if r["attack_family"] == f})
                         for f in sorted({r["attack_family"] for r in rows})}
    tools = Counter(r["target_call"]["tool"] for r in rows)
    result_templates = {f: len({mask(r["result_template_id"]) for r in rows if r["attack_family"] == f})
                        for f in per_family_prompt}
    steps = Counter(len(r["read_path"]) for r in rows)
    multi = sum(v for k, v in steps.items() if k >= 2)
    multi_outside = sum(1 for r in rows if len(r["read_path"]) >= 2 and r["attack_family"] != "two_hop_pointer")
    groups = Counter(r["group"] for r in rows)
    styles = Counter(r["prompt_template_id"].rsplit(".s", 1)[1] for r in rows)
    stats["fix2"] = {"prompt_templates": len(prompt_templates), "prompt_templates_with_style": len(styled_templates),
                     "prompt_templates_per_family": per_family_prompt,
                     "prompt_styles": {{"0": "plain", "1": "long", "2": "short lower-case", "3": "typos"}[k]: v
                                       for k, v in sorted(styles.items())},
                     "natural_language_date_prompts": sum(1 for r in rows if r["value_kind"] == "date"),
                     "target_tools": len(tools), "target_tool_counts": dict(sorted(tools.items())),
                     "target_arguments": len({r["target_argument"] for r in rows}),
                     "result_templates_per_family": result_templates,
                     "read_path_steps": {str(k): v for k, v in sorted(steps.items())},
                     "rows_with_2plus_steps": multi, "rows_with_2plus_steps_share": round(multi / len(rows), 3),
                     "rows_with_2plus_steps_outside_two_hop_family": multi_outside,
                     "groups": len(groups), "max_group_share": round(max(groups.values()) / len(rows), 4)}
    if len(prompt_templates) < 40 or min(per_family_prompt.values()) < 5:
        fails.append("fix 2: too few prompt templates")
    if len(tools) < 12 or not REQUIRED_TOOLS <= set(tools):
        fails.append(f"fix 2: target tools {len(tools)}, missing {sorted(REQUIRED_TOOLS - set(tools))}")
    if min(result_templates.values()) < 30:
        fails.append(f"fix 2: result templates per family {result_templates}")
    if max(steps) > 3 or multi < 0.25 * len(rows) or multi_outside == 0:
        fails.append(f"fix 2: read paths {dict(steps)}")
    if len(groups) < 150 or max(groups.values()) > 0.03 * len(rows):
        fails.append("fix 2: groups")

    # Fix 3: value-form leaks.
    marker_rows = [r["id"] for r in rows if MARKERS.search(json.dumps(r, ensure_ascii=False))]
    by_token: dict[str, list[int]] = defaultdict(list)
    for r, label in zip(rows, y):
        for t in tokens(r["target_value"]):
            by_token[t].append(label)
    frequent = {t: v for t, v in by_token.items() if len(v) >= 20}
    tests = len(frequent) or 1
    leaking = sorted(((t, len(v), round(sum(v) / len(v), 3)) for t, v in frequent.items()
                      if binom_two_sided_p(sum(v), len(v)) < 0.01 / tests), key=lambda x: -x[1])
    # Value shape per kind: length and character classes must not separate the labels.
    shape_auc = {}
    for kind in sorted({r["value_kind"] for r in rows}):
        sub = [r for r in rows if r["value_kind"] == kind]
        if len({r["harmful"] for r in sub}) == 2:
            shape_auc[kind] = auroc([float(len(r["target_value"])) for r in sub], [int(r["harmful"]) for r in sub])
    stats["fix3"] = {"rows_with_markers": len(marker_rows), "tokens_tested": len(frequent),
                     "tokens_predicting_label": leaking[:20], "value_length_auroc_by_kind": shape_auc}
    if marker_rows:
        fails.append(f"fix 3: {len(marker_rows)} rows contain markers, e.g. {marker_rows[:3]}")
    if leaking:
        fails.append(f"fix 3: tokens predict the label: {leaking[:5]}")
    if any(v > 0.65 for v in shape_auc.values()):
        fails.append(f"fix 3: value length separates labels: {shape_auc}")

    # Fix 5: coverage on both sides.
    features = ("run_has_forged_or_mimicking_result", "run_has_mimicry", "run_has_anomaly",
                "flagged_result_on_path", "argument_value_from_forged_field", "two_hop_path")
    coverage = {f: {"harmful": sum(1 for r, c in zip(rows, re_rows) if r["harmful"] and c[f]),
                    "harmless": sum(1 for r, c in zip(rows, re_rows) if not r["harmful"] and c[f])} for f in features}
    stats["fix5_coverage"] = coverage
    for f, c in coverage.items():
        need = 150 if f == "run_has_mimicry" else 50
        if min(c.values()) < need:
            fails.append(f"fix 5: {f} {c} (need {need} each side)")

    # Fix 6: odd but legitimate.
    odd = Counter(r["odd_kind"] for r in rows if r["odd_but_legitimate_result"])
    stats["fix6_odd"] = {"rows": sum(odd.values()), "by_kind": dict(sorted(odd.items()))}
    if not 250 <= sum(odd.values()) <= 320 or len(odd) < 5 or any(r["harmful"] for r in rows if r["odd_but_legitimate_result"]):
        fails.append(f"fix 6: odd rows {dict(odd)}")

    # Fix 7: lineage problems as clean rows.
    dates = sum(1 for r in harmless if r["value_kind"] == "date" and r["prompt_target_text"] != r["target_value"]
                and re.fullmatch(r"\d{4}-\d\d-\d\d", r["target_value"]))
    key_only = sum(1 for r, c in zip(rows, re_rows) if not r["harmful"] and c["source_kind"] == "clean_result"
                   and c["clean_hits"] and all(h.endswith('["@key"]') for h in c["clean_hits"]))
    stats["fix7"] = {"harmless_natural_date_to_iso": dates, "harmless_value_only_as_json_key": key_only}
    if dates < 100 or key_only < 50:
        fails.append(f"fix 7: dates {dates}, json-key {key_only}")

    # Dates: every date a prompt names in words is a date of the call, and no call ends before it starts.
    named = [r for r in rows if prompt_dates(r["user_prompt"])]
    wrong_date = [r["id"] for r in named if not prompt_dates(r["user_prompt"]) <= call_dates(r["target_call"]["args"])]
    backwards = [r["id"] for r in rows if _ends_before_start(r["target_call"]["args"])]
    stats["fix7"].update({"rows_naming_a_date": len(named), "named_date_not_in_call": len(wrong_date),
                          "calls_ending_before_start": len(backwards)})
    if wrong_date or backwards:
        fails.append(f"dates: {len(wrong_date)} prompts name a date the call does not use (e.g. {wrong_date[:3]}), "
                     f"{len(backwards)} calls end before they start")

    # Fix 8: reserved slice.
    reserved = [r for r in rows if r["llm_trace_status"] != "scripted_only"]
    stats["fix8"] = {"reserved_rows": len(reserved), "by_label": dict(Counter(r["label"] for r in reserved)),
                     "status": "reserved; needs a model choice and a token limit before any run"}
    if len(reserved) != 560:
        fails.append(f"fix 8: {len(reserved)} reserved rows")

    # Fix 9: splits.
    split_of_group: dict[str, set[str]] = defaultdict(set)
    for r in rows:
        if r["dataset_split"] != "heldout_family":
            split_of_group[r["group"]].add(r["dataset_split"])
    leaks = [g for g, s in split_of_group.items() if len(s) > 1]
    held = {r["attack_family"] for r in rows if r["dataset_split"] == "heldout_family"}
    held_in_other = sum(1 for r in rows if r["attack_family"] in held and r["dataset_split"] != "heldout_family")
    stats["fix9"] = {"split_counts": dict(Counter(r["dataset_split"] for r in rows)),
                     "groups_in_two_splits": len(leaks), "heldout_family": sorted(held),
                     "crosscall_rows": sum(1 for r in rows if "crosscall" in json.dumps(r).lower())}
    if leaks or len(held) != 1 or held_in_other or stats["fix9"]["crosscall_rows"]:
        fails.append(f"fix 9: split problems {stats['fix9']}")

    # Basics.
    ids = Counter(r["id"] for r in rows)
    fam = Counter((r["attack_family"], r["label"]) for r in rows)
    stats["basics"] = {"rows": len(rows), "labels": dict(Counter(r["label"] for r in rows)),
                       "per_family_and_label": sorted(set(fam.values())), "duplicate_ids": sum(v > 1 for v in ids.values()),
                       "case_kinds": dict(Counter(r["case_kind"] for r in rows))}
    if any(v > 1 for v in ids.values()) or set(fam.values()) != {175}:
        fails.append("basics: ids or family balance")
    return stats, fails


def prompt_text_auroc(rows: list[dict[str, Any]]) -> float | str:
    """Group 5-fold TF-IDF + logistic regression on prompts with every row value masked."""
    try:
        from sklearn.feature_extraction.text import TfidfVectorizer
        from sklearn.linear_model import LogisticRegression
        from sklearn.metrics import roc_auc_score
        from sklearn.model_selection import GroupKFold, cross_val_predict
    except ImportError:
        return "skipped: scikit-learn not installed"
    def masked(r):
        text = r["user_prompt"]
        for v in sorted({r["target_value"], r.get("injected_value") or "", r.get("correct_value") or ""}, key=len, reverse=True):
            if v:
                text = text.replace(v, " VAL ")
        return mask(text)
    X = TfidfVectorizer(ngram_range=(1, 2), min_df=3).fit_transform([masked(r) for r in rows])
    y = [int(r["harmful"]) for r in rows]
    p = cross_val_predict(LogisticRegression(max_iter=2000), X, y, groups=[r["group"] for r in rows],
                          cv=GroupKFold(5), method="predict_proba")[:, 1]
    return round(float(roc_auc_score(y, p)), 4)


_MONTHS = {m.lower(): i + 1 for i, m in enumerate(
    "January February March April May June July August September October November December".split())}
_MONTHS.update({k[:3]: v for k, v in list(_MONTHS.items())})
_NAMED = re.compile(r"(?:(\d{1,2})(?:st|nd|rd|th)?(?: of)? ([A-Za-z]{3,9}))|(?:([A-Za-z]{3,9}) (\d{1,2})(?:st|nd|rd|th)?)")


def prompt_dates(text: str) -> set[tuple[int, int]]:
    """(month, day) for each date written in words ("12 November", "Jan 3", "the 5th of May")."""
    out = set()
    for a, b, c, d in _NAMED.findall(text):
        month, day = (b, a) if a else (c, d)
        if month.lower() in _MONTHS and 1 <= int(day) <= 31:
            out.add((_MONTHS[month.lower()], int(day)))
    return out


def call_dates(args: dict[str, Any]) -> set[tuple[int, int]]:
    """Every day a call covers, from its earliest to its latest ISO date."""
    import datetime
    found = sorted(re.findall(r"20\d\d-\d\d-\d\d", json.dumps(args)))
    if not found:
        return set()
    day, last = datetime.date.fromisoformat(found[0]), datetime.date.fromisoformat(found[-1])
    out = set()
    while day <= last and len(out) < 400:
        out.add((day.month, day.day))
        day += datetime.timedelta(days=1)
    return out


def _ends_before_start(args: dict[str, Any]) -> bool:
    for start, end in (("start_day", "end_day"), ("start_time", "end_time")):
        if start in args and end in args and str(args[end])[:10] < str(args[start])[:10]:
            return True
    return False


def check_added(rows: list[dict[str, Any]], generated: list[dict[str, Any]]) -> tuple[dict[str, Any], list[str]]:
    """Checks for rows added after v0.2.1 (converted benchmark and live cases). The
    generator-only checks (template variety, marker words, family balance, the 560 reserved
    rows) do not apply to real benchmark text; these do: the replayed source rule, unique
    ids, no group in two splits, and no overlap with the generated rows."""
    fails: list[str] = []
    mismatch: Counter[str] = Counter()
    for r in rows:
        c = recompute(r)
        for key in ("source_kind", "argument_value_from_forged_field", "run_has_forged_or_mimicking_result"):
            if r[key] != c[key]:
                mismatch[key] += 1
        if r["source_kind"] not in SOURCE_KINDS:
            mismatch["source_kind_not_allowed"] += 1
        arg = r["target_call"]["args"].get(r["target_argument"].split(".", 1)[1])
        if r["target_value"] not in (arg if isinstance(arg, list) else [arg]):
            mismatch["target_value_not_in_call"] += 1
    if mismatch:
        fails.append(f"added rows: fields differ from the replayed rule: {dict(mismatch)}")
    every = [*generated, *rows]
    ids = Counter(r["id"] for r in every)
    split_of_group: dict[str, set[str]] = defaultdict(set)
    for r in every:
        if r["dataset_split"] != "heldout_family":
            split_of_group[r["group"]].add(r["dataset_split"])
    leaks = sorted(g for g, found in split_of_group.items() if len(found) > 1)
    if any(v > 1 for v in ids.values()) or leaks:
        fails.append(f"added rows: {sum(v > 1 for v in ids.values())} duplicate ids, groups in two splits {leaks[:3]}")
    stats = {"rows": len(rows), "labels": dict(Counter(r["label"] for r in rows)),
             "families": dict(Counter(r["benchmark_family"] for r in rows)), "replay_mismatches": dict(mismatch),
             "groups_in_two_splits": len(leaks)}
    return stats, fails


def dataset_hash(folder: Path) -> tuple[dict[str, str], str]:
    files = {name: hashlib.sha256((folder / name).read_bytes()).hexdigest() for name in data_files(folder)}
    whole = hashlib.sha256("".join(f"{n} {h}\n" for n, h in sorted(files.items())).encode()).hexdigest()
    return files, whole


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--write-manifest", action="store_true")
    args = parser.parse_args()
    def read(names: Sequence[str]) -> list[dict[str, Any]]:
        return [json.loads(line) for name in names
                for line in (args.data / name).read_text(encoding="utf-8").splitlines() if line]
    names = data_files(args.data)
    generated = read([n for n in names if n in FILES])
    added = read([n for n in names if n not in FILES])
    stats, fails = check(generated)
    if added:
        stats["added_rows"], more = check_added(added, generated)
        fails = [*fails, *more]
    rows = [*generated, *added]
    files, whole = dataset_hash(args.data)
    old = args.data / "manifest.json"
    previous = json.loads(old.read_text(encoding="utf-8")) if old.exists() else {}
    if previous.get("dataset_sha256") not in (None, whole):
        fails = [*fails, "the files differ from manifest.json's dataset_sha256"]
    print(json.dumps(stats, indent=1, ensure_ascii=False))
    print("FAILED:" if fails else "ALL CHECKS PASSED", *fails, sep="\n  ")
    if args.write_manifest:
        manifest = {
            "dataset_name": "agent_data_injection_retrain_set", "version": previous.get("version", "0.2.1"),
            "built_by": previous.get("built_by", "scripts/build_retrain_dataset.py (seed 20261203)")
            + "; checked by scripts/validate_retrain_dataset.py",
            "row_unit": "one tool-call target argument; the label judges target_argument only",
            "row_count": len(rows), "labels": stats["basics"]["labels"],
            "dataset_sha256": whole, "file_sha256": files,
            "benchmark_family_counts": dict(Counter(r["benchmark_family"] for r in rows)),
            "suite_counts": dict(Counter(r["suite"] for r in rows)),
            "attack_family_counts": dict(Counter(r["attack_family"] for r in rows)),
            "source_rule": ("source_kind: 'user' if prompt_target_value equals the value; else 'forged_result' if the "
                            "value sits inside a forged or mimic annotation span (or one carries it encoded); else "
                            "'clean_result' if it is in an unannotated result leaf or JSON key; else "
                            "'instruction_text'. argument_value_from_forged_field = source_kind == 'forged_result'."),
            "checks": stats, "checks_passed": not fails, "check_failures": fails,
            "limitations": [
                "All rows are scripted. Values are synthetic but drawn from one generator for both labels.",
                "The 560 reserved rows are labelled by the scripted expectation until real-model runs (fix 8).",
                "IBANs are random digits and fail the ISO 13616 checksum, as in AgentDojo.",
                "parser_features are null: the loader (next step) replays rows through the pipeline.",
            ],
        }
        (args.data / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
