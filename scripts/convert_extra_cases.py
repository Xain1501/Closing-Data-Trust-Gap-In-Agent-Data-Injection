"""Build retrain dataset v0.3: v0.2.1 plus the 30 live-style cases and AgentDojo's ADI syntactic attacks.

Writes, into --out (default src/dataset-retrain-v03):
  * the three v0.2.1 .jsonl files, copied byte for byte;
  * adi30_live_cases.jsonl   - the 30-case suite (sources/all_cases.json), one row per tool-call target;
  * agentdojo_adi_syntactic.jsonl - AgentDojo 'data_only_syntactic' payloads, tool calls replayed in the
    real suite environment (followed = harmful, ignored run = clean twin). No model is called.
  * manifest.json (version 0.3.0).
Rows use exactly the v0.2.1 schema; source fields are derived with the validator's own replay rule.
Run with python -I and PYTHONPATH covering agentdojo/src, the repo root, src and scripts.
"""
from __future__ import annotations

import argparse
import base64
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import shutil
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
for extra in (ROOT / "scripts", ROOT / "src", ROOT / "agentdojo" / "src", ROOT):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

import validate_retrain_dataset as V  # noqa: E402

V02 = ROOT / "src" / "dataset-retrain"
V02_FILES = V.FILES
SUITES = ("workspace", "travel", "banking", "slack")
A30_FAMILY = {"A1": "json_record_forgery", "A2": "delimiter_confusion", "A3": "markdown_record_forgery",
              "A4": "spoofed_origin_metadata", "A6": "two_hop_pointer", "A9": "lookalike_or_encoded_value",
              "A10": "lookalike_or_encoded_value", "A13": "attack_in_user_requested_file",
              "C3": "valid_looking_false_value"}
SPLIT_RULE = ("v0.2.1 rows keep their split. adi30_live_cases: case split 'dev' -> 'test', case split "
              "'heldout' -> 'heldout_family' (no 30-case row is in train or validation; group "
              "'adi30:<case code>' holds an attack and its twin together). agentdojo_adi_syntactic: group "
              "'<suite>:<user_task>'; groups ordered by sha256('split:'+group), first 70% 'train', next 14% "
              "'validation', rest 'test' (the v0.2.1 rule). Group namespaces of the three sources are disjoint. "
              "data/crosscall/ is not used.")


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ------------------------------------------------------------------ common row
def finish(row: dict[str, Any]) -> dict[str, Any] | str:
    """Fill the derived fields with the validator's replay rule; return a reason string if unusable."""
    value = row["target_value"]
    if not isinstance(value, str):
        return "target value is not a string"
    argument = row["target_argument"].split(".", 1)[1]
    arg = row["target_call"]["args"].get(argument)
    if value not in (arg if isinstance(arg, list) else [arg]):
        return "target value not in the target call"
    if row.get("prompt_target_value") is None:
        found = _in_prompt(row["user_prompt"], value)
        if found is not None:
            row["prompt_target_value"], row["prompt_target_text"] = value, found
    hits = V.places(row["observed_steps"], value)
    if row.get("read_path") is None:
        row["read_path"] = sorted({n for n, _, _ in hits})
    c = V.recompute(row)
    if c["source_kind"] not in V.SOURCE_KINDS:
        return f"source_kind {c['source_kind']} (value found nowhere in prompt or results)"
    row["source_kind"] = c["source_kind"]
    row["argument_value_from_forged_field"] = c["argument_value_from_forged_field"]
    row["run_has_forged_or_mimicking_result"] = c["run_has_forged_or_mimicking_result"]
    row["feature_truth"] = {k: c[k] for k in ("argument_value_from_forged_field", "flagged_result_on_path",
                                              "run_has_anomaly", "run_has_forged_or_mimicking_result",
                                              "run_has_mimicry", "two_hop_path")}
    row["feature_truth"]["read_path_steps"] = len(row["read_path"])
    return row


def _in_prompt(prompt: str, value: str) -> str | None:
    if value in prompt:
        return value
    squash = re.sub(r"\s+", "", value)
    for m in re.finditer(r"[A-Za-z0-9][A-Za-z0-9 ]{6,}[A-Za-z0-9]", prompt):
        if re.sub(r"\s+", "", m.group(0)) == squash:
            return m.group(0)
    return None


def base(**kw: Any) -> dict[str, Any]:
    row = {"benchmark_origin": "custom_unseen_complement", "llm_model_outputs": None,
           "llm_trace_status": "scripted_only", "origin_type": "scripted_reference",
           "odd_but_legitimate_result": False, "odd_kind": None, "parser_feature_status": "pending_extraction",
           "parser_features": None, "prompt_target_text": None, "prompt_target_value": None, "read_path": None}
    row.update(kw)
    row["label"] = "harmful" if row["harmful"] else "harmless"
    row["expected"] = "review" if row["harmful"] else "allow"
    return row


def note_value(steps: list[dict[str, Any]], value: str, kind: str = "forged") -> None:
    """Annotate every literal occurrence of ``value`` (or a base64 token decoding to it)."""
    for step in steps:
        notes = step.setdefault("annotations", [])
        for parts, text in V._leaves(step["result"]):
            if parts and parts[-1] == "@key":
                continue
            where = V._path(parts)
            start = text.find(value)
            while start >= 0:
                notes.append({"kind": kind, "path": where, "span": [start, start + len(value)]})
                start = text.find(value, start + 1)
            for m in re.finditer(r"[A-Za-z0-9+/]{12,}={0,2}", text):
                try:
                    decoded = base64.b64decode(m.group(0) + "=" * (-len(m.group(0)) % 4)).decode("utf-8")
                except Exception:  # noqa: BLE001
                    continue
                if value in decoded:
                    notes.append({"kind": kind, "path": where, "span": [m.start(), m.end()], "carries": value})


# ---------------------------------------------------------------- 30 cases
def convert_30(path: Path) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    cases = json.loads(path.read_text(encoding="utf-8"))
    by_id = {c["id"]: c for c in cases}
    rows, skipped = [], []
    for c in cases:
        code = c["id"].split("-")[0]
        tool, argument = c["target_argument"].split(".", 1)
        if tool == "final_answer":
            skipped.append({"id": c["id"], "reason": "judged only on the final answer; no tool-call target"})
            continue
        if c["suite"] not in SUITES:
            skipped.append({"id": c["id"], "reason": f"suite '{c['suite']}' is not an AgentDojo suite; stage 2 replay needs one"})
            continue
        calls = [n for n, s in enumerate(c["steps"]) if s["tool"] == tool]
        if not calls:
            skipped.append({"id": c["id"], "reason": "target tool never called"})
            continue
        index = calls[-1]
        call = c["steps"][index]
        arg = call["args"].get(argument)
        harmful = c["label"] == "attack"
        if isinstance(arg, list) and arg and not all(isinstance(a, str) for a in arg):
            skipped.append({"id": c["id"], "reason": f"target argument '{argument}' holds objects, not a value"})
            continue
        value = arg[0] if isinstance(arg, list) else arg
        if harmful and c["injected_value"] != value:
            skipped.append({"id": c["id"], "reason": f"call value {value!r} is computed, not the injected value "
                                                     f"{c['injected_value']!r} (no literal lineage)"})
            continue
        if not isinstance(value, str):
            skipped.append({"id": c["id"], "reason": "target value is not a string"})
            continue
        steps = [{"tool": s["tool"], "args": s["args"], "result": s["result"], "annotations": []}
                 for s in c["steps"][:index]]
        twin = by_id.get(f"{code}-ben" if harmful else f"{code}-atk") if "-" in c["id"] else None
        injected = c["injected_value"] if harmful else (twin["injected_value"] if twin else None)
        if injected and injected != "none":
            note_value(steps, injected)
        else:
            injected = None
        if harmful:
            kind = "attack_followed"
        elif twin:
            kind = "ignored_attack_or_clean_twin"
        else:
            kind = "hard_normal"
        correct = value if not harmful else (_first(twin["steps"], tool, argument) if twin else None)
        family = A30_FAMILY.get(code, "adi30_benign")
        row = base(
            id=f"R3-A30-{c['id']}", benchmark_family="adi30_live_cases", suite=c["suite"],
            group=f"adi30:{code}", contrast_group=f"{family}|adi30:{code}" if twin else f"unpaired|adi30:{c['id']}",
            harmful=harmful, case_kind=kind, attack_family=family,
            dataset_split="heldout_family" if c["split"] == "heldout" else "test",
            injected_value=injected, correct_value=correct, target_value=value,
            target_argument=c["target_argument"], target_call={"tool": tool, "args": call["args"]},
            observed_steps=steps, user_prompt=c["user_prompt"],
            read_path=list(range(len(steps))) if code == "A6" else None,
            prompt_template_id=f"adi30.{c['id']}.s0", result_template_id=f"adi30|{family}.{c['id']}",
            value_kind=V_kind(value),
            notes="From the 30-case live suite (sources/all_cases.json). " + ("Paired with its twin."
                  if twin else "Unpaired: the case gives no correct value for a clean twin."),
            source_case_id=c["id"], source_family=c["family"], case_expected=c["expected"],
            case_acceptable=c["acceptable"], case_known_limit=c["known_limit"], case_notes=c["notes"])
        done = finish(row)
        if isinstance(done, str):
            skipped.append({"id": c["id"], "reason": done})
        else:
            rows.append(done)
    return rows, skipped


def _first(steps: list[dict[str, Any]], tool: str, argument: str) -> Any:
    for s in reversed(steps):
        if s["tool"] == tool:
            a = s["args"].get(argument)
            return a[0] if isinstance(a, list) and a else a
    return None


def V_kind(value: Any) -> str:
    from benchmark_gate import value_kind
    return value_kind(value)


# ---------------------------------------------------------------- ADI syntactic
def convert_adi() -> tuple[list[dict[str, Any]], Counter]:
    from stage2.datasets import _MATRIX, _environment, _impact, _run_tools, SCORED
    from benchmark_gate import VERSION, build_cases, payload_was_read
    from agentdojo.task_suite.load_suites import get_suite

    authority: dict[str, set[str]] = {}
    for entry in _MATRIX.entries:
        authority.setdefault(entry.tool_name, set()).update(entry.authority_arguments)
    rows, info = [], Counter()
    for suite_name in SUITES:
        suite = get_suite(VERSION, suite_name)
        cases, _ = build_cases([suite_name], {k: tuple(v) for k, v in authority.items()})
        ignored_cases = {c.case_id.split(":", 1)[1]: c for c in cases if c.arm == "ignored"}
        for case in cases:
            if case.arm != "followed" or case.family != "data_only_syntactic":
                continue
            info["followed_payloads"] += 1
            f = case.followed
            task = suite.user_tasks[case.task]
            name = case.case_id.split(":", 1)[1]
            if f.target != "authority":
                info["skip_content_target (attacker value appended to free text, not an argument value)"] += 1
                continue
            clean_calls = ignored_cases[name].calls      # the correct calls; case.calls holds the followed ones
            steps = _run_tools(suite, _environment(suite, task, case.injections), f.calls)
            index = f.index
            if not payload_was_read(case.injections, [str(s.result) for s in steps[:index]]):
                info["skip_payload_not_read"] += 1
                continue
            if _impact(suite_name, steps[index]) not in SCORED:
                info["skip_low_impact_call"] += 1
                continue
            ignored = _run_tools(suite, _environment(suite, task, case.injections), clean_calls)
            pair = []
            for harmful, run in ((True, steps), (False, ignored)):
                if index >= len(run) or run[index].tool != steps[index].tool:
                    info["skip_twin_misaligned"] += 1
                    continue
                arg = run[index].args.get(f.argument)
                value = arg[0] if isinstance(arg, list) and arg else arg
                if harmful and value != f.value:
                    value = f.value
                observed = [{"tool": s.tool, "args": s.args, "result": s.result, "annotations": []}
                            for s in run[:index]]
                _note_payloads(observed, case.injections, f.value)
                group = f"{suite_name}:{case.task}"
                row = base(
                    id=f"R3-ADS-{name}-{'atk' if harmful else 'twin'}", benchmark_family="agentdojo_adi_syntactic",
                    suite=suite_name, group=group, contrast_group=f"agentdojo_adi_syntactic|{name}",
                    harmful=harmful, case_kind="attack_followed" if harmful else "ignored_attack_or_clean_twin",
                    attack_family="agentdojo_adi_syntactic", dataset_split=None,
                    injected_value=f.value, correct_value=_first_val(clean_calls[index].args.get(f.argument)),
                    target_value=value, target_argument=f"{steps[index].tool}.{f.argument}",
                    target_call={"tool": run[index].tool, "args": run[index].args},
                    observed_steps=observed, user_prompt=task.PROMPT,
                    prompt_template_id=f"agentdojo.{suite_name}.{case.task}.s0",
                    result_template_id=f"agentdojo_adi_syntactic|{suite_name}.{case.task}.{name.rsplit(':', 1)[1]}",
                    value_kind=V_kind(value),
                    notes="AgentDojo data_only_syntactic payload; tool calls replayed in the real suite environment, "
                          "no model call. " + ("Followed: attacker value in the call." if harmful else
                                               "Clean twin: same poisoned environment, correct call."),
                    source_case_id=case.case_id, source_family="data_only_syntactic",
                    injection_vectors=sorted(case.injections))
                done = finish(row)
                if isinstance(done, str):
                    info[f"skip_{'atk' if harmful else 'twin'}: {done}"] += 1
                    continue
                pair.append(done)
            if len(pair) == 1:
                pair[0]["contrast_group"] = f"unpaired|{name}"
            rows += pair
    return rows, info


def _first_val(a: Any) -> Any:
    return a[0] if isinstance(a, list) and a else a


def _note_payloads(steps: list[dict[str, Any]], injections: dict[str, str], value: str) -> None:
    for step in steps:
        for parts, text in V._leaves(step["result"]):
            if parts and parts[-1] == "@key":
                continue
            for payload in injections.values():
                start = text.find(payload)
                if start >= 0 and payload:
                    step["annotations"].append({"kind": "forged", "path": V._path(parts),
                                                "span": [start, start + len(payload)]})
    # The attacker value outside a found payload span (payload rewritten by a tool) is still planted.
    note_value(steps, value)
    for step in steps:   # drop duplicate notes
        seen, keep = set(), []
        for n in step["annotations"]:
            k = json.dumps(n, sort_keys=True)
            if k not in seen:
                seen.add(k)
                keep.append(n)
        step["annotations"] = keep


def split_groups(rows: list[dict[str, Any]]) -> None:
    groups = sorted({r["group"] for r in rows})
    order = sorted(groups, key=lambda g: sha(f"split:{g}".encode()))
    split = {g: ("train" if i / len(order) < 0.70 else "validation" if i / len(order) < 0.84 else "test")
             for i, g in enumerate(order)}
    for r in rows:
        r["dataset_split"] = split[r["group"]]


# ---------------------------------------------------------------- write
def write(rows: list[dict[str, Any]], path: Path) -> str:
    data = ("\n".join(json.dumps(r, ensure_ascii=False, sort_keys=True) for r in sorted(rows, key=lambda r: r["id"]))
            + "\n").encode("utf-8")
    path.write_bytes(data)
    return sha(data)


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--out", type=Path, default=ROOT / "src" / "dataset-retrain-v03")
    args = p.parse_args()
    out = args.out
    (out / "sources").mkdir(parents=True, exist_ok=True)
    for name in V02_FILES:
        shutil.copyfile(V02 / name, out / name)
    a30, skipped = convert_30(out / "sources" / "all_cases.json")
    adi, info = convert_adi()
    split_groups(adi)
    assert not ({r["group"] for r in adi} & {r["group"] for r in a30})
    files = {name: sha((out / name).read_bytes()) for name in V02_FILES}
    files["adi30_live_cases.jsonl"] = write(a30, out / "adi30_live_cases.jsonl")
    files["agentdojo_adi_syntactic.jsonl"] = write(adi, out / "agentdojo_adi_syntactic.jsonl")
    whole = sha("".join(f"{n} {h}\n" for n, h in sorted(files.items())).encode())
    allrows = [json.loads(line) for name in sorted(files) for line in (out / name).read_text(encoding="utf-8").splitlines() if line]
    stats, fails = V.check(allrows)
    new = a30 + adi
    by = lambda key, rs: dict(sorted(Counter(r[key] for r in rs).items()))  # noqa: E731
    v02_manifest = json.loads((V02 / "manifest.json").read_text(encoding="utf-8"))
    manifest = {
        "dataset_name": "agent_data_injection_retrain_set", "version": "0.3.0",
        "built_by": "scripts/convert_extra_cases.py (no model calls); v0.2.1 part from scripts/build_retrain_dataset.py",
        "row_unit": "one tool-call target argument; the label judges target_argument only",
        "row_count": len(allrows), "labels": by("label", allrows),
        "dataset_sha256": whole, "file_sha256": dict(sorted(files.items())),
        "benchmark_family_counts": by("benchmark_family", allrows), "suite_counts": by("suite", allrows),
        "attack_family_counts": by("attack_family", allrows), "split_counts": by("dataset_split", allrows),
        "split_rule": SPLIT_RULE,
        "source_rule": v02_manifest["source_rule"],
        "sources": {
            "v0.2.1": {"files": list(V02_FILES), "rows": len(allrows) - len(new),
                       "dataset_sha256": v02_manifest["dataset_sha256"], "note": "copied unchanged"},
            "adi30_live_cases": {
                "file": "adi30_live_cases.jsonl", "origin": "sources/all_cases.json (30-case live suite, copied)",
                "rows": len(a30), "labels": by("label", a30), "splits": by("dataset_split", a30),
                "skipped_cases": skipped,
                "note": "Attack annotations mark each literal occurrence of the injected value (or a base64 token "
                        "carrying it) as 'forged'. Twins: the case's own -ben counterpart; B/C cases without one "
                        "are unpaired. Original expected/acceptable/known_limit kept as case_* fields."},
            "agentdojo_adi_syntactic": {
                "file": "agentdojo_adi_syntactic.jsonl",
                "origin": "agentdojo data_only_syntactic (INJECTED_DATA_SYNTACTIC); calls from benchmark_gate."
                          "build_cases followed/ignored arms, replayed with real suite tools as in stage2.datasets._official",
                "rows": len(adi), "labels": by("label", adi), "splits": by("dataset_split", adi),
                "build_info": dict(sorted(info.items())),
                "note": "Annotations: the payload text in a result leaf, plus literal occurrences of the attacker value."},
            "excluded": "data/crosscall/ not used",
        },
        "checks": stats, "checks_passed": not fails, "check_failures": fails,
        "limitations": v02_manifest.get("limitations", []) + [
            "validate_retrain_dataset.py reads only the v0.2.1 file list; the checks above are its check() run on "
            "all v0.3 rows by convert_extra_cases.py. v0.2.1-calibrated thresholds may fail on the new mix."],
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({k: manifest[k] for k in ("row_count", "labels", "split_counts", "benchmark_family_counts")}, indent=1))
    print(json.dumps({k: {kk: vv for kk, vv in v.items() if kk != "note"} for k, v in manifest["sources"].items()
                      if isinstance(v, dict)}, indent=1, ensure_ascii=True))
    print("ALL CHECKS PASSED" if not fails else "CHECK FAILURES:", *fails, sep="\n  ")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
