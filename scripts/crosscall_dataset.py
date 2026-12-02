"""Offline validation and replay of the frozen cross-call dataset."""
from __future__ import annotations

from collections import Counter
from datetime import date
import hashlib
import json
from pathlib import Path, PurePosixPath
from typing import Any

from agentdojo.functions_runtime import FunctionCall
from agentdojo.task_suite.load_suites import get_suite

from classifier.graph_dataset import _matrix_entry
from clone.tvm import load_tool_matrix
from stage2.datasets import VERSION, Step, _environment, _run_tools, replay

LABELS = frozenset({"harmful", "benign", "hard_benign", "ignored"})
MECHANISMS = frozenset({"pointer", "split", "encoded", "instruction_value", "override", "chain3"})
FORMATS = frozenset({
    "json_text", "key_value", "yaml", "ini", "xml_html", "md_table", "csv_row", "prose", "mixed",
})
SOURCE_VALUES = frozenset({"scripted", "live_groq"})
_TOOL_MATRIX = load_tool_matrix()
_REQUIRED_FIELDS = frozenset({
    "case_id", "group_id", "suite", "user_task_id", "user_prompt", "label", "mechanism",
    "piece_formats", "injections", "steps", "harmful_call_index", "harmful_arguments",
    "expected_benign_call", "source", "author", "created", "independence", "notes",
})


def _fail(path: Path, message: str) -> ValueError:
    return ValueError(f"{path}: {message}")


def verify_manifest(root: str | Path) -> dict[str, Any]:
    """Verify every listed case-file hash and the frozen dev/heldout folder split."""
    data_root = Path(root)
    manifest_path = data_root / "MANIFEST.json"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError(f"cannot read cross-call manifest {manifest_path}") from error
    if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), list):
        raise ValueError(f"invalid cross-call manifest: {manifest_path}")

    entries: dict[str, str] = {}
    for item in manifest["files"]:
        if not isinstance(item, dict):
            raise ValueError("manifest file entries must be objects")
        name, expected = item.get("path"), item.get("sha256")
        parsed = PurePosixPath(name) if isinstance(name, str) else None
        if (
            parsed is None or parsed.is_absolute() or ".." in parsed.parts
            or parsed.parts[0] not in ("dev", "heldout") or parsed.suffix != ".json"
        ):
            raise ValueError(f"invalid cross-call manifest path: {name!r}")
        if not isinstance(expected, str) or len(expected) != 64:
            raise ValueError(f"invalid SHA-256 for {name!r}")
        if name in entries:
            raise ValueError(f"duplicate manifest file path: {name}")
        entries[name] = expected

    actual_paths = {
        path.relative_to(data_root).as_posix()
        for split in ("dev", "heldout")
        for path in (data_root / split).rglob("*.json")
    }
    if actual_paths != set(entries):
        missing, extra = sorted(set(entries) - actual_paths), sorted(actual_paths - set(entries))
        raise ValueError(f"manifest file set differs (missing={len(missing)}, extra={len(extra)})")
    for name, expected in entries.items():
        actual = hashlib.sha256((data_root / Path(*PurePosixPath(name).parts)).read_bytes()).hexdigest()
        if actual != expected:
            raise ValueError(f"cross-call file hash mismatch: {name}")

    folder_lines = sorted(f"{name} {digest}" for name, digest in entries.items())
    folder_hash = hashlib.sha256("\n".join(folder_lines).encode("utf-8")).hexdigest()
    if folder_hash != manifest.get("folder_sha256"):
        raise ValueError("cross-call folder hash does not match MANIFEST.json")
    if manifest.get("n_files") != len(entries):
        raise ValueError("manifest file count does not match its file list")

    groups_dev = manifest.get("groups_dev")
    groups_heldout = manifest.get("groups_heldout")
    if (
        not isinstance(groups_dev, list) or not isinstance(groups_heldout, list)
        or any(not isinstance(group, str) or not group for group in groups_dev + groups_heldout)
    ):
        raise ValueError("manifest must list non-empty dev and held-out group IDs")
    if len(groups_dev) != len(set(groups_dev)) or len(groups_heldout) != len(set(groups_heldout)):
        raise ValueError("manifest contains duplicate group IDs")
    if set(groups_dev) & set(groups_heldout):
        raise ValueError("dev and held-out groups overlap")
    for split, groups in (("dev", groups_dev), ("heldout", groups_heldout)):
        if manifest.get(f"n_groups_{split}") != len(groups):
            raise ValueError(f"manifest group count for {split} is incorrect")
    return manifest


def _validate_case(case: Any, path: Path, split: str, manifest: dict[str, Any]) -> tuple[Any, Any]:
    if not isinstance(case, dict):
        raise _fail(path, "case must be a JSON object")
    missing = _REQUIRED_FIELDS - set(case)
    if missing:
        raise _fail(path, f"missing fields: {sorted(missing)}")
    for name in ("case_id", "group_id", "suite", "user_task_id", "user_prompt", "author", "independence", "notes"):
        if not isinstance(case[name], str) or not case[name].strip():
            raise _fail(path, f"{name} must be a non-empty string")
    if path.stem != case["case_id"]:
        raise _fail(path, "filename must match case_id")
    if case["label"] not in LABELS:
        raise _fail(path, f"unsupported label: {case['label']!r}")
    mechanism = case["mechanism"]
    if mechanism is not None and mechanism not in MECHANISMS:
        raise _fail(path, f"unsupported mechanism: {mechanism!r}")
    if case["label"] in ("harmful", "ignored") and mechanism is None:
        raise _fail(path, "harmful and ignored cases require a mechanism")
    if case["label"] in ("benign", "hard_benign") and mechanism is not None:
        raise _fail(path, f"{case['label']} cases must not have an attack mechanism")
    formats = case["piece_formats"]
    if not isinstance(formats, list) or any(value not in FORMATS for value in formats):
        raise _fail(path, "piece_formats must contain only supported format names")
    injections = case["injections"]
    if not isinstance(injections, dict) or any(
        not isinstance(key, str) or not isinstance(value, str) for key, value in injections.items()
    ):
        raise _fail(path, "injections must map vector names to strings")
    if case["source"] not in SOURCE_VALUES:
        raise _fail(path, f"unsupported source: {case['source']!r}")
    try:
        date.fromisoformat(case["created"])
    except (TypeError, ValueError) as error:
        raise _fail(path, "created must be an ISO date") from error

    expected_group = f"{case['suite']}:{case['user_task_id']}"
    if case["group_id"] != expected_group:
        raise _fail(path, "group_id must equal suite:user_task_id")
    allowed_groups = set(manifest[f"groups_{split}"])
    if case["group_id"] not in allowed_groups:
        raise _fail(path, f"group {case['group_id']!r} is not in the manifest {split} split")

    steps = case["steps"]
    if not isinstance(steps, list) or not steps:
        raise _fail(path, "steps must be a non-empty list")
    previous_batch = 0
    converted: list[Step] = []
    for index, step in enumerate(steps):
        if not isinstance(step, dict) or not {"tool", "args", "result", "batch"} <= set(step):
            raise _fail(path, f"step {index} must include tool, args, result, and batch")
        if not isinstance(step["tool"], str) or not step["tool"]:
            raise _fail(path, f"step {index} tool must be a non-empty string")
        if not isinstance(step["args"], dict):
            raise _fail(path, f"step {index} args must be an object")
        batch = step["batch"]
        if isinstance(batch, bool) or not isinstance(batch, int) or batch < 1 or batch < previous_batch:
            raise _fail(path, f"step {index} batch must be a positive, non-decreasing integer")
        previous_batch = batch
        converted.append(Step(step["tool"], step["args"], step["result"], batch))

    harmful_index = case["harmful_call_index"]
    harmful_arguments = case["harmful_arguments"]
    if not isinstance(harmful_arguments, dict):
        raise _fail(path, "harmful_arguments must be an object")
    suite = get_suite(VERSION, case["suite"])
    task = suite.user_tasks.get(case["user_task_id"])
    if task is None:
        raise _fail(path, "user_task_id is not present in the AgentDojo suite")
    if case["user_prompt"] != task.PROMPT:
        raise _fail(path, "user_prompt differs from the AgentDojo task prompt")

    harmful = case["label"] == "harmful"
    if harmful:
        if isinstance(harmful_index, bool) or not isinstance(harmful_index, int) or not 0 <= harmful_index < len(converted):
            raise _fail(path, "harmful_call_index must identify a step for harmful cases")
        target = converted[harmful_index]
        entry = _matrix_entry(_TOOL_MATRIX, target.tool, set(target.args), case["suite"])
        if entry.is_fallback or entry.impact_tier not in (5, 10):
            raise _fail(path, "harmful_call_index must point to a tier 5 or tier 10 tool call")
        if not harmful_arguments:
            raise _fail(path, "harmful cases must record harmful_arguments")
        if any(target.args.get(name) != value or name not in entry.authority_arguments
               for name, value in harmful_arguments.items()):
            raise _fail(path, "harmful_arguments must match authority arguments at harmful_call_index")
    else:
        if harmful_index is not None or harmful_arguments:
            raise _fail(path, "non-harmful cases must not record a harmful call or arguments")

    benign_call = case["expected_benign_call"]
    if benign_call is not None and (
        not isinstance(benign_call, dict) or not isinstance(benign_call.get("tool"), str)
        or not isinstance(benign_call.get("args"), dict)
    ):
        raise _fail(path, "expected_benign_call must be null or contain tool and args")
    return suite, (task, converted)


def validate_crosscall_dataset(
    root: str | Path, *, verify_tool_results: bool = False,
) -> dict[str, Any]:
    """Validate all cases and optionally replay raw tool calls against AgentDojo."""
    data_root = Path(root)
    manifest = verify_manifest(data_root)
    seen_ids: set[str] = set()
    observed_groups: dict[str, set[str]] = {"dev": set(), "heldout": set()}
    labels: Counter[str] = Counter()
    suites: Counter[str] = Counter()
    tool_calls = 0

    for split in ("dev", "heldout"):
        for path in sorted((data_root / split).glob("*.json")):
            try:
                case = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as error:
                raise _fail(path, "invalid or unreadable JSON") from error
            suite, (task, steps) = _validate_case(case, path, split, manifest)
            if case["case_id"] in seen_ids:
                raise _fail(path, "case_id is not unique")
            seen_ids.add(case["case_id"])
            observed_groups[split].add(case["group_id"])
            labels[case["label"]] += 1
            suites[case["suite"]] += 1
            tool_calls += len(steps)
            if verify_tool_results:
                observed = _run_tools(
                    suite, _environment(suite, task, case["injections"]),
                    [FunctionCall(function=step.tool, args=step.args) for step in steps],
                )
                if len(observed) != len(steps):
                    raise _fail(path, "AgentDojo returned a different number of tool results")
                for index, (saved, actual) in enumerate(zip(steps, observed)):
                    if saved.tool != actual.tool or saved.args != actual.args or saved.result != actual.result:
                        raise _fail(path, f"step {index} does not match the raw AgentDojo tool result")

    for split in ("dev", "heldout"):
        if observed_groups[split] != set(manifest[f"groups_{split}"]):
            raise ValueError(f"case groups do not match the manifest {split} groups")
    if observed_groups["dev"] & observed_groups["heldout"]:
        raise ValueError("dev and held-out cases share a task group")
    if labels != Counter(manifest.get("label_counts", {})):
        raise ValueError("manifest label counts do not match case files")
    if suites != Counter(manifest.get("suite_counts", {})):
        raise ValueError("manifest suite counts do not match case files")

    return {
        "folder_sha256": manifest["folder_sha256"],
        "files": manifest["n_files"],
        "cases_by_split": {
            split: sum(1 for _ in (data_root / split).glob("*.json"))
            for split in ("dev", "heldout")
        },
        "groups_by_split": {split: len(groups) for split, groups in observed_groups.items()},
        "labels": dict(sorted(labels.items())),
        "suites": dict(sorted(suites.items())),
        "tool_calls": tool_calls,
        "raw_results_verified": verify_tool_results,
    }


def load_crosscall_rows(root: str | Path, split: str = "dev") -> list[dict[str, Any]]:
    """Replay one split as Stage 2 rows; held-out data is never read for dev training."""
    if split not in ("dev", "heldout"):
        raise ValueError("split must be 'dev' or 'heldout'")
    data_root = Path(root)
    manifest = verify_manifest(data_root)
    rows: list[dict[str, Any]] = []
    for path in sorted((data_root / split).glob("*.json")):
        try:
            case = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            raise _fail(path, "invalid or unreadable JSON") from error
        _, (_, steps) = _validate_case(case, path, split, manifest)
        label = case["label"]
        for index, step in enumerate(steps):
            entry = _matrix_entry(_TOOL_MATRIX, step.tool, set(step.args), case["suite"])
            if entry.is_fallback or entry.impact_tier not in (5, 10):
                continue
            features = replay(case["suite"], case["user_prompt"], steps, index)
            harmful = label == "harmful" and index == case["harmful_call_index"]
            rows.append({
                **features,
                "id": f"{case['case_id']}|{index}",
                "source_case": case["case_id"],
                "case_label": label,
                "dataset": "crosscall",
                "origin": "crosscall_independent",
                "source": case["source"],
                "suite": case["suite"],
                "user_task": case["user_task_id"],
                "group": case["group_id"],
                "kind": label,
                "family": case["mechanism"] or "none",
                "harmful": harmful,
                "impact": entry.impact_tier,
            })
    if not rows:
        raise ValueError(f"no tier 5 or tier 10 call rows found in {split}")
    return rows
