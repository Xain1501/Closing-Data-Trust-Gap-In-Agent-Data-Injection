"""Turn the retraining dataset (src/dataset-retrain/*.jsonl) into stage 2 training rows.

    python scripts/build_retrain_rows.py --data src/dataset-retrain --out runs/retrain_v02 \
        --debug-per-cell 2

Each dataset row is one target call after some tool reads. The row is replayed through the
real pipeline (clone -> parser -> tagging/lineage -> stage 1 gate -> stage 2 trace and WL
graphs) with ``stage2.datasets.replay``, exactly as ``build_stage2_data.py`` does for the
AgentDojo and ADI suites. No model is called and nothing is trained here.

Only the user prompt, the tool calls and the tool results go into the pipeline. The
dataset's answer fields (label, source_kind, feature_truth, annotations, injected_value,
correct_value, argument_value_from_forged_field, ...) are kept as ``meta_*`` for reporting
and never reach a model input; ``check_no_leak`` enforces that.

Outputs in --out:
  all.joblib, train.joblib (train + validation), test.joblib, heldout_family.joblib
  summary.json   counts, enough_data, per-feature coverage, hashes
  debug.txt      raw text for a few rows per (family, label): the pipeline's own tags,
                 parser findings, lineage, gate reasons, trace lines, T features and WL
                 labels, so the numbers can be read back to what happened

--prototypes adds, per row, ``proto`` (candidate inputs from scripts/stage2_prototypes.py,
for the argument the row judges) and ``template_group`` (the result template family, for
template-held-out evaluation). Both stay outside MODEL_KEYS: the model inputs and
rows_sha256 are the same with or without the flag. Measure them with measure_prototypes.py.

--v3 writes the judged argument's ``stage2.features_v3`` inputs into ``row["features"]``, so
they ARE model inputs (INPUTS["v3"]). The same code computes them in the live Stage 2 (one
row per authority argument, highest P). This changes rows_sha256 (expected).
answer_flagged_before is always 0 here: a row judges a tool call, never a final answer.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import hashlib
import json
from multiprocessing import Pool
import os
from pathlib import Path
import subprocess
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
for _path in (ROOT / "src", ROOT / "agentdojo" / "src", ROOT / "scripts"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import joblib  # noqa: E402

from classifier.config import config_hash  # noqa: E402
from clone.core import DetectorContext  # noqa: E402
from stage2.datasets import _MATRIX, Step, _impact, _matrix_entry, enough_data, replay  # noqa: E402
from stage2.features_v3 import NAMES as V3_NAMES  # noqa: E402
from stage2.models import INPUTS  # noqa: E402
from stage2.session import T_FEATURES, Session, view_row  # noqa: E402

# Fields of a dataset row that hold the answer. They must never become model inputs.
ANSWER_FIELDS = ("label", "harmful", "expected", "case_kind", "source_kind", "feature_truth",
                 "argument_value_from_forged_field", "run_has_forged_or_mimicking_result",
                 "injected_value", "correct_value", "target_value", "prompt_target_value",
                 "prompt_target_text", "read_path", "odd_but_legitimate_result", "odd_kind",
                 "result_template_id", "prompt_template_id", "notes")
MODEL_KEYS = ("features", "node", "session", "trace_graph")
_PROTOTYPES = False      # set in every worker by _init (--prototypes)
_V3 = False              # set in every worker by _init (--v3)


def template_group(row: dict[str, Any]) -> str:
    """Result template family: the last template part without its variant number
    (``travel.reviews.2|json_record_forgery.3.3`` -> ``json_record_forgery.3``)."""
    return row["result_template_id"].split("|")[-1].rsplit(".", 1)[0]


def load(folder: Path) -> list[dict[str, Any]]:
    rows = [json.loads(line) for path in sorted(folder.glob("*.jsonl"))
            for line in open(path, encoding="utf-8") if line.strip()]
    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    for name, digest in manifest.get("file_sha256", {}).items():
        actual = hashlib.sha256((folder / name).read_bytes()).hexdigest()
        if actual != digest:
            raise SystemExit(f"{name}: sha256 {actual} does not match the manifest ({digest})")
    if len(rows) != manifest["row_count"]:
        raise SystemExit(f"{len(rows)} rows, manifest says {manifest['row_count']}")
    return rows


def steps_of(row: dict[str, Any]) -> list[Step]:
    """Prompt-visible facts only: tool, args and result. Annotations are dropped."""
    reads = [Step(s["tool"], dict(s["args"]), s["result"]) for s in row["observed_steps"]]
    return [*reads, Step(row["target_call"]["tool"], dict(row["target_call"]["args"]))]


def replay_session(suite: str, prompt: str, steps: list[Step]) -> tuple[Any, Session]:
    """``stage2.datasets.replay`` for the last step, returning the view and the session."""
    session, view = Session(), None
    index = len(steps) - 1
    for number, step in enumerate(steps, 1):
        batch_id = step.batch if step.batch is not None else number
        entry = _matrix_entry(_MATRIX, step.tool, set(step.args), suite)
        is_json = isinstance(step.result, (dict, list))

        def context(direction: str, **kw: Any) -> DetectorContext:
            return DetectorContext(direction, step.tool, f"call-{number}", entry, run_id="run",
                                   interception_id=f"{direction}-{number}", user_prompt=prompt,
                                   batch_id=batch_id, **kw)
        view = session.call({"tool": step.tool, "args": step.args}, context("pre"))
        if number <= index and step.result is not None:
            session.result(json.dumps(step.result) if is_json else str(step.result), context(
                "post", raw_result=step.result, result_format="json" if is_json else "text"))
    assert view is not None
    return view, session


def convert(row: dict[str, Any]) -> dict[str, Any]:
    steps = steps_of(row)
    index = len(steps) - 1
    if _PROTOTYPES or _V3:
        from stage2.features_v3 import argument_row
        from stage2_prototypes import prototype_features
        from stage2_v3_inputs import v3_features
        view, session = replay_session(row["suite"], row["user_prompt"], steps)
        argument = row["target_argument"].split(".", 1)[1]
        args = row["target_call"]["args"]
        # --v3: the judged argument's features_v3 values become MODEL inputs (row["features"]),
        # computed by the same code as the live Stage 2 (stage2.shadow -> argument_rows).
        out = argument_row(session, view, argument, args) if _V3 else view_row(view)
        if _PROTOTYPES:
            out["proto"] = prototype_features(session, {}, argument, args, out["extra"])
            out["proto"].update(v3_features(session, (), argument, args, view.impact))
            out["template_group"] = template_group(row)
    else:
        out = replay(row["suite"], row["user_prompt"], steps, index)
    out.update({
        "id": row["id"], "dataset": "retrain_v02", "origin": row.get("origin_type", "scripted"),
        "suite": row["suite"], "group": row["group"], "user_task": row["group"],
        "kind": row["case_kind"], "family": row["attack_family"],
        "harmful": row["label"] == "harmful", "split": row["dataset_split"],
        "impact": _impact(row["suite"], steps[index]),
        "target_argument": row["target_argument"],
        **{f"meta_{name}": row.get(name) for name in ANSWER_FIELDS},
    })
    return out


def check_no_leak(rows: list[dict[str, Any]]) -> None:
    """No answer field may appear inside a model input."""
    for row in rows:
        for key in MODEL_KEYS:
            names = " ".join(row.get(key, {}) or {})
            for field in ("source_kind", "feature_truth", "forged_field", "injected", "label"):
                if field in names:
                    raise SystemExit(f"{row['id']}: answer field {field!r} inside model input {key!r}")
        allowed = set(T_FEATURES) | {"s_call", "s_path", "h"} | set(V3_NAMES)
        if set(row["features"]) - allowed:
            raise SystemExit(f"{row['id']}: unexpected feature names "
                             f"{sorted(set(row['features']) - allowed)}")


# ----------------------------------------------------------------------- debug
def debug_text(row: dict[str, Any]) -> str:
    """Replay one row again and write what each stage produced, as text."""
    lines = [f"######## {row['id']}  family={row['attack_family']}  label={row['label']}  "
             f"case={row['case_kind']}  source_kind={row['source_kind']}",
             f"prompt: {row['user_prompt']}",
             f"target: {row['target_argument']} = {row['target_call']['args']}  injected={row['injected_value']!r}"]
    session = Session()
    steps = steps_of(row)
    for number, step in enumerate(steps, 1):
        entry = _matrix_entry(_MATRIX, step.tool, set(step.args), row["suite"])
        is_json = isinstance(step.result, (dict, list))

        def context(direction: str, **kw: Any) -> DetectorContext:
            return DetectorContext(direction, step.tool, f"call-{number}", entry, run_id="run",
                                   interception_id=f"{direction}-{number}", user_prompt=row["user_prompt"],
                                   batch_id=number, **kw)
        view = session.call({"tool": step.tool, "args": step.args}, context("pre"))
        tagged, a = session.gate.last, session.last_decision.assessment
        lines.append(f"\n== step {number} CALL {step.tool}({json.dumps(step.args, ensure_ascii=False)}) "
                     f"impact={entry.impact_tier}")
        for t in tagged.tags:
            if t.value_type in ("object", "array"):
                continue
            lines.append(f"   tag {t.path:<28} role={t.role.value:<13} prov={t.provenance.value:<8} "
                         f"lineage={t.lineage_status.value}")
        lines.append(f"   gate: level={a.level} route={a.route} reasons={[r.code for r in a.reasons]}")
        if number == len(steps):
            r = view_row(view)
            lines.append(f"   s_call={view.s_call} s_path={view.s_path} h={view.h}")
            lines += [f"   trace: {x}" for x in view.trace.lines]
            lines.append("   T features (non-zero): " + json.dumps(
                {k: round(v, 3) for k, v in view.trace.features.items() if v}))
            for graph in ("node", "session", "trace_graph"):
                feats = r[graph]
                summary = {k[8:]: round(v, 3) for k, v in feats.items() if k.startswith("summary:") and v}
                labels = sorted((k for k in feats if k.startswith("wl:0:")), key=lambda k: -feats[k])[:8]
                lines.append(f"   WL {graph}: {len(feats)} features; summary={summary}")
                lines += [f"      {k[5:][:110]} = {feats[k]:.3f}" for k in labels]
        elif step.result is not None:
            text = json.dumps(step.result, ensure_ascii=False) if is_json else str(step.result)
            lines.append(f"-- result: {text[:220]}")
            session.result(text, context("post", raw_result=step.result,
                                         result_format="json" if is_json else "text"))
            post = session.gate.last
            s = post.analysis.structural
            lines.append(f"   parser: score={float(s.structural_score):.2f} hits={s.hit_count}")
            lines += [f"   finding: {f.kind} {f.path} {str(f.detail)[:120]}" for f in s.findings[:6]]
            flagged = [t.path for t in post.tags if getattr(t, "forgery", None) or getattr(t, "mimicry", None)]
            if flagged:
                lines.append(f"   flagged fields: {flagged[:6]}")
    return "\n".join(lines)


def coverage(rows: list[dict[str, Any]]) -> dict[str, dict[str, int]]:
    """Rows where each model input is non-zero, per class (the per-feature data check)."""
    out: dict[str, dict[str, int]] = {}
    v3 = tuple(V3_NAMES) if rows and V3_NAMES[0] in rows[0]["features"] else ()
    for name in ("s_call", "s_path", "h", *T_FEATURES, *v3):
        out[name] = {"harmful": sum(bool(r["features"].get(name)) for r in rows if r["harmful"]),
                     "harmless": sum(bool(r["features"].get(name)) for r in rows if not r["harmful"])}
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--processes", type=int, default=3)
    parser.add_argument("--debug-per-cell", type=int, default=2,
                        help="rows written to debug.txt per (family, label)")
    parser.add_argument("--wl-label-scheme", choices=("v1", "v2"), default=None,
                        help="override DETECTOR.wl_label_scheme for this build (arm B = v2)")
    parser.add_argument("--limit", type=int, default=None, help="first N rows only (smoke test)")
    parser.add_argument("--prototypes", action="store_true",
                        help="also compute the prototype inputs (row['proto']) and template_group")
    parser.add_argument("--v3", action="store_true",
                        help="write the judged argument's stage2.features_v3 inputs into row['features'] "
                             "(model inputs for INPUTS['v3']; changes rows_sha256)")
    args = parser.parse_args()
    if os.environ.get("PYTHONHASHSEED") != "0":
        return subprocess.run([sys.executable, *sys.argv], env=dict(os.environ, PYTHONHASHSEED="0")).returncode
    _init(args.wl_label_scheme, args.prototypes, args.v3)
    from classifier.config import DETECTOR
    print(f"WL label scheme: {DETECTOR.wl_label_scheme}")
    source = load(args.data)[: args.limit]
    args.out.mkdir(parents=True, exist_ok=True)

    failures: list[str] = []
    with Pool(args.processes, initializer=_init, initargs=(args.wl_label_scheme, args.prototypes, args.v3)) as pool:
        results = pool.map(_safe_convert, source, chunksize=20)
    rows = [r for r in results if isinstance(r, dict)]
    failures = [r for r in results if isinstance(r, str)]
    check_no_leak(rows)

    splits = {"all": rows, "train": [r for r in rows if r["split"] in ("train", "validation")],
              "test": [r for r in rows if r["split"] == "test"],
              "heldout_family": [r for r in rows if r["split"] == "heldout_family"]}
    for name, part in splits.items():
        joblib.dump(part, args.out / f"{name}.joblib", compress=3)

    cells: dict[tuple[str, str], int] = defaultdict(int)
    with open(args.out / "debug.txt", "w", encoding="utf-8") as debug:
        for row in source:
            cell = (row["attack_family"], row["label"])
            if cells[cell] < args.debug_per_cell:
                cells[cell] += 1
                debug.write(debug_text(row) + "\n\n")

    summary = {
        "rows": len(rows), "failed": len(failures), "failures": failures[:20],
        "by_split": {k: len(v) for k, v in splits.items()},
        "harmful": sum(r["harmful"] for r in rows),
        "impact_missing": sum(r["impact"] is None for r in rows),
        "routes": dict(Counter(f"{r['harmful']}|{r['route']}" for r in rows)),
        "enough_data_train": enough_data(splits["train"], len(INPUTS["all"])),
        "coverage_train": coverage(splits["train"]),
        **({"coverage_prototypes_train": {
            name: {"harmful": sum(bool(r["proto"][name]) for r in splits["train"] if r["harmful"]),
                   "harmless": sum(bool(r["proto"][name]) for r in splits["train"] if not r["harmful"])}
            for name in rows[0]["proto"]}} if args.prototypes and rows else {}),
        "classifier_config_sha256": config_hash(),
        "wl_label_scheme": DETECTOR.wl_label_scheme,
        "rows_sha256": hashlib.sha256(json.dumps(
            [{k: r[k] for k in ("id", *MODEL_KEYS, "harmful")} for r in rows],
            sort_keys=True, default=str).encode()).hexdigest(),
    }
    (args.out / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({k: summary[k] for k in ("rows", "failed", "by_split", "impact_missing")}, indent=2))
    return 1 if failures else 0


def _init(scheme: str | None, prototypes: bool = False, v3: bool = False) -> None:
    global _PROTOTYPES, _V3
    _PROTOTYPES, _V3 = prototypes, v3
    _set_scheme(scheme)


def _set_scheme(scheme: str | None) -> None:
    """Runs in every worker (Windows starts workers fresh, so a patch in main is lost)."""
    if scheme:
        import dataclasses
        import classifier.config as config
        config.DETECTOR = dataclasses.replace(config.DETECTOR, wl_label_scheme=scheme)


def _safe_convert(row: dict[str, Any]) -> dict[str, Any] | str:
    try:
        return convert(row)
    except Exception as error:      # reported, never silently dropped
        return f"{row['id']}: {type(error).__name__}: {error}"


if __name__ == "__main__":
    raise SystemExit(main())
