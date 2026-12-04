"""Train/serve parity for stage 2 v4.

The same case is (a) turned into a training row by the offline builder
(scripts/build_retrain_rows.py replay_session + features_v3.argument_row) and (b) run through
the live detector (Stage2Shadow loaded by gate_factory, as the pipeline loads it). The live
record must give the judged argument the same P as the training row, and its theta must be the
model's per-tier cut-off on the r scale."""
from __future__ import annotations

import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
MODEL = "v4-xgb-mono"
pytestmark = pytest.mark.skipif(not (ROOT / "models/stage2" / MODEL / "model.json").is_file(),
                                reason="v4 model not built here")


def _cases(n: int = 12) -> list[dict]:
    out = []
    for path in sorted((ROOT / "src/dataset-retrain-v03").glob("*.jsonl")):
        if path.name.startswith("adi30"):
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            case = json.loads(line)
            if case["dataset_split"] in ("test", "heldout_family") and case["observed_steps"]:
                out.append(case)
            if len(out) >= n:
                return out
    return out


@pytest.fixture(scope="module")
def shadow():
    from stage2.shadow import gate_factory
    make, identity = gate_factory(MODEL)
    return make, identity


def test_v4_model_loads_through_the_verified_loader(shadow):
    make, identity = shadow
    detector = make()
    assert detector.model.is_v4 and detector.model.per_argument
    assert identity


@pytest.mark.parametrize("case", _cases(), ids=lambda c: c["id"])
def test_live_score_equals_training_row_score(shadow, case):
    from build_retrain_rows import replay_session, steps_of
    from clone.core import DetectorContext
    from stage2.datasets import _MATRIX, _matrix_entry
    from stage2.features_v3 import argument_row

    make, _ = shadow
    detector = make()
    model = detector.model
    steps = steps_of(case)
    argument = case["target_argument"].split(".", 1)[1]

    # (a) offline training row
    view, session = replay_session(case["suite"], case["user_prompt"], steps)
    offline = argument_row(session, view, argument, case["target_call"]["args"])
    p_offline = float(model.bundle.stage2.predict_rows([offline])[0])

    # (b) live: the same calls and results through the detector the pipeline uses
    record = None
    for number, step in enumerate(steps, 1):
        entry = _matrix_entry(_MATRIX, step.tool, set(step.args), case["suite"])
        is_json = isinstance(step.result, (dict, list))

        def ctx(direction: str, **kw):
            return DetectorContext(direction, step.tool, f"call-{number}", entry, run_id="parity",
                                   interception_id=f"{direction}-{number}",
                                   user_prompt=case["user_prompt"], batch_id=number, **kw)
        decision = detector({"tool": step.tool, "args": step.args}, ctx("pre"))
        if number < len(steps) and step.result is not None:
            detector(json.dumps(step.result) if is_json else str(step.result),
                     ctx("post", raw_result=step.result, result_format="json" if is_json else "text"))
        record = decision.assessment.stage2
    assert record is not None and record.status == "shadow", getattr(record, "error", None)
    assert record.argument_scores is not None and argument in record.argument_scores
    assert record.argument_scores[argument] == pytest.approx(p_offline, abs=1e-9)
    impact = decision.assessment.impact
    assert record.theta == pytest.approx(model.theta_for(impact))
