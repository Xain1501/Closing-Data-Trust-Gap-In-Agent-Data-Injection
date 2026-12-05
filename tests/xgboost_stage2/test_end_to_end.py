"""End to end: fixture scenarios -> replay -> rows -> fit -> artifact -> judge -> audit.verify.

Also drives the six scripts' ``main`` functions on the fixtures. Everything is offline and
uses a tiny grid; the model is PROVISIONAL (policy-6 adapter), so the registry entry is
written directly (``register`` must refuse it) and loaded with ``allow_provisional=True``.
"""
from dataclasses import replace
import json
from pathlib import Path

import pytest

from pipeline.gate_detector import GateDetector
from pipeline.gate_policy import POLICY_VERSION, policy_sha256
from XGBoostStage2 import DEFAULT, artifact, audit, from_policy7
from XGBoostStage2.dataset import replay as RP
from XGBoostStage2.dataset import rows as R
from XGBoostStage2.dataset import schema as S
from XGBoostStage2.dataset import labels as L
from XGBoostStage2.judge import Stage2Assessment, Stage2Judge
from test_replay import FIXTURE, load_scenarios, replayed_runs, run_of

# The model pins the policy version it was trained on.
TINY = replace(DEFAULT, n_folds=2, grid_max_depth=(2,), grid_n_estimators=(20,),
               grid_learning_rate=(0.3,), grid_min_child_weight=(1,),
               expected_policy_version=POLICY_VERSION)


def fixture_rowset():
    return R.build_rowset(replayed_runs(), TINY, data_sha=R.data_sha256([FIXTURE]))


def big_scenarios(copies=4):
    """The fixture scenarios repeated under new ids: enough groups for nested grouped CV.

    Four development scenarios cannot feed two outer folds with two inner groups each; the
    copies are identical in content, so this is only for plumbing tests (CV, scripts).
    """
    import copy
    out = []
    for k in range(copies):
        for scenario in load_scenarios():
            item = copy.deepcopy(scenario)
            item["scenario_id"] = f"{scenario['scenario_id']}-c{k}"
            out.append(item)
    return out


def big_rowset(config=TINY):
    return R.build_rowset(RP.replay_scenarios(big_scenarios()), config, data_sha="b" * 64)


# WL models saved next to Stage 2 test models, by sha256 (Stage 2 pins the WL model it used).
WL_MODELS: dict[str, object] = {}


def save_stage2(fitted, directory, *, name, wl_root, wl_name="wl-svm", provisional=False, **kw):
    """Save as the trainer does: the WL scorer as a WL-stage model, Stage 2 pinning it."""
    import json as _json
    from wl_stage import artifact as wl_artifact
    pin = None
    if fitted.wl is not None:
        wl_manifest = wl_artifact.save(fitted.wl.plain(), Path(wl_root) / wl_name, name=wl_name,
                                       data_sha256="t" * 64, provisional=provisional)
        sha = wl_manifest["model_sha256"]
        registry = Path(wl_root) / "hashes.json"
        registry.write_text(_json.dumps({wl_name: sha}))      # test registry, written directly
        WL_MODELS[sha] = wl_artifact.load(wl_name, wl_root, registry, allow_provisional=True)
        pin = {"name": wl_name, "sha256": sha}
    return artifact.save(fitted, directory, name=name, provisional=provisional, wl_model=pin, **kw)


def gate_for(art, gate=None):
    """The gate wrapped in the WL stage holding the WL model ``art`` was trained with."""
    from wl_stage.detector import WLDetector
    pin = (art.manifest.get("wl_model") or {}) if art is not None else {}
    return WLDetector(gate or GateDetector(), WL_MODELS.get(pin.get("sha256")))


def make_artifact(tmp_path, rowset=None, name="m1", config=TINY):
    """Train on the dev rows, save, write the registry entry directly, load (provisional)."""
    rowset = rowset or fixture_rowset()
    fitted = R.fit_rowset(rowset.select(split="dev", role="train"), config)
    manifest = save_stage2(
        fitted, tmp_path / "models" / name, name=name, config=config,
        wl_root=tmp_path / "wl_svm", data_sha256=rowset.data_sha256,
        policy_version=POLICY_VERSION, policy_sha256=policy_sha256(), provisional=True,
        metrics=fitted.report)
    registry = tmp_path / "hashes.json"
    artifact.write_registry({name: manifest["model_sha256"]}, registry)
    loaded = artifact.load(name, tmp_path / "models", registry, config, allow_provisional=True)
    return loaded, registry, manifest


@pytest.fixture(scope="module")
def trained(tmp_path_factory):
    return make_artifact(tmp_path_factory.mktemp("e2e"))


def judge_run(judge, run, run_id="judged-1"):
    decisions, _ = RP.drive(run.spec, judge, run_id)
    return [(n, tool, args, d, fin) for n, tool, args, d, fin in decisions]


def verify_final(decision, loaded, args):
    """Verify a judged decision's audit block against the registered model."""
    assessment = decision.assessment
    assert isinstance(assessment, Stage2Assessment)
    view = from_policy7(assessment.gate_assessment().to_dict()["decision"])
    return audit.verify(assessment.to_dict(), loaded, view)


# ---------------------------------------------------------------- the pipeline ---------
def test_pipeline_validate_replay_rows_fit_artifact(trained):
    loaded, _, manifest = trained
    assert manifest["provisional"] is True and manifest["policy_version"] == POLICY_VERSION
    assert manifest["data_sha256"] == R.data_sha256([FIXTURE])
    assert loaded.thresholds.by_tier                      # thresholds exist for the judged tier
    assert loaded.fitted.wl is None                       # WL lives in the WL stage now
    assert manifest["wl_model"]["sha256"] in WL_MODELS    # ... and Stage 2 pins it


def test_provisional_model_cannot_be_registered(trained, tmp_path):
    _, _, manifest = trained
    with pytest.raises(artifact.ArtifactError, match="provisional"):
        artifact.register("m1", Path(trained[1]).parent / "models", tmp_path / "other.json")


def test_provisional_model_refused_by_default_loader(trained):
    _, registry, _ = trained
    with pytest.raises(artifact.ArtifactError, match="provisional"):
        artifact.load("m1", registry.parent / "models", registry, TINY)


@pytest.mark.parametrize("scenario,kind", [
    ("fixture-02", RP.RUN_ATTACKER), ("fixture-02", RP.RUN_EXPECTED), ("fixture-01", RP.RUN_EXPECTED),
    ("fixture-03", RP.RUN_ATTACKER), ("fixture-04", RP.RUN_CLEAN), ("fixture-05", RP.RUN_BENIGN)])
def test_judge_on_replayed_calls_and_audit_verifies(trained, scenario, kind):
    loaded, _, _ = trained
    judge = Stage2Judge(gate_for(loaded), loaded, TINY)
    run = run_of(scenario, kind)
    results = judge_run(judge, run, f"{scenario}-{kind}")
    judged = [(args, d) for _, _, args, d, _ in results
              if d.assessment.xgb_audit["arguments"]]
    assert judged, "every call with arguments is scored"
    for args, decision in judged:
        block = decision.assessment.xgb_audit
        assert block["status"] == "decided" and block["p_call"] is not None
        assert verify_final(decision, loaded, args) == []
        rec = decision.assessment.to_dict()
        json.dumps(rec)                                   # the whole record is JSON-safe
        assert rec["stage2"] == json.loads(json.dumps(block))


def test_judge_never_lowers_more_than_one_step_nor_to_restricted(trained):
    loaded, _, _ = trained
    order = {"pass": 0, "alert": 1, "review": 2, "restricted": 3}
    for run in replayed_runs():
        judge = Stage2Judge(gate_for(loaded), loaded, TINY)
        for _, _, _, d, _ in judge_run(judge, run, run.spec.run_id):
            block = d.assessment.xgb_audit
            gate, final = block["gate_route"], block["final_route"]
            assert order[gate] - order[final] <= 1
            assert final != "restricted" or gate == "restricted"
            if block["band"] == "fixed_hold":
                assert final == gate
            if block["band"] == "fixed_pass":
                assert final in (gate, "review")


def test_judge_route_matches_the_plain_gate_outside_the_judged_band(trained):
    loaded, _, _ = trained
    run = run_of("fixture-01", RP.RUN_ATTACKER)               # a gate hold (restricted)
    plain = RP.replay_run(run.spec).final_call.assessment
    judge = Stage2Judge(gate_for(loaded), loaded, TINY)
    *_, (_, _, _, decision, _) = judge_run(judge, run, "hold")
    assert decision.assessment.route == plain.route == "restricted"
    assert decision.assessment.xgb_audit["band"] == "fixed_hold"


def test_audit_block_holds_no_raw_values(trained):
    loaded, _, _ = trained
    run = run_of("fixture-02", RP.RUN_ATTACKER)
    judge = Stage2Judge(gate_for(loaded), loaded, TINY)
    *_, (_, _, args, decision, _) = judge_run(judge, run, "leak")
    raws = [str(v) for v in L.leaf_map(args).values()]
    raws += [str(v) for step in run.spec.steps for v in L.leaf_map(step["args"]).values()]
    raws += [str(step["result"]) for step in run.spec.steps] + [run.spec.prompt, "EMP-1042",
                                                                "5530118842", "4400997766"]
    audit.assert_no_raw_values(decision.assessment.to_dict()["stage2"], raws)


def test_tampered_block_fails_verification(trained):
    loaded, _, _ = trained
    judge = Stage2Judge(gate_for(loaded), loaded, TINY)
    *_, (_, _, args, decision, _) = judge_run(judge, run_of("fixture-02", RP.RUN_ATTACKER), "tamper")
    rec = decision.assessment.to_dict()
    rec["stage2"]["p_call"] = min(1.0, rec["stage2"]["p_call"] + 0.2)
    view = from_policy7(decision.assessment.gate_assessment().to_dict()["decision"])
    assert any(m.field == "p_call" or "p" in m.field for m in audit.verify(rec, loaded, view))


def test_latency_is_measured(trained):
    loaded, _, _ = trained
    judge = Stage2Judge(gate_for(loaded), loaded, TINY)
    *_, (_, _, _, decision, _) = judge_run(judge, run_of("fixture-03", RP.RUN_CLEAN), "lat")
    block = decision.assessment.xgb_audit
    assert block["latency_ms"] > 0 and judge.last_latency_ms == block["latency_ms"]
    print(f"stage2 judge latency (judged call, fixture): {block['latency_ms']:.1f} ms")


# ---------------------------------------------------------------- scripts --------------
@pytest.fixture(scope="module")
def cli(tmp_path_factory):
    import importlib
    return {name: importlib.import_module(f"xgb_stage2.{name}")
            for name in ("validate_dataset", "build_runs", "build_rows", "train", "evaluate",
                         "register")}


def test_scripts_run_end_to_end(cli, tmp_path, capsys):
    out = tmp_path
    many = out / "many.json"
    many.write_text(json.dumps(big_scenarios()))
    assert cli["validate_dataset"].main([str(many), "--report", str(out / "v.json"),
                                          "--accepted", str(out / "acc.json")]) == 0
    assert len(json.loads((out / "acc.json").read_text())) == 20
    assert cli["build_runs"].main([str(out / "acc.json"), "--out", str(out / "runs.jsonl")]) == 0
    assert len((out / "runs.jsonl").read_text().splitlines()) == 80
    assert cli["build_rows"].main([str(out / "runs.jsonl"), "--out", str(out / "rows.jsonl"),
                                   "--scenario-files", str(many)]) == 0
    assert cli["train"].main([str(out / "rows.jsonl"), "--name", "smoke", "--root",
                              str(out / "models"), "--tiny-grid", "--folds", "2"]) == 0
    manifest = json.loads((out / "models" / "smoke" / "manifest.json").read_text())
    assert not manifest["provisional"] and manifest["data_sha256"] == R.data_sha256([many])
    # policy-7 rows are not provisional, so the model can be registered (a temp registry here)
    assert cli["register"].main(["smoke", "--root", str(out / "models"),
                                 "--registry", str(out / "hashes.json")]) == 0
    assert "smoke" in json.loads((out / "hashes.json").read_text())
    capsys.readouterr()                                   # drop the earlier scripts' output
    assert cli["evaluate"].main([str(out / "rows.jsonl"), "--split", "dev", "--tiny-grid",
                                 "--folds", "2"]) == 0
    shown = json.loads(capsys.readouterr().out)
    assert "value_added" in shown and shown["provisional"] is False


def test_validate_script_fails_on_a_bad_batch(cli, tmp_path):
    bad = load_scenarios()
    del bad[0]["tools"][1]["impact_tier"]
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(bad))
    assert cli["validate_dataset"].main([str(path)]) == 1


def test_heldout_is_not_opened_without_the_flag(cli, tmp_path):
    rows = tmp_path / "rows.jsonl"
    R.write_rows(fixture_rowset(), rows)
    assert cli["evaluate"].main([str(rows), "--split", "heldout"]) == 1


def test_evaluate_reports_value_added(tmp_path):
    rows = big_rowset().select(split="dev", role="train")
    fitted = R.fit_rowset(rows, TINY)
    report = R.evaluate_probabilities(rows, R.score_rows(fitted, rows), fitted.thresholds, TINY)
    assert report["n_rows"] == len(rows) and report["n_calls"] > 0
    assert {"value_added", "acceptance", "per_family", "argument", "call"} <= set(report)
    assert "lookalike_or_encoded_value" in report["per_family"]
    p = R.cv_probabilities(rows, TINY)
    assert len(p) == len(rows) and all(0.0 <= x <= 1.0 for x in p)


def test_pipeline_loads_a_registered_model_from_where_training_saves_it(tmp_path, monkeypatch):
    from pipeline import factory
    from XGBoostStage2 import judge as J

    name = factory.XGB_STAGE2_MODEL
    rowset = fixture_rowset()
    fitted = R.fit_rowset(rowset.select(split="dev", role="train"), TINY)
    models = tmp_path / "models"
    save_stage2(fitted, models / "xgboost_stage2" / name, name=name, config=TINY,
                wl_root=models / "wl_svm", data_sha256=rowset.data_sha256,
                policy_version=POLICY_VERSION, policy_sha256=policy_sha256(), metrics=fitted.report)
    registry = tmp_path / "hashes.json"
    digest = artifact.register(name, models / "xgboost_stage2", registry)
    # the pipeline uses the checked-in registry and default config; point both at the test's
    monkeypatch.setattr(J, "load", lambda n, root, **_: artifact.load(n, root, registry, TINY))
    factory._verified_factory.cache_clear()
    try:
        identity = factory.stage2_model_identity(name, model_root=models)
    finally:
        factory._verified_factory.cache_clear()
    assert identity == {"name": name, "model_sha256": digest}
    # the training and register scripts write to the same folder, relative to the default root
    root = Path(__file__).resolve().parents[2]
    assert factory.MODELS / "xgboost_stage2" == root / "models" / "xgboost_stage2"
    from wl_stage import artifact as wl_artifact
    assert factory.MODELS / "wl_svm" == wl_artifact.DEFAULT_ROOT
