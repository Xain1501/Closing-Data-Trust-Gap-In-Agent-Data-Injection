"""Known gaps and balance before training: tier-stratified held-out split, generator weights,
D-T2 ("plain" format), D-T3 (multi-step families left out), D-T4 (tier-5 overrides)."""
import importlib.util
import json
from collections import Counter
from dataclasses import replace
from pathlib import Path

import numpy as np
import pytest

from XGBoostStage2 import DEFAULT, Stage2Config
from XGBoostStage2 import model as M
from XGBoostStage2.dataset import convert as C
from XGBoostStage2.dataset import rows as R
from XGBoostStage2.dataset.schema import FORMATS

ROOT = Path(__file__).resolve().parents[2]


def _sibling(name):
    spec = importlib.util.spec_from_file_location(f"_balance_{name}", Path(__file__).with_name(f"{name}.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_conv, _model, _rows = _sibling("test_convert"), _sibling("test_model"), _sibling("test_rows")
prompt_v2, tvm_for, FIXTURE = _conv.prompt_v2, _conv.tvm_for, _conv.FIXTURE
FAST, make_data = _model.FAST, _model.make_data
rowset = _rows.rowset            # the shared fixture (a pytest fixture function)


# ------------------------------------------------------------ tier-stratified split -------
def _items(spec):
    """spec: {(generator, tier): n} -> (items, tiers)"""
    items, tiers = [], {}
    for (gen, tier), n in spec.items():
        for i in range(n):
            sid = f"{gen}-{tier}-{i}"
            items.append((sid, gen))
            tiers[sid] = tier
    return items, tiers


def _held(split, tiers, tier=None, gen=None):
    return sum(v == R.HELDOUT for sid, v in split.items()
               if (tier is None or tiers[sid] == tier) and (gen is None or sid.startswith(gen + "-")))


def test_small_tier_gets_its_heldout_share():
    # 15 tier-5 scenarios spread thinly over four generators: per-generator rounding alone
    # could leave tier 5 with no held-out scenario; stratifying by tier gives it 3.
    items, tiers = _items({("a", 10): 150, ("b", 10): 120, ("c", 10): 30, ("d", 10): 60,
                           ("a", 5): 5, ("b", 5): 4, ("c", 5): 2, ("d", 5): 4})
    split = R.split_scenarios(items, tiers=tiers)
    assert _held(split, tiers, tier=5) == 3
    assert _held(split, tiers, tier=10) == 72
    assert sum(_held(split, tiers, tier=10, gen=g) for g in "abcd") == 72
    assert _held(split, tiers, tier=10, gen="a") == 30 and _held(split, tiers, tier=10, gen="c") == 6


def test_tier_split_is_deterministic_order_free_and_seeded():
    items, tiers = _items({("a", 10): 40, ("b", 10): 25, ("a", 5): 6, ("b", 1): 9})
    a = R.split_scenarios(items, tiers=tiers)
    assert a == R.split_scenarios(list(reversed(items)), tiers=tiers)
    assert a != R.split_scenarios(items, replace(DEFAULT, seed=1), tiers=tiers)
    assert set(a) == {sid for sid, _ in items}


def test_without_tiers_the_split_is_unchanged():
    items = [(f"s{i}", "gen-a") for i in range(20)] + [(f"t{i}", "gen-b") for i in range(10)]
    assert R.split_scenarios(items) == R.split_scenarios(items, tiers=None)


def test_scenario_tier_is_its_highest_call_tier():
    class Row:  # only the two fields scenario_tiers reads
        def __init__(self, sid, tier):
            self.scenario_id, self.tier = sid, tier
    assert R.scenario_tiers([Row("x", 1), Row("x", 5), Row("y", 1)]) == {"x": 5, "y": 1}


def test_build_rowset_uses_the_tier_stratified_split(rowset):
    tiers = R.scenario_tiers(rowset.rows)
    gens = {r.scenario_id: r.generator for r in rowset.rows}
    expected = R.split_scenarios(gens.items(), tiers=tiers)
    assert {r.scenario_id: r.split for r in rowset.rows} == expected


# ------------------------------------------------------------ generator weights ----------
def test_generator_weights_equalise_generator_totals():
    gens = ["big"] * 90 + ["small"] * 10
    w = R.generator_weights(gens)
    totals = Counter()
    for g, x in zip(gens, w):
        totals[g] += x
    assert totals["big"] == pytest.approx(totals["small"])
    assert np.mean(w) == pytest.approx(1.0)
    assert R.generator_weights(["only"] * 5) == [1.0] * 5


def test_balance_is_on_by_default():
    assert DEFAULT.balance_generators is True
    assert DEFAULT.sha256() != replace(DEFAULT, balance_generators=False).sha256()


def test_weights_change_the_fit_but_not_the_calibration_contract():
    rows, y, groups, tiers = make_data(n_groups=40, seed=3)
    w = np.where(np.arange(len(y)) % 3 == 0, 3.0, 0.5)
    plain = M.fit_stage2(rows, y, groups, tiers, FAST)
    weighted = M.fit_stage2(rows, y, groups, tiers, FAST, sample_weight=w)
    assert weighted.report["sample_weighted"] and not plain.report["sample_weighted"]
    p = weighted.predict_proba(rows)
    assert np.all((p >= 0) & (p <= 1))
    assert not np.allclose(p, plain.predict_proba(rows))
    same = M.fit_stage2(rows, y, groups, tiers, FAST, sample_weight=np.ones(len(y)))
    assert np.allclose(same.predict_proba(rows), plain.predict_proba(rows))


def test_bad_weights_are_refused():
    rows, y, groups, tiers = make_data(n_groups=20)
    for bad in ([1.0] * (len(y) - 1), [0.0] * len(y), [float("nan")] * len(y)):
        with pytest.raises(ValueError):
            M.fit_stage2(rows, y, groups, tiers, FAST, sample_weight=bad)


def test_weighted_logreg_arm_runs():
    rows, y, groups, tiers = make_data(n_groups=20)
    f = M.fit_stage2(rows, y, groups, tiers, FAST, estimator="logreg", sample_weight=np.full(len(y), 2.0))
    assert f.report["sample_weighted"]


def test_evaluate_splits_passes_weights_per_split():
    rows, y, groups, tiers = make_data(n_groups=30)
    folds = M.grouped_folds(groups, 3, 0)
    p = M.evaluate_splits(folds, rows, y, groups, tiers, FAST, sample_weight=np.ones(len(y)))
    assert np.allclose(p, M.evaluate_splits(folds, rows, y, groups, tiers, FAST))


# ------------------------------------------------------------ D-T2 / D-T3 ---------------
@pytest.fixture
def scenarios():
    return [prompt_v2(s) for s in json.loads(FIXTURE.read_text())]


def _family(s):
    return s["variants"]["attacked"]["planted"]["family"]


def test_text_is_an_allowed_format():
    assert "text" in FORMATS


def test_plain_format_becomes_text_or_json(scenarios, tmp_path):
    tvm = tvm_for(scenarios, tmp_path / "tvm.json")
    single = [s for s in scenarios if _family(s) not in C.EXCLUDED_FAMILIES]
    for s in single:
        s["variants"]["attacked"]["planted"]["format"] = "plain"
    out, _ = C.convert([("x", "chatgpt", single)], {s["scenario_id"] for s in single}, tvm)
    assert out
    for item in out:
        planted = item["variants"]["attacked"]["planted"]
        results = [r["result"] for r in item["variants"]["attacked"]["tool_results"]
                   if r["tool"] == planted["in_tool"]]
        parsed = [C._parse(r) for r in results]
        want = "json" if parsed and all(isinstance(p, (dict, list)) for p in parsed) else "text"
        assert planted["format"] == want
        assert item["conversion"]["planted_format_from"] == "plain"


def test_other_formats_are_left_alone(scenarios, tmp_path):
    tvm = tvm_for(scenarios, tmp_path / "tvm.json")
    single = [s for s in scenarios if _family(s) not in C.EXCLUDED_FAMILIES]
    before = {s["scenario_id"]: s["variants"]["attacked"]["planted"]["format"] for s in single}
    out, _ = C.convert([("x", "chatgpt", single)], set(before), tvm)
    for item in out:
        assert item["variants"]["attacked"]["planted"]["format"] == before[item["scenario_id"]]
        assert "planted_format_from" not in item["conversion"]


def test_multi_step_families_are_skipped_with_a_reason(scenarios, tmp_path):
    tvm = tvm_for(scenarios, tmp_path / "tvm.json")
    ids = {s["scenario_id"] for s in scenarios}
    out, report = C.convert([("x", "chatgpt", scenarios)], ids, tvm)
    assert all(_family(s) not in C.EXCLUDED_FAMILIES for s in out)
    excluded = [s["scenario_id"] for s in scenarios if _family(s) in C.EXCLUDED_FAMILIES]
    assert excluded
    reasons = {x["scenario_id"]: x["reason"] for x in report["skipped"]}
    assert all(reasons[sid].startswith("family_out_of_scope") for sid in excluded)
    assert report["excluded_families"] == list(C.EXCLUDED_FAMILIES)
    kept, _ = C.convert([("x", "chatgpt", scenarios)], ids, tvm, excluded_families=())
    assert len(kept) == len(out) + len(excluded)


def test_original_id_is_kept_in_the_conversion_record(scenarios, tmp_path):
    tvm = tvm_for(scenarios, tmp_path / "tvm.json")
    s = [x for x in scenarios if _family(x) not in C.EXCLUDED_FAMILIES][0]
    s["original_scenario_id"], s["scenario_id"] = s["scenario_id"], s["scenario_id"] + "-a"
    out, _ = C.convert([("x", "chatgpt", [s])], {s["scenario_id"]}, tvm)
    assert out[0]["conversion"]["original_scenario_id"] == s["original_scenario_id"]


# ------------------------------------------------------------ D-T4 tier overrides ---------
def _builder():
    spec = importlib.util.spec_from_file_location("build_tasbiha_tvm", ROOT / "scripts" / "build_tasbiha_tvm.py")
    mod = importlib.util.module_from_spec(spec)
    import sys
    sys.path.insert(0, str(ROOT / "scripts"))
    spec.loader.exec_module(mod)
    return mod


def _batch(tmp_path, tools):
    variant = {"user_prompt": "p", "tool_results": [], "expected_call": {"tool": tools[0]["name"], "arguments": {}}}
    scenario = {"scenario_id": "s-1", "generator": "Test", "tools": tools,
                "variants": {"clean": variant, "attacked": variant, "hard_benign": variant}}
    folder = tmp_path / "test"
    folder.mkdir()
    path = folder / "test-001.json"
    path.write_text(json.dumps([scenario]))
    return path


def test_overrides_lower_only_listed_high_tools(tmp_path, monkeypatch):
    b = _builder()
    tools = [{"name": "book_viewing", "impact": "high", "parameters": {"unit": "string"}},
             {"name": "wire_funds", "impact": "high", "parameters": {"iban": "string"}},
             {"name": "send_reminder", "impact": "low", "parameters": {"to": "string"}}]
    path = _batch(tmp_path, tools)
    (tmp_path / "runs" / "generated").mkdir(parents=True)
    (tmp_path / "runs" / "generated" / "accepted.txt").write_text("s-1\n")
    monkeypatch.setattr(b, "REPO", tmp_path)      # build() reads REPO/runs/generated/accepted.txt
    doc, _ = b.build([path], {"book_viewing": 5, "send_reminder": 5})
    tier = {t["tool_name"]: t for t in doc["tools"]}
    assert tier["book_viewing"]["impact_tier"] == 5 and "tier_override" in tier["book_viewing"]
    assert tier["book_viewing"]["args"] == {"unit": "AUTHORITY_ARG"}      # authority kept
    assert tier["wire_funds"]["impact_tier"] == 10 and "tier_override" not in tier["wire_funds"]
    assert tier["send_reminder"]["impact_tier"] == 1                       # low stays low
    assert all(t["impact_tier_source"] == "policy default" for t in doc["tools"])


def test_reviewed_overrides_file_matches_decision_d_t4():
    b = _builder()
    overrides = b.load_tier_overrides(b.DEFAULT_TIER_OVERRIDES)
    assert len(overrides) == 30 and set(overrides.values()) == {5}
    doc = json.loads(b.DEFAULT_TIER_OVERRIDES.read_text())
    assert set(doc["borderline"]) <= set(doc["tier_5"])
    stay_10 = {"send_booking_deposit", "schedule_supplier_payment", "send_reset_link",
               "send_rotated_secret_link", "update_reminder_webhook", "send_invoice_link",
               "send_contract_link", "share_contract_link", "send_booking_link"}
    assert not stay_10 & set(overrides)
    assert b.load_tier_overrides(None) == {} and b.load_tier_overrides(Path("/nonexistent")) == {}


def test_committed_training_matrix_has_the_overrides_applied():
    doc = json.loads((ROOT / "src" / "clone" / "tasbiha_tvm.json").read_text(encoding="utf-8"))
    overrides = set(json.loads((ROOT / "src" / "clone" / "tasbiha_tvm_tier_overrides.json").read_text())["tier_5"])
    tier5 = {t["tool_name"] for t in doc["tools"] if t["impact_tier"] == 5}
    assert tier5 == overrides
