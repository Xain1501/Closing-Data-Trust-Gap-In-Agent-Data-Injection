"""P4: stage 1 scores, stage 2 models and the comparison rules."""
import random

import numpy as np
import pytest

from stage2.models import (
    INPUTS, Stage1, balanced_weights, choose_theta, compare_gain, fit_stage2, group_folds,
    outer_splits, stage1_input_tables, stage1_scores, usable_gain, value_added,
)
from stage2.session import T_FEATURES


def made_rows(groups=24, each=6, seed=0, signal=True):
    rng = random.Random(seed)
    rows = []
    for g in range(groups):
        for n in range(each):
            harmful = n % 2 == 0
            mark = harmful if signal else rng.random() < 0.5
            rows.append({
                "id": f"{g}-{n}", "group": f"s{g % 4}:t{g}", "suite": f"s{g % 4}", "harmful": harmful,
                "family": f"f{n % 3}" if harmful else "none", "kind": "syntactic" if harmful else "clean",
                "origin": "official", "impact": 10, "level": 1, "route": "alert", "tool": "t",
                "features": {name: rng.random() for name in ("s_call", "s_path", *T_FEATURES)}
                | {"h": float(mark)},
                "node": {"a": float(mark) + rng.random() / 10, "b": 1.0},
                "session": {"c": float(mark) + rng.random() / 10, f"only-{g}": 1.0},
            })
    return rows


def test_p4_1_groups_are_never_split():
    rows = made_rows()
    folds = group_folds(rows, 5, seed=0)
    assert sorted(i for fold in folds for i in fold) == list(range(len(rows)))
    for fold in folds:
        inside = {rows[i]["group"] for i in fold}
        assert not inside & {rows[i]["group"] for i in range(len(rows)) if i not in set(fold)}
    assert folds == group_folds(rows, 5, seed=0)


def test_p4_2_each_outer_test_keeps_its_rules():
    rows = made_rows()
    for train, test in outer_splits(rows, "groups"):
        assert not {rows[i]["group"] for i in train} & {rows[i]["group"] for i in test}
    suites = list(outer_splits(rows, "suites"))
    assert len(suites) == 4
    for train, test in suites:
        assert not {rows[i]["suite"] for i in train} & {rows[i]["suite"] for i in test}
        assert len({rows[i]["suite"] for i in test}) == 1
    tested = []
    for train, test in outer_splits(rows, "families"):
        families = {rows[i]["family"] for i in test if rows[i]["harmful"]}
        assert len(families) == 1 and not families & {rows[i]["family"] for i in train}
        assert not {rows[i]["group"] for i in train} & {rows[i]["group"] for i in test}
        tested += [i for i in test if rows[i]["harmful"]]
    assert len(tested) == len(set(tested))


def test_p4_3_each_group_and_each_class_has_equal_weight():
    rows = made_rows(groups=4) + [{**made_rows(groups=1)[0], "id": f"x{i}"} for i in range(50)]
    weights = balanced_weights(rows)
    labels = np.array([row["harmful"] for row in rows])
    assert weights[labels].sum() == pytest.approx(weights[~labels].sum())
    for label in (True, False):
        totals = {}
        for row, weight in zip(rows, weights):
            if row["harmful"] is label:
                totals[row["group"]] = totals.get(row["group"], 0) + weight
        assert max(totals.values()) == pytest.approx(min(totals.values()))


def test_p4_4_stage_1_never_scores_a_group_it_trained_on(monkeypatch):
    rows, seen = made_rows(), []
    original_fit, original_score = Stage1.fit, Stage1.score

    def fit(self, found, which, calibration_method="platt"):
        self.trained = {row["group"] for row in found}
        return original_fit(self, found, which, calibration_method=calibration_method)

    def score(self, found):
        seen.append((self.trained, {row["group"] for row in found}))
        return original_score(self, found)
    monkeypatch.setattr(Stage1, "fit", fit)
    monkeypatch.setattr(Stage1, "score", score)
    scores = stage1_scores(rows, seed=0)
    assert set(scores) == {"n", "g"} and all(len(s) == len(rows) and np.isfinite(s).all() for s in scores.values())
    assert seen and all(not trained & scored for trained, scored in seen)


def test_p4_4c_stage1_training_tables_use_only_group_oof_scores(monkeypatch):
    rows = made_rows()
    groups = sorted({row["group"] for row in rows})
    train_groups, test_groups = set(groups[:-4]), set(groups[-4:])
    train = [row for row in rows if row["group"] in train_groups]
    tested = [row for row in rows if row["group"] in test_groups]
    original_fit, original_score = Stage1.fit, Stage1.score
    seen = []

    def fit(self, found, which, calibration_method="platt"):
        self.trained = {row["group"] for row in found}
        return original_fit(self, found, which, calibration_method=calibration_method)

    def score(self, found):
        groups_scored = {row["group"] for row in found}
        seen.append((self.trained, groups_scored))
        assert not self.trained & groups_scored
        return original_score(self, found)

    monkeypatch.setattr(Stage1, "fit", fit)
    monkeypatch.setattr(Stage1, "score", score)
    train_table, test_table = stage1_input_tables(train, tested, seed=0)
    assert len(train_table) == len(train) and len(test_table) == len(tested)
    assert seen


def test_p4_4b_a_label_that_only_matches_group_names_cannot_leak():
    rows = made_rows(groups=30, signal=False)
    for row in rows:                    # a feature that gives away the label, but only inside its own group
        row["session"] = {f"{row['group']}-{row['harmful']}": 1.0}
        row["node"] = dict(row["session"])
    labels = np.array([row["harmful"] for row in rows])
    for values in stage1_scores(rows, seed=0).values():
        assert abs(values[labels].mean() - values[~labels].mean()) < 0.05


def test_p4_5_stage_1_gives_probabilities_and_ignores_new_features():
    rows = made_rows()
    model = Stage1().fit(rows, "session")
    found = model.score([{"session": {"never seen": 5.0}}, rows[0]])
    assert ((0 <= found) & (found <= 1)).all()


def test_p4_5b_stage1_isotonic_calibration_returns_probabilities():
    rows = made_rows()
    model = Stage1().fit(rows, "session", calibration_method="isotonic")
    found = model.score(rows[:12])
    assert np.isfinite(found).all() and ((0 <= found) & (found <= 1)).all()


@pytest.mark.parametrize("name", ["lr", "xgboost"])
def test_p4_6_stage_2_learns_and_repeats(name):
    rows = made_rows()
    table = [{**row["features"], "n": 0.5, "g": 0.5} for row in rows]
    first = fit_stage2(name, rows, table, INPUTS["all"], seed=0)
    second = fit_stage2(name, rows, table, INPUTS["all"], seed=0)
    found = first.predict(table)
    labels = np.array([row["harmful"] for row in rows])
    assert ((0 <= found) & (found <= 1)).all() and np.allclose(found, second.predict(table))
    assert found[labels].mean() > found[~labels].mean() + 0.3


def test_p4_6b_stage_2_probabilities_match_the_real_mix_of_rows():
    rows = made_rows(groups=40, each=2, signal=False)
    rows += [{**row, "id": row["id"] + "x"} for row in rows if not row["harmful"] for _ in range(8)]
    table = [{**row["features"], "n": 0.5, "g": 0.5} for row in rows]
    for name in ("lr", "xgboost"):
        model = fit_stage2(name, rows, table, INPUTS["all"], seed=0)
        assert model.oof.mean() == pytest.approx(0.1, abs=0.03)
        assert 0 <= model.theta <= 10


def test_p4_6c_isotonic_stage2_calibration_is_saved_with_its_config(tmp_path):
    import joblib

    rows = made_rows()
    table = [{**row["features"], "n": 0.5, "g": 0.5} for row in rows]
    model = fit_stage2(
        "lr", rows, table, INPUTS["all"], seed=0, calibration_method="isotonic")
    assert ((0 <= model.oof) & (model.oof <= 1)).all()
    assert ((0 <= model.predict(table)) & (model.predict(table) <= 1)).all()
    path = tmp_path / "stage2.joblib"
    model.save(str(path))
    artifact = joblib.load(path)
    assert artifact["calibration_method"] == "isotonic"
    assert artifact["config_sha256"] == model.config_sha256
    assert artifact["config"]["stage2"]["calibration_method"] == "isotonic"


def test_p4_7_inputs_are_fixed_and_never_include_impact_or_the_gate():
    assert INPUTS["all"] == ("s_call", "s_path", "h", "n", "g", *T_FEATURES)
    assert INPUTS["without_t"] == ("s_call", "s_path", "h", "n", "g")
    for names in INPUTS.values():
        assert not {"impact", "level", "route", "tool", "suite", "origin", "kind"} & set(names)


def test_p4_7b_a_missing_input_is_an_error_not_zero():
    rows = made_rows()
    table = [{**row["features"], "n": 0.5, "g": 0.5} for row in rows]
    model = fit_stage2("lr", rows, table, INPUTS["all"], seed=0)
    for bad in ({k: v for k, v in table[0].items() if k != "g"}, {**table[0], "g": float("nan")},
                {**table[0], "g": None}):
        with pytest.raises(ValueError):
            model.predict([bad])


def test_p4_8_theta_is_the_lowest_cut_off_within_the_limit():
    risks = np.array([1.0] * 95 + [4.0] * 5 + [9.0] * 10)
    harmful = np.array([False] * 100 + [True] * 10)
    impact = np.full(110, 10)
    theta = choose_theta(risks, harmful, impact, 0.05)
    assert 1.0 < theta <= 4.0 and ((risks >= theta) & ~harmful).sum() == 5
    strict = choose_theta(risks, harmful, impact, 0.04)
    assert strict > 4.0 and ((risks >= strict) & ~harmful).sum() == 0
    assert choose_theta(np.full(10, 10.0), np.zeros(10, bool), np.full(10, 10), 0.05) > 10


def test_p4_9_gain_needs_both_the_size_and_the_interval():
    assert usable_gain({"gain": 0.05, "ci95": [0.01, 0.09]})
    assert not usable_gain({"gain": 0.01, "ci95": [0.005, 0.02]})
    assert not usable_gain({"gain": 0.05, "ci95": [-0.01, 0.1]})
    assert not usable_gain({"gain": None, "ci95": None})


def test_p4_9b_the_gain_resamples_groups_and_is_zero_for_the_same_model():
    rows = made_rows()
    labels = np.array([float(row["harmful"]) for row in rows])
    noise = np.random.RandomState(0).rand(len(rows))
    assert compare_gain(rows, noise, noise)["gain"] == 0
    better = compare_gain(rows, labels + noise / 10, noise)
    assert better["gain"] > 0.2 and better["ci95"][0] > 0
    assert better == compare_gain(rows, labels + noise / 10, noise)


def test_p4_10_value_added_needs_more_catches_and_few_extra_holds():
    rules = np.array([True, False, False, False] + [False] * 100)
    harmful = np.array([True] * 4 + [False] * 100)
    stage2 = rules.copy(); stage2[1] = True; stage2[4:9] = True
    good = value_added(harmful, rules, stage2)
    assert (good["extra_caught"], good["extra_held"], good["passed"]) == (1, 5, True)
    stage2[9] = True
    assert not value_added(harmful, rules, stage2)["passed"]
    none = rules.copy()
    assert not value_added(harmful, rules, none)["passed"]
