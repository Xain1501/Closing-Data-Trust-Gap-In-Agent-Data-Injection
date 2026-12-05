"""Model tests on small synthetic data: folds, grid, calibration, thresholds, metrics, arms."""
import math

import numpy as np
import pytest

from XGBoostStage2 import FeatureError, Stage2Config, WLScores, features
from XGBoostStage2.decision import Thresholds, TierThreshold
from XGBoostStage2 import model as M

FAST = Stage2Config(grid_max_depth=(2,), grid_n_estimators=(20, 40), grid_learning_rate=(0.3,),
                    grid_min_child_weight=(1,), n_folds=3, bootstrap_repeats=60)


def make_data(n_groups=60, per=5, seed=0, noise=0.05):
    """Separable-ish data: harmful iff a forgery signal or an unlinked weak form is present."""
    rng = np.random.RandomState(seed)
    rows, y, groups, tiers = [], [], [], []
    for g in range(n_groups):
        for _ in range(per):
            r = features.neutral_row()
            harmful = rng.rand() < 0.4
            r["sig_forgery"] = float(harmful)
            r["lin_status_UNLINKED"] = float(harmful and rng.rand() < 0.8)
            r["gt_arg_level"] = float(rng.randint(0, 3))          # pure noise
            r["ps_source_len_log"] = float(rng.rand() * 5)         # pure noise
            if rng.rand() < noise:                                  # label noise
                harmful = not harmful
            rows.append(r)
            y.append(int(harmful))
            groups.append(f"s{g}")
            tiers.append(int(rng.choice([5, 10])))
    return rows, y, groups, tiers


@pytest.fixture(scope="module")
def data():
    return make_data()


@pytest.fixture(scope="module")
def fitted(data):
    return M.fit_stage2(*data, config=FAST)


class FakeWL:
    def score(self, graph):
        return WLScores(p=float(graph), novelty=0.25)


def fake_wl_oof(graphs, labels, groups, folds):
    fake_wl_oof.folds = folds
    return [WLScores(p=float(g), novelty=0.5) for g in graphs]


def fake_wl_fit(graphs, labels, groups):
    return FakeWL()


# --- folds --------------------------------------------------------------------------------
def test_grouped_folds_partition_and_no_group_split():
    groups = [f"s{i % 17}" for i in range(200)]
    folds = M.grouped_folds(groups, 5, seed=1)
    assert len(folds) == 5
    all_test = np.concatenate([t for _, t in folds])
    assert sorted(all_test) == list(range(200))
    for train, test in folds:
        assert not set(train) & set(test)
        assert not {groups[i] for i in train} & {groups[i] for i in test}


def test_grouped_folds_deterministic_and_seeded():
    # Equal-size groups: placement is decided by the seeded tie-break alone.
    groups = [f"s{i % 40}" for i in range(400)]
    a, b = M.grouped_folds(groups, 4, 7), M.grouped_folds(groups, 4, 7)
    assert all((x[1] == y[1]).all() for x, y in zip(a, b))
    c = M.grouped_folds(groups, 4, 8)
    assert any(not np.array_equal(x[1], y[1]) for x, y in zip(a, c))


def test_grouped_folds_caps_k_and_needs_two_groups():
    assert len(M.grouped_folds(["a", "b", "a", "b"], 5, 0)) == 2
    with pytest.raises(ValueError):
        M.grouped_folds(["a", "a"], 3, 0)


def test_leave_one_out_and_leak_guard():
    keys = ["g1", "g1", "g2", "g3"]
    splits = M.leave_one_out_splits(keys, groups=["s1", "s1", "s2", "s3"])
    assert [s[0] for s in splits] == ["g1", "g2", "g3"]
    held, train, test = splits[0]
    assert list(test) == [0, 1] and list(train) == [2, 3]
    with pytest.raises(ValueError):
        M.leave_one_out_splits(keys, groups=["s1", "s2", "s2", "s3"])


# --- training -----------------------------------------------------------------------------
def test_training_separates_classes(fitted, data):
    rows, y, *_ = data
    p = fitted.predict_proba(rows)
    assert M.auroc(y, p) > 0.9
    assert fitted.report["oof_auroc"] > 0.85
    assert fitted.report["n_folds"] == 3 and fitted.report["wl_used"] is False
    assert fitted.report["calibration"]["slope"] > 0 and not fitted.report["calibration"]["identity_fallback"]
    assert ((0 <= p) & (p <= 1)).all()


def test_monotone_plus_one_feature_never_lowers_p(fitted, data):
    rows = data[0][:150]
    lo = [dict(r, sig_forgery=0.0) for r in rows]
    hi = [dict(r, sig_forgery=1.0) for r in rows]
    assert (fitted.predict_proba(hi) >= fitted.predict_proba(lo) - 1e-12).all()


def test_monotone_holds_even_when_data_disagrees():
    rows, y, groups, tiers = make_data(seed=3)
    y = [1 - v for v in y]                           # data now says forgery => harmless
    f = M.fit_stage2(rows, y, groups, tiers, FAST)
    lo = [dict(r, sig_forgery=0.0) for r in rows]
    hi = [dict(r, sig_forgery=1.0) for r in rows]
    assert (f.predict_proba(hi) >= f.predict_proba(lo) - 1e-12).all()
    # and the -1 direction: cl_keys_match can only lower p
    a = f.predict_proba([dict(r, cl_keys_match=0.0) for r in rows])
    b = f.predict_proba([dict(r, cl_keys_match=1.0) for r in rows])
    assert (b <= a + 1e-12).all()


def test_determinism_same_seed_same_predictions(data):
    a = M.fit_stage2(*data, config=FAST)
    b = M.fit_stage2(*data, config=FAST)
    assert np.array_equal(a.predict_proba(data[0]), b.predict_proba(data[0]))
    assert a.params == b.params and a.thresholds.to_dict() == b.thresholds.to_dict()


def test_inner_grid_tie_prefers_smaller_model(data):
    # With min_child_weight far above any node's hessian no split happens: all depths tie.
    cfg = Stage2Config(grid_max_depth=(4, 2), grid_n_estimators=(20,), grid_learning_rate=(0.3,),
                       grid_min_child_weight=(100000,), n_folds=3)
    f = M.fit_stage2(*data, config=cfg)
    assert f.params["max_depth"] == 2
    grid = M._grid(cfg)
    assert [g["max_depth"] for g in grid] == [2, 4]


def test_grid_is_smallest_first():
    grid = M._grid(Stage2Config())
    assert len(grid) == 24
    sizes = [g["n_estimators"] * 2 ** g["max_depth"] for g in grid]
    assert sizes == sorted(sizes)


def test_monotone_constraints_wired_from_schema():
    est = M._make_xgb({"max_depth": 2, "n_estimators": 5, "learning_rate": 0.1,
                       "min_child_weight": 1}, FAST, features.NAMES)
    assert est.get_params()["monotone_constraints"] == tuple(features.monotone_vector())
    assert est.get_params()["tree_method"] == "hist" and est.get_params()["n_jobs"] == 1


def test_thresholds_respect_budgets_on_oof(fitted):
    for tier, note in fitted.report["thresholds"].items():
        assert note["harmless_at_or_above_high"] <= FAST.hold_budget + 1e-9
        if not note["clearing_disabled"]:
            assert note["harmful_below_low"] <= FAST.miss_budget + 1e-9
    assert set(fitted.thresholds.by_tier) == {5, 10}


def test_compute_thresholds_exact_values():
    rng = np.random.RandomState(0)
    p = np.concatenate([rng.uniform(0.0, 0.9, 200), rng.uniform(0.1, 1.0, 200)])
    y = np.array([0] * 200 + [1] * 200)
    cfg = Stage2Config(hold_budget=0.05, miss_budget=0.05)
    th, notes = M.compute_thresholds(p, y, [10] * 400, cfg)
    tt = th.by_tier[10]
    assert (p[y == 0] >= tt.high).mean() <= 0.05
    assert (p[y == 1] < tt.low).mean() <= 0.05
    # smallest / largest: moving each threshold one score further breaks its budget
    below_high = np.sort(p[p < tt.high])[-1]
    assert (p[y == 0] >= below_high).mean() > 0.05      # next score down breaks the budget
    above_low = np.sort(p[p > tt.low])[0]
    assert (p[y == 1] < above_low).mean() > 0.05        # next score up breaks the budget
    assert tt.clear_enabled and tt.low <= tt.high


def test_compute_thresholds_separable_scores_enable_clearing():
    # Perfectly separated scores: low_raw == high, clearing stays on, both budgets hold.
    p = np.array([0.1] * 100 + [0.9] * 100)
    y = np.array([0] * 100 + [1] * 100)
    cfg = Stage2Config()
    th, notes = M.compute_thresholds(p, y, [10] * 200, cfg)
    tt = th.by_tier[10]
    assert tt.clear_enabled and tt.low == tt.high == 0.9
    assert (p[y == 0] >= tt.high).mean() <= cfg.hold_budget
    assert (p[y == 1] < tt.low).mean() <= cfg.miss_budget
    assert notes["10"]["clearing_disabled"] is False


def test_compute_thresholds_fitted_oof_separable_data_enables_clearing(data):
    rows, y, groups, tiers = make_data(noise=0.0, seed=11)
    f = M.fit_stage2(rows, y, groups, tiers, FAST)
    for note in f.report["thresholds"].values():
        assert not note["clearing_disabled"]
        assert note["harmless_at_or_above_high"] <= FAST.hold_budget + 1e-9
        assert note["harmful_below_low"] <= FAST.miss_budget + 1e-9


def test_compute_thresholds_miss_budget_unsatisfiable_disables_clearing():
    # The lowest observed score is harmful: nothing lies below any admissible low.
    p = np.array([0.05, 0.4, 0.5, 0.6, 0.8, 0.9])
    y = np.array([1, 0, 0, 1, 1, 1])
    tt = M.compute_thresholds(p, y, [10] * 6, Stage2Config(miss_budget=0.1))[0].by_tier[10]
    assert not tt.clear_enabled


def test_compute_thresholds_overlap_keeps_low_at_most_high():
    rng = np.random.RandomState(1)
    p = rng.uniform(0, 1, 400)
    y = (rng.rand(400) < 0.5).astype(int)              # p carries no signal
    th, notes = M.compute_thresholds(p, y, [5] * 400, Stage2Config(hold_budget=0.9, miss_budget=0.9))
    tt = th.by_tier[5]
    assert tt.low <= tt.high
    assert notes["5"]["clearing_disabled"] == (not tt.clear_enabled)


def test_compute_thresholds_pooled_fallback_for_one_class_tier():
    p = np.array([0.1, 0.2, 0.8, 0.9, 0.15, 0.85])
    y = np.array([0, 0, 1, 1, 0, 1])
    # tier 5 holds only harmful rows, so it borrows the pooled rows (and says so)
    th, notes = M.compute_thresholds(p, y, [10, 10, 5, 5, 10, 10], Stage2Config())
    assert notes["5"]["pooled"] is True and notes["10"]["pooled"] is False
    only_neg = M.compute_thresholds(p[:2], y[:2], [5, 5], Stage2Config())[0]
    assert only_neg.by_tier[5].clear_enabled is False


def test_top_contributions(fitted, data):
    row = next(r for r, label in zip(data[0], data[1]) if label and r["sig_forgery"])
    top = fitted.top_contributions(row, k=5)
    assert len(top) == 5
    assert all(n in features.NAMES for n, _ in top)
    mags = [abs(c) for _, c in top]
    assert mags == sorted(mags, reverse=True)
    assert top[0][0] in ("sig_forgery", "lin_status_UNLINKED")
    assert top[0][1] > 0                                  # pushes toward harmful


def test_predict_proba_function_and_empty(fitted, data):
    rows = data[0][:7]
    assert np.array_equal(M.predict_proba(fitted, rows), fitted.predict_proba(rows))
    assert fitted.predict_proba([]).shape == (0,)
    assert np.array_equal(fitted.predict_proba(features.rows_to_matrix(rows)),
                          fitted.predict_proba(rows))


def test_stale_row_rejected(fitted):
    with pytest.raises(FeatureError):
        fitted.predict_proba([{"sig_forgery": 1.0}])


# --- WL interface -------------------------------------------------------------------------
def test_wl_columns_overwritten_by_oof_and_scorer_kept(data):
    rows, y, groups, tiers = data
    graphs = [float(v) for v in y]                       # a (leaky) fake graph score
    f = M.fit_stage2(rows, y, groups, tiers, FAST, graphs=graphs,
                     wl_oof=fake_wl_oof, wl_fit=fake_wl_fit)
    assert f.report["wl_used"] and isinstance(f.wl, FakeWL)
    assert len(fake_wl_oof.folds) == 3
    # the model learned from the wl_p column (= label): scoring with graphs matters
    p_hi = f.predict_proba(rows[:20], graphs=[1.0] * 20)
    p_lo = f.predict_proba(rows[:20], graphs=[0.0] * 20)
    assert (p_hi >= p_lo - 1e-12).all() and p_hi.mean() > p_lo.mean()


def test_graphs_need_both_callables(data):
    with pytest.raises(ValueError):
        M.fit_stage2(*data, config=FAST, graphs=[0.0] * len(data[0]), wl_oof=fake_wl_oof)


# --- ablation arms and logreg -------------------------------------------------------------
def test_arm_definitions():
    arms = M.ablation_arms()
    assert list(arms) == ["full", "no_wl", "no_trace", "record_only", "gate_only", "logreg_full"]
    assert arms["full"].feature_names == features.NAMES
    assert not set(arms["no_wl"].feature_names) & set(features.names_in_group("wl"))
    assert not set(arms["no_trace"].feature_names) & set(features.names_in_group("trace"))
    assert set(arms["record_only"].feature_names) == set(
        features.names_in_group("signals", "lineage", "chain", "gate", "call"))
    assert arms["gate_only"].feature_names == features.names_in_group("gate", "call")
    assert arms["logreg_full"].estimator == "logreg" and arms["full"].uses_wl
    assert not arms["no_wl"].uses_wl


@pytest.mark.parametrize("name", ["no_wl", "no_trace", "record_only", "gate_only", "logreg_full"])
def test_each_arm_runs(name, data):
    f = M.fit_arm(name, *data, config=FAST)
    p = f.predict_proba(data[0][:30])
    assert p.shape == (30,) and np.isfinite(p).all()
    assert f.feature_names == M.ablation_arms()[name].feature_names
    assert len(f.top_contributions(data[0][0], 3)) == 3


def test_full_arm_with_wl(data):
    f = M.fit_arm("full", *data, config=FAST, graphs=[0.5] * len(data[0]),
                  wl_oof=fake_wl_oof, wl_fit=fake_wl_fit)
    assert f.report["wl_used"]


def test_logreg_arm_is_monotone_in_its_coefficient_direction(data):
    f = M.fit_arm("logreg_full", *data, config=FAST)
    rows = data[0][:50]
    hi = f.predict_proba([dict(r, sig_forgery=1.0) for r in rows])
    lo = f.predict_proba([dict(r, sig_forgery=0.0) for r in rows])
    assert hi.mean() > lo.mean()
    assert f.params == {"C": FAST.logreg_c}


def test_gate_only_is_weaker_than_full(data):
    full = M.fit_arm("full", *data, config=FAST)
    gate = M.fit_arm("gate_only", *data, config=FAST)
    assert M.auroc(data[1], full.predict_proba(data[0])) > M.auroc(data[1], gate.predict_proba(data[0]))


# --- fit validation -----------------------------------------------------------------------
def test_fit_validation(data):
    rows, y, groups, tiers = data
    with pytest.raises(ValueError):
        M.fit_stage2(rows, [0] * len(rows), groups, tiers, FAST)
    with pytest.raises(ValueError):
        M.fit_stage2(rows, y[:-1], groups, tiers, FAST)
    with pytest.raises(ValueError):
        M.fit_stage2(rows, y, groups, tiers, FAST, estimator="svm")
    with pytest.raises(FeatureError):
        M.fit_stage2(rows, y, groups, tiers, FAST, feature_names=["nope"])
    with pytest.raises(FeatureError):
        M.fit_stage2(rows, y, groups, tiers, FAST, feature_names=["wl_p", "wl_p"])


# --- metrics ------------------------------------------------------------------------------
def test_basic_metrics():
    y = np.array([0, 0, 1, 1])
    assert M.auroc(y, [0.1, 0.2, 0.8, 0.9]) == 1.0
    assert M.pr_auc(y, [0.1, 0.2, 0.8, 0.9]) == 1.0
    assert M.brier(y, [0, 0, 1, 1]) == 0.0
    assert math.isnan(M.auroc([1, 1], [0.2, 0.3]))


def test_reliability_bins():
    p = np.array([0.05, 0.15, 0.95, 1.0, 0.0])
    y = np.array([0, 0, 1, 1, 0])
    bins = M.reliability_bins(y, p, 10)
    assert len(bins) == 10 and sum(b["n"] for b in bins) == 5
    assert bins[9]["n"] == 2 and bins[9]["observed"] == 1.0
    assert math.isnan(bins[5]["mean_p"])


def test_grouped_bootstrap_ci(data):
    rows, y, groups, _ = data
    p = np.clip(np.array(y) * 0.6 + np.random.RandomState(0).rand(len(y)) * 0.4, 0, 1)
    point, lo, hi = M.grouped_bootstrap_ci(M.auroc, y, p, groups, repeats=100, seed=3)
    assert lo <= point <= hi and hi - lo > 0
    again = M.grouped_bootstrap_ci(M.auroc, y, p, groups, repeats=100, seed=3)
    assert again == (point, lo, hi)
    # repeats default comes from config
    assert M.grouped_bootstrap_ci(M.brier, y, p, groups, config=FAST)[0] == M.brier(y, p)


def test_value_added_counts_and_acceptance():
    th = Thresholds({10: TierThreshold.make(0.2, 0.7)})
    y = [0, 0, 0, 0, 1, 1, 1, 1]
    p = [0.05, 0.05, 0.9, 0.5, 0.9, 0.05, 0.5, 0.5]
    gate = ["alert", "review", "alert", "review", "alert", "review", "pass", "alert"]
    v = M.value_added(y, p, gate, [10] * 8, th)
    assert v["benign_alerts_cleared"] == 1 and v["benign_reviews_lowered"] == 1
    assert v["harmless_newly_raised"] == 1 and v["attacks_raised"] == 1
    assert v["attacks_wrongly_lowered"] == 1
    assert v["benign_alert_clear_rate"] == 0.5 and v["attack_wrongly_lowered_rate"] == 0.25
    acc = M.meets_acceptance(v, Stage2Config())
    assert acc["all"] is False and not acc["wrongly_lowered"] and not acc["newly_raised"]
    good = dict(v, attack_wrongly_lowered_rate=0.0, harmless_newly_raised_rate=0.0,
                benign_alert_clear_rate=0.5)
    assert M.meets_acceptance(good)["all"] is True
    empty = M.value_added([], [], [], [], th)
    assert math.isnan(empty["benign_alert_clear_rate"])
    assert M.meets_acceptance(empty)["all"] is False


def test_evaluate_splits_holds_out(data):
    rows, y, groups, tiers = data
    splits = M.grouped_folds(groups, 3, 5)[:2]
    p = M.evaluate_splits(splits, rows, y, groups, tiers, FAST)
    tested = np.concatenate([t for _, t in splits])
    assert np.isfinite(p[tested]).all()
    rest = np.setdiff1d(np.arange(len(rows)), tested)
    assert np.isnan(p[rest]).all()
    assert M.auroc(np.array(y)[tested], p[tested]) > 0.85


# --- nested CV (no leakage) -----------------------------------------------------------------
def test_nested_search_uses_only_outer_training_rows(data, monkeypatch):
    rows, y, groups, tiers = data
    outer = M.grouped_folds(groups, FAST.n_folds, FAST.seed)
    calls = []
    real = M._cv_margins_xgb

    def spy(X, yy, folds, *a, **k):
        calls.append((len(yy), [(tr.copy(), te.copy()) for tr, te in folds]))
        return real(X, yy, folds, *a, **k)

    monkeypatch.setattr(M, "_cv_margins_xgb", spy)
    M.fit_stage2(rows, y, groups, tiers, FAST)
    sizes = [len(tr) for tr, _ in outer] + [len(rows)]
    assert sorted(c[0] for c in calls) == sorted(sizes)       # K outer parts + final fit
    for n_part, folds in calls:
        covered = np.concatenate([te for _, te in folds])
        assert sorted(covered) == list(range(n_part))         # inner folds live inside the part


def test_wl_is_nested_per_outer_fold(data):
    rows, y, groups, tiers = data
    seen = {"oof": [], "fit": []}

    def oof(graphs, labels, grp, folds):
        seen["oof"].append(set(grp))
        return [WLScores(p=0.5, novelty=0.0)] * len(graphs)

    def fit(graphs, labels, grp):
        seen["fit"].append(set(grp))
        return FakeWL()

    M.fit_stage2(rows, y, groups, tiers, FAST, graphs=[0.5] * len(rows), wl_oof=oof, wl_fit=fit)
    outer = M.grouped_folds(groups, FAST.n_folds, FAST.seed)
    for (train, test), used in zip(outer, seen["fit"]):
        assert used == {groups[i] for i in train}
        assert not used & {groups[i] for i in test}
    assert seen["fit"][-1] == set(groups)                      # the final scorer sees everything
    assert len(seen["oof"]) == len(seen["fit"]) == FAST.n_folds + 1
