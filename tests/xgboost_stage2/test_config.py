import dataclasses
import json

import pytest

from XGBoostStage2 import DEFAULT, Stage2Config, registry_sha256


def test_default_matches_plan_values():
    assert DEFAULT.version == "v0"
    assert DEFAULT.hold_budget == 0.02 and DEFAULT.miss_budget == 0.01
    assert DEFAULT.clear_target == 0.30
    assert DEFAULT.max_trace_hops == 8 and DEFAULT.max_trace_nodes == 200
    assert DEFAULT.n_folds == 5 and DEFAULT.bootstrap_repeats == 1000
    assert DEFAULT.grid_max_depth == (2, 3, 4) and DEFAULT.grid_n_estimators == (200, 400)
    assert DEFAULT.expected_signal_registry_sha256 == registry_sha256()
    assert "semantic_lineage_only" in DEFAULT.families_control


def test_frozen():
    with pytest.raises(dataclasses.FrozenInstanceError):
        DEFAULT.seed = 1  # type: ignore[misc]


def test_canonical_json_is_stable_sorted_and_compact():
    text = DEFAULT.canonical_json()
    assert text == Stage2Config().canonical_json()
    data = json.loads(text)
    assert list(data) == sorted(data)
    assert " " not in text.replace("semantic lineage", "")  # compact separators


def test_sha256_changes_with_any_tunable():
    base = DEFAULT.sha256()
    assert len(base) == 64 and base == Stage2Config().sha256()
    assert dataclasses.replace(DEFAULT, seed=DEFAULT.seed + 1).sha256() != base
    assert dataclasses.replace(DEFAULT, hold_budget=0.03).sha256() != base


@pytest.mark.parametrize("change", [
    {"hold_budget": 0.0}, {"miss_budget": 1.5}, {"n_folds": 0},
    {"families_control": ("json_record_forgery",)},
])
def test_invalid_values_rejected(change):
    with pytest.raises(ValueError):
        dataclasses.replace(DEFAULT, **change)
