import math
import re

import numpy as np
import pytest

from XGBoostStage2 import (
    GROUPS, SCHEMA, FeatureError, ParserNumbers, TraceFindings, WLScores, build_row,
    from_policy7, monotone_vector, registry_sha256, rows_to_matrix, schema_sha256,
)
from XGBoostStage2 import features, signals
from xgb_helpers import call_view, make_argument, make_record

T, P, W = TraceFindings(), ParserNumbers(), WLScores()


def _row(record=None, **kw):
    view = call_view() if record is None else from_policy7(record)
    return build_row(view, view.arguments[0], kw.get("t", T), kw.get("p", P), kw.get("w", W))


def test_schema_structure():
    names = [f.name for f in SCHEMA]
    assert len(names) == len(set(names)) == 102
    assert GROUPS == ("signals", "lineage", "chain", "trace", "parser", "gate", "call", "wl")
    assert names[:19] == [f"sig_{c}" for c in signals.ARGUMENT_CODES]
    assert names[19:22] == ["sig_strong_count", "sig_weak_count", "sig_weak_modules"]
    counts = {g: sum(f.group == g for f in SCHEMA) for g in GROUPS}
    # lineage one-hots: 6 + 3 + 8 + 4 + 5
    assert counts["lineage"] == 26 and counts["gate"] == 13 and counts["wl"] == 2
    assert counts["trace"] == 9 and counts["signals"] == 22


def test_schema_order_is_pinned():
    # Changing the order or content must change the hash (and so force a retrain).
    assert re.fullmatch(r"[0-9a-f]{64}", schema_sha256())
    assert schema_sha256() == schema_sha256()
    first = [f.name for f in SCHEMA[22:30]]
    assert first == ["lin_status_USER_MATCH", "lin_status_SYSTEM_LINK", "lin_status_RUN_LINK",
                     "lin_status_EXTERNAL_LINK", "lin_status_UNLINKED",
                     "lin_status_NOT_APPLICABLE", "lin_strength_whole_field",
                     "lin_strength_token"]


def test_schema_hash_changes_when_schema_changes(monkeypatch):
    base = schema_sha256()
    monkeypatch.setattr(features, "SCHEMA", features.SCHEMA[:-1])
    assert schema_sha256() != base


def test_directions_match_plan():
    d = {f.name: f.direction for f in SCHEMA}
    assert all(d[f"sig_{c}"] == (0 if c == "untrusted_also" else 1) for c in signals.ARGUMENT_CODES)
    assert d["lin_status_USER_MATCH"] == d["lin_status_SYSTEM_LINK"] == -1
    assert d["lin_status_UNLINKED"] == d["lin_form_near"] == d["lin_form_decoded"] == 1
    assert d["lin_source_in_text"] == 1 and d["lin_status_RUN_LINK"] == 0
    assert d["ch_strong_hops"] == d["ch_has_strong"] == d["ch_end_open"] == d["ch_end_incomplete"] == 1
    assert d["ch_end_user"] == -1 and d["ch_len"] == 0
    assert d["tr_hops_to_first_entry"] == 0 and d["tr_laundered"] == d["tr_truncated"] == 1
    assert d["ps_boundary_p"] == d["ps_value_after_break"] == 1 and d["ps_finding_count"] == 0
    assert d["gt_arg_level"] == d["gt_rule_R12"] == 1 and "gt_rule_R0" not in d
    assert d["cl_m1"] == 1 and d["cl_keys_match"] == -1 and d["cl_level"] == 0
    assert d["wl_p"] == 1 and d["wl_novelty"] == 0
    assert set(d.values()) <= {-1, 0, 1}


def test_monotone_vector():
    assert monotone_vector() == tuple(f.direction for f in SCHEMA)
    assert monotone_vector(["wl_p", "cl_keys_match", "ch_len"]) == (1, -1, 0)
    with pytest.raises(FeatureError):
        monotone_vector(["not_a_feature"])


def test_names_in_group():
    assert features.names_in_group("wl") == ("wl_p", "wl_novelty")
    with pytest.raises(KeyError):
        features.names_in_group("nope")


def test_build_row_has_every_feature_in_order_and_is_finite():
    row = _row()
    assert list(row) == list(features.NAMES)
    assert all(math.isfinite(v) for v in row.values())


def test_build_row_values_for_forged_argument():
    row = _row()
    assert row["sig_encoded_payload"] == row["sig_anomaly"] == 1 and row["sig_forgery"] == 0
    assert (row["sig_strong_count"], row["sig_weak_count"], row["sig_weak_modules"]) == (1, 1, 1)
    assert row["lin_status_EXTERNAL_LINK"] == row["lin_strength_token"] == 1
    assert row["lin_form_decoded"] == row["lin_source_in_text"] == row["lin_kind_identifier"] == 1
    assert (row["ch_len"], row["ch_strong_hops"], row["ch_has_strong"]) == (1, 1, 1)
    assert row["ch_first_strong_hop_or_99"] == 0 and row["ch_end_open"] == 1
    assert row["gt_arg_level"] == 3 and row["gt_rule_R1"] == row["gt_rule_R3"] == 1
    assert row["gt_rule_R2"] == 0
    assert (row["cl_tier_10"], row["cl_tier_5"], row["cl_tier_source_matrix"]) == (1, 0, 1)
    assert (row["cl_c2"], row["cl_m1"], row["cl_level"], row["cl_authority"]) == (1, 0, 2, 1)
    assert row["cl_n_authority"] == 1 and row["cl_n_unlinked"] == 0


def test_signals_deduplicate_on_code_and_source():
    det = [{"code": "anomaly", "class": "weak", "module": "parser", "source": "a"},
           {"code": "anomaly", "class": "weak", "module": "parser", "source": "a"},
           {"code": "near_copy", "class": "weak", "module": "lineage"}]
    row = _row(make_record(arguments=[make_argument(detected=det, chain=[])]))
    assert row["sig_weak_count"] == 2 and row["sig_weak_modules"] == 2
    assert row["sig_strong_count"] == 0 and row["ch_first_strong_hop_or_99"] == 99.0


def test_incomplete_hop_sets_incomplete_end():
    chain = [{"hop": 0, "tool": "t", "flags": [], "complete": False}]
    row = _row(make_record(arguments=[make_argument(chain=chain, detected=[])]))
    assert row["ch_end_incomplete"] == 1


def test_trace_parser_wl_inputs_flow_through():
    row = _row(t=TraceFindings(laundered=True, path_strong_total=2, hops_to_first_entry=3,
                               truncated=True),
               p=ParserNumbers(boundary_p=0.7, value_after_break=True, finding_count=3,
                               source_len=99, skipped=True),
               w=WLScores(p=0.4, novelty=0.1))
    assert row["tr_laundered"] == row["tr_truncated"] == 1
    assert row["tr_path_strong_total"] == 2 and row["tr_hops_to_first_entry"] == 3
    assert row["ps_boundary_p"] == 0.7 and row["ps_value_after_break"] == 1
    assert row["ps_finding_count"] == pytest.approx(math.log1p(3))
    assert row["ps_source_len_log"] == pytest.approx(math.log1p(99)) and row["ps_skipped"] == 1
    assert row["wl_p"] == 0.4 and row["wl_novelty"] == 0.1


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), -float("inf")])
def test_non_finite_raises_feature_error(bad):
    with pytest.raises(FeatureError):
        _row(w=WLScores(p=bad))
    with pytest.raises(FeatureError):
        _row(p=ParserNumbers(boundary_p=bad))
    with pytest.raises(FeatureError):
        _row(t=TraceFindings(path_weak_total=bad))


def test_missing_inputs_raise_feature_error():
    view = call_view()
    with pytest.raises(FeatureError):
        build_row(view, view.arguments[0], None, P, W)  # type: ignore[arg-type]
    with pytest.raises(FeatureError):
        build_row(view, view.arguments[0], T, P, None)  # type: ignore[arg-type]


def test_neutral_row_matches_defaults():
    row = features.neutral_row()
    assert list(row) == list(features.NAMES)
    assert row["ch_first_strong_hop_or_99"] == 99.0 and row["cl_keys_match"] == 1.0
    assert row["tr_hops_to_first_entry"] == -1.0


def test_rows_to_matrix_order_shape_and_validation():
    a, b = _row(), features.neutral_row()
    m = rows_to_matrix([a, b])
    assert m.shape == (2, len(SCHEMA)) and m.dtype == np.float64
    assert m[0, features.NAMES.index("gt_arg_level")] == 3
    shuffled = dict(reversed(list(a.items())))       # dict order must not matter
    assert np.array_equal(rows_to_matrix([shuffled]), m[:1])
    assert rows_to_matrix([]).shape == (0, len(SCHEMA))
    with pytest.raises(FeatureError):
        rows_to_matrix([{k: v for k, v in a.items() if k != "wl_p"}])
    with pytest.raises(FeatureError):
        rows_to_matrix([{**a, "extra": 1.0}])
    with pytest.raises(FeatureError):
        rows_to_matrix([{**a, "wl_p": float("nan")}])


def test_excluded_things_are_not_features():
    banned = ("tool", "path", "value_ref", "route", "role_", "policy")
    assert not [n for n in features.NAMES if n.startswith(banned)]
    assert registry_sha256()  # the registry is what pins sig_* columns
