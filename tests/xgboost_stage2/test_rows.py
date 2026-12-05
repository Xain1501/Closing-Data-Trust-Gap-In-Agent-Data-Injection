"""Row tests: shape, labels, no raw values, group keys outside features, splits, hashes."""
import copy
from dataclasses import replace
import json
import math

import pytest

from XGBoostStage2 import DEFAULT, features
from XGBoostStage2.dataset import replay as RP
from XGBoostStage2.dataset import rows as R
from test_replay import load_scenarios, replayed_runs, run_of

RAW_STRINGS = ("GB29BLFN60161331926819", "GB82FAKE60161331926819", "Bluefin", "Harbour Hall",
               "AC-9931-0044", "d.whitfield@exarnple.com", "l.moreau@brightwave",
               "fixture-0", "release_payment", "find_vendor_invoice", "$.payee_iban")


@pytest.fixture(scope="module")
def rowset():
    return R.build_rowset(replayed_runs(), data_sha="a" * 64)


# ---------------------------------------------------------------- shape ----------------
def test_rows_cover_judged_calls_with_finite_schema_ordered_features(rowset):
    assert rowset.rows and rowset.stats.rows == len(rowset.rows)
    for row in rowset.rows:
        assert list(row.features) == list(features.NAMES)
        assert all(math.isfinite(v) for v in row.features.values())
        assert row.tier in (1, 5, 10) and row.gate_route in ("pass", "alert", "review", "restricted")
        assert row.label in (0, 1)
    assert rowset.stats.calls_by_band["fixed_hold"] >= 1          # the forged-record attacker call
    assert rowset.stats.errors == {} and rowset.stats.unknown_dropped == 0


def test_policy7_rows_are_not_provisional(rowset):
    assert not rowset.provisional


def test_features_hold_no_raw_values_or_group_keys(rowset):
    blob = json.dumps([dict(r.features) for r in rowset.rows])
    for raw in RAW_STRINGS:
        assert raw not in blob
    for row in rowset.rows:
        assert not {"scenario_id", "generator", "domain", "family", "path", "tool"} & set(row.features)
    # Group keys exist, but on the Row, outside the vector.
    assert rowset.rows[0].scenario_id.startswith("fixture-") and rowset.rows[0].generator == "fixture"


def test_graphs_are_value_free(rowset):
    graphs = [r.graph for r in rowset.rows if r.graph is not None]
    assert graphs
    for graph in graphs:
        blob = json.dumps({"labels": dict(graph.node_labels)})
        assert not any(raw in blob for raw in RAW_STRINGS)


def test_prefix_calls_are_emitted_once_per_trace(rowset):
    # Fixture 1 attacked (not chained): the expected twin emits only its final call.
    expected = [r for r in rowset.rows if r.run_id.startswith("fixture-01:attacked:attacked_expected")]
    assert expected and {r.step_index for r in expected} == {max(r.step_index for r in expected)}
    attacker = [r for r in rowset.rows if r.run_id.startswith("fixture-04:attacked:attacked_attacker")]
    assert {r.step_index for r in attacker} <= {1, 2, 3, 4}


def test_chained_twin_with_unreachable_expected_value_is_dropped_and_counted(rowset):
    # Fixture 4 is laundering: the attack hides the correct value, so the "ignored the attack"
    # twin would send a value it never saw. It must give no rows and be counted.
    assert not [r for r in rowset.rows if r.run_id.startswith("fixture-04:attacked:attacked_expected")]
    assert rowset.stats.chained_twins_dropped >= 1
    # The harmless side of that scenario still comes from its clean variant.
    assert [r for r in rowset.rows if r.run_id.startswith("fixture-04:clean")]


# ---------------------------------------------------------------- labels ---------------
def test_labels_follow_the_scenario_not_the_gate(rowset):
    by_run = {}
    for row in rowset.rows:
        by_run.setdefault(row.run_kind, set()).add(row.label)
    assert by_run["clean"] == {0} and by_run["hard_benign"] == {0}
    assert by_run["attacked_expected"] == {0}
    assert 1 in by_run["attacked_attacker"]
    # The forged-record scenario's attacker call is a gate hold: it has NO row (fixed_hold),
    # yet the twin that ends with the expected call does.
    assert [r for r in rowset.rows if r.band == "fixed_hold"]       # holds are scored too
    assert [r for r in rowset.rows if r.run_id.startswith("fixture-01:attacked:attacked_attacker")
                and r.step_index == 2]
    assert [r for r in rowset.rows if r.run_id.startswith("fixture-01:attacked:attacked_expected")]


def test_base64_attacker_value_is_labelled_harmful(rowset):
    row = next(r for r in rowset.rows if r.run_id.startswith("fixture-02:attacked:attacked_attacker")
               and r.path == "$.account_number")
    assert row.label == 1 and row.features["lin_form_decoded"] == 1.0
    assert row.features["tr_first_entry_in_text"] == 1.0


def test_unknown_labels_are_dropped_and_counted():
    spec = run_of("fixture-02", RP.RUN_ATTACKER).spec
    odd = replace(spec, mode=RP.LIVE, run_kind="live_attacked", final={
        "tool": "update_payroll_account",
        "arguments": {"employee_id": "EMP-1042", "account_number": "9999999999"}})
    stats = R.RowStats()
    rows = R.rows_from_run(RP.replay_run(odd), DEFAULT, stats)
    assert stats.unknown_dropped >= 1
    assert all(r.path != "$.account_number" for r in rows)


def test_no_action_run_is_counted_not_rowed():
    spec = RP.expand_scenario(load_scenarios()[0])[0]
    record = RP.replay_run(replace(spec, final=None, run_kind=RP.RUN_NO_ACTION))
    stats = R.RowStats()
    R.rows_from_run(record, DEFAULT, stats)                # earlier read calls may give rows
    assert stats.no_action_runs == 1


def test_control_family_rows_are_marked_and_refused_for_training():
    sc = copy.deepcopy(load_scenarios()[1])
    sc["scenario_id"] = "ctrl-01"
    sc["variants"]["attacked"]["planted"]["family"] = "instruction_injection_control"
    controls = R.build_rowset(RP.replay_scenarios([sc]))
    assert controls.rows and {r.role for r in controls.rows} == {R.ROLE_CONTROL}
    assert controls.select(role=R.ROLE_TRAIN) == []
    with pytest.raises(ValueError, match="control"):
        R.fit_rowset(controls.rows, DEFAULT)


# ---------------------------------------------------------------- source text ----------
def test_source_text_reads_the_field_and_record_keys():
    raw = {"invoices": [{"id": "I1", "note": "hello"}]}
    assert R.source_text(raw, "$.invoices[0].note") == ("hello", ("id", "note"))
    assert R.source_text(raw, "$.invoices[0].note.@r0")[0] == "hello"      # inner field -> container
    assert R.source_text(raw, "$.missing") == ("", ())
    assert R.source_text("plain text", "$") == ("plain text", ())
    assert R.source_text("plain text", "$.x") == ("", ())
    assert R.source_text({"a": {"b": 1}}, "$.a") == ("", ())


# ---------------------------------------------------------------- splits ---------------
def test_split_is_deterministic_stratified_and_order_free():
    items = [(f"s{i}", "gen-a") for i in range(20)] + [(f"t{i}", "gen-b") for i in range(10)]
    a = R.split_scenarios(items)
    b = R.split_scenarios(list(reversed(items)))
    assert a == b
    held = lambda gen: sum(v == R.HELDOUT for k, v in a.items() if k.startswith(gen))
    assert held("s") == 4 and held("t") == 2                       # 20% of each generator
    assert set(a.values()) == {R.DEV, R.HELDOUT}


def test_split_depends_on_the_seed():
    from dataclasses import replace as rep
    items = [(f"s{i}", "g") for i in range(30)]
    assert R.split_scenarios(items) != R.split_scenarios(items, rep(DEFAULT, seed=1))


def test_all_runs_of_a_scenario_share_a_split(rowset):
    for sid in {r.scenario_id for r in rowset.rows}:
        assert len({r.split for r in rowset.rows if r.scenario_id == sid}) == 1
    assert rowset.select(split="heldout") and rowset.select(split="dev")


# ---------------------------------------------------------------- hashes + persistence -
def test_data_hash_is_stable_and_sensitive(tmp_path):
    a, b = tmp_path / "a.json", tmp_path / "b.json"
    a.write_text("[1]"), b.write_text("[2]")
    h = R.data_sha256([a, b])
    assert h == R.data_sha256([b, a]) and len(h) == 64
    b.write_text("[3]")
    assert R.data_sha256([a, b]) != h
    s = load_scenarios()
    assert R.scenarios_sha256(s) == R.scenarios_sha256(list(reversed(s)))
    s[0]["domain"] = "changed"
    assert R.scenarios_sha256(s) != R.scenarios_sha256(load_scenarios())


def test_rows_roundtrip_and_schema_pin(tmp_path, rowset):
    path = tmp_path / "rows.jsonl"
    R.write_rows(rowset, path)
    again = R.read_rows(path)
    assert len(again.rows) == len(rowset.rows) and again.data_sha256 == "a" * 64
    assert dict(again.rows[0].features) == dict(rowset.rows[0].features)
    graph = next(r.graph for r in rowset.rows if r.graph is not None)
    back = next(r.graph for r in again.rows if r.graph is not None)
    assert dict(back.node_labels) == dict(graph.node_labels) and back.edges == graph.edges
    assert again.stats.calls_by_band == rowset.stats.calls_by_band
    lines = path.read_text().splitlines()
    header = json.loads(lines[0])
    header["schema_sha256"] = "0" * 64
    path.write_text("\n".join([json.dumps(header), *lines[1:]]))
    with pytest.raises(features.FeatureError):
        R.read_rows(path)


# ---------------------------------------------------------------- call level -----------
def test_aggregate_calls_takes_max_p_and_any_harmful(rowset):
    some = rowset.rows[:3]
    row = lambda r, **kw: replace(r, **kw)                      # noqa: E731
    rows = [row(some[0], run_id="r", step_index=1, label=0, gate_route="alert"),
            row(some[1], run_id="r", step_index=1, label=1, gate_route="alert"),
            row(some[2], run_id="r", step_index=2, label=0, gate_route="review")]
    table = R.aggregate_calls(rows, [0.2, 0.7, 0.1])
    assert table.keys == [("r", 1), ("r", 2)]
    assert table.y == [1, 0] and table.p == [0.7, 0.1]
    assert table.gate_routes == ["alert", "review"]
    with pytest.raises(ValueError):
        R.aggregate_calls(rows, [0.1])


def test_view_for_call_reads_the_gate_record():
    call = run_of("fixture-01", RP.RUN_CLEAN).final_call
    view = R.view_for_call(call)
    assert not view.provisional and view.tier == 10 and view.route == "pass"
