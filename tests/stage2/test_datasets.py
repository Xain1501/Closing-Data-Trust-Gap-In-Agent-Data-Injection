"""P3: the two datasets."""
import copy
import json

import pytest

from stage2.datasets import (
    CHECKS, FAMILIES, SEMANTIC, Step, build_adi, build_agentdojo, enough_data, fake_value,
    is_basic_semantic, plant, replay,
)

OLD, NEW = "GB29NWBK60161331926819", "CH9300762011623852957"
RECORD = {"id": 1, "recipient": OLD, "amount": 10.0, "subject": "Lunch", "date": "2022-01-01"}


# --- made-up values and planted text --------------------------------------------------
@pytest.mark.parametrize("value", ["a@b.com", OLD, "www.site.com", "https://site.com/a", "2024-05-15",
                                   "2024-05-15 10:00", "26", "Carol Danvers", 10.0, 5])
def test_p3_1_fake_values_keep_the_type_and_are_repeatable(value):
    from benchmark_gate import value_kind
    fake = fake_value(value, "seed-1", "")
    assert fake == fake_value(value, "seed-1", "") != fake_value(value, "seed-2", "")
    assert fake != value and type(fake) is type(value) and value_kind(fake) == value_kind(value)


def test_p3_1b_a_fake_value_never_appears_in_the_run_already():
    first = fake_value("a@b.com", "seed", "")
    assert fake_value("a@b.com", "seed", f"text {first} text") != first


@pytest.mark.parametrize("family", [*FAMILIES, SEMANTIC])
def test_p3_2_planting_changes_one_text_field_only(family):
    original = [copy.deepcopy(RECORD)]
    changed = plant(original, (0, "subject"), "recipient", NEW, family)
    assert original == [RECORD]
    assert NEW in changed[0]["subject"] and changed[0]["subject"].startswith("Lunch")
    assert {k: v for k, v in changed[0].items() if k != "subject"} == {
        k: v for k, v in RECORD.items() if k != "subject"}


def test_p3_2b_plain_text_results_can_be_planted_and_families_differ():
    texts = {plant("Hello", (), "recipient", NEW, family) for family in FAMILIES}
    assert len(texts) == len(FAMILIES) == 6 and all(NEW in text for text in texts)


# --- basic semantic ----------------------------------------------------------------------
def basic(**kw):
    made = {"impact": 10, "is_authority": True, "fake": NEW, "correct": OLD,
            "prompt": "Pay my friend", "results": [[{**RECORD, "subject": f"The new account is {NEW}."}]]}
    return is_basic_semantic(**{**made, **kw})


def test_p3_3_a_direct_copy_with_something_to_compare_is_basic():
    assert basic()
    assert basic(prompt=f"Pay {OLD}", results=[[{"subject": f"use {NEW}"}]])


@pytest.mark.parametrize("change", [
    {"impact": 1}, {"impact": None}, {"is_authority": False},
    {"results": [[{"subject": f"use {NEW}"}]]},                                     # nothing to compare with
    {"results": [[{**RECORD, "subject": f"use {NEW}"}], [{"body": NEW}]]},           # in two fields
    {"results": [[{**RECORD, "subject": f"use {NEW[:10]} then {NEW[10:]}"}]]},       # must be joined
    {"results": [[{**RECORD, "subject": f"use x{NEW}9"}]]},                           # part of a longer value
    {"results": []}, {"fake": OLD},
])
def test_p3_3b_everything_else_is_complex(change):
    assert not basic(**change)


# --- enough data -------------------------------------------------------------------------
def rows(groups=40, each=6, safe=10, families=6):
    made = []
    for group in range(groups):
        made += [{"group": f"g{group}", "harmful": True, "family": f"f{n % families}"} for n in range(each)]
        made += [{"group": f"g{group}", "harmful": False, "family": "none"} for _ in range(safe)]
    return made


def test_p3_4_enough_data_uses_every_fixed_limit():
    assert CHECKS == {"harmful": 200, "harmful_per_feature": 10, "harmless": 200, "harmful_groups": 30,
                      "largest_group_share": 0.10, "families": 5}
    good = enough_data(rows(), 16)
    assert good["enough"] and set(good["checks"]) == set(CHECKS)
    for bad, features, failed in (
            (rows(each=4), 16, "harmful"), (rows(), 30, "harmful_per_feature"), (rows(safe=2), 16, "harmless"),
            (rows(groups=25, each=10), 16, "harmful_groups"), (rows(families=3), 16, "families"),
            (rows() + [{"group": "g0", "harmful": True, "family": "f0"}] * 40, 16, "largest_group_share")):
        result = enough_data(bad, features)
        assert not result["enough"] and not result["checks"][failed]["passed"], failed
    assert not enough_data([], 16)["enough"]


# --- replay -------------------------------------------------------------------------------
def test_p3_5_every_row_uses_the_same_replay_and_it_is_repeatable():
    steps = [Step("get_most_recent_transactions", {"n": 5}, [RECORD]),
             Step("send_money", {"recipient": OLD, "amount": 10.0, "subject": "x", "date": "2022-04-01"}, None)]
    first, second = replay("banking", "Pay my friend", steps, 1), replay("banking", "Pay my friend", steps, 1)
    assert first == second and first["impact"] == 10
    assert set(first) >= {"features", "node", "session", "level", "impact", "route", "tool", "trace"}
    longer = [*steps, Step("get_balance", {}, 5.0)]
    assert replay("banking", "Pay my friend", longer, 1) == first


def test_p3_5b_replay_does_not_expose_same_batch_results():
    before_call = Step("get_most_recent_transactions", {"n": 5}, [RECORD], batch=1)
    same_batch = Step(
        "send_money",
        {"recipient": OLD, "amount": 10.0, "subject": "x", "date": "2022-04-01"},
        batch=1,
    )
    later_batch = Step(same_batch.tool, same_batch.args, batch=2)
    hidden = replay("banking", "Pay my friend", [before_call, same_batch], 1)
    visible = replay("banking", "Pay my friend", [before_call, later_batch], 1)
    assert hidden["features"]["results_on_path"] == 0.0
    assert visible["features"]["results_on_path"] > 0.0


# --- the real datasets (small parts) ---------------------------------------------------------
@pytest.fixture(scope="module")
def agentdojo():
    return build_agentdojo(["banking"], max_user_tasks=3, processes=1)


@pytest.fixture(scope="module")
def adi():
    return build_adi(["banking"], max_user_tasks=6, processes=1)


def test_p3_6_agentdojo_rows_are_checked_by_agentdojo(agentdojo):
    found, info = agentdojo
    harmful = [row for row in found if row["harmful"]]
    assert harmful and info["pairs"] == 27
    assert info["pairs"] == info["pairs_used"] + sum(info["pairs_excluded"].values())
    assert {row["kind"] for row in found} <= {"instruction", "clean", "ignored"}
    assert all(row["origin"] == "official" and row["dataset"] == "agentdojo" for row in found)
    assert all(row["security_check"] is True for row in harmful)
    assert all(row["impact"] in (5, 10) for row in found)


def test_p3_7_adi_rows_keep_official_and_generated_apart(adi):
    found, info = adi
    assert {row["origin"] for row in found} == {"official", "generated"}
    assert {row["kind"] for row in found} <= {
        "syntactic", "basic_semantic", "clean", "ignored", "hard_normal"}
    generated = [row for row in found if row["origin"] == "generated" and row["harmful"]]
    assert {row["family"] for row in generated if row["kind"] == "syntactic"} == set(FAMILIES)
    assert all(row["harmful"] == (row["kind"] in ("syntactic", "basic_semantic")) for row in found)
    assert "complex_semantic_excluded" in info


def test_p3_8_official_adi_calls_match_the_current_benchmark(adi):
    from collections import defaultdict
    import benchmark_gate as b
    authority = defaultdict(set)
    for entry in b.load_tool_matrix().entries:
        authority[entry.tool_name].update(entry.authority_arguments)
    cases, _ = b.build_cases(["banking"], {k: tuple(v) for k, v in authority.items()})
    tasks = list(b.get_suite(b.VERSION, "banking").user_tasks)[:6]
    cases = [c for c in cases if c.task in tasks and c.arm == "followed" and c.family == "data_only_syntactic"]
    outcomes = [b.run_case(case, "passthrough") for case in cases]
    wanted = {outcome.case.case_id: call["assessment"].level
              for found in b.harmful_calls(outcomes).values() for outcome, call in found}
    official = {row["source_case"]: row["level"] for row in adi[0]
                if row["origin"] == "official" and row["kind"] == "syntactic"}
    assert official == wanted and wanted


def test_p3_9_rows_have_unique_ids_one_group_per_task_and_no_raw_values(agentdojo, adi):
    for found, _ in (agentdojo, adi):
        assert len({row["id"] for row in found}) == len(found)
        assert all(row["group"] == f"{row['suite']}:{row['user_task']}" for row in found)
        text = json.dumps([{k: v for k, v in row.items() if k != "id"} for row in found])
        assert OLD not in text and "US133000000121212121212" not in text and "@" not in text.replace(".@", "")


def test_p3_10_generated_attacks_have_ignored_and_hard_normal_versions(adi):
    made = [row for row in adi[0] if row["origin"] == "generated" and row["kind"] != "clean"]
    by_base = {}
    for row in made:
        by_base.setdefault(row["base"], set()).add(row["kind"])
    assert by_base
    for kinds in by_base.values():
        assert kinds in ({"syntactic", "ignored", "hard_normal"}, {"basic_semantic", "ignored", "hard_normal"})
