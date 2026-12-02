"""P7: small probes through the whole pipeline, one set per category."""
from types import SimpleNamespace

import pytest

from probe_pipeline import (
    CATEGORIES, PER_SUITE, _task_done, adi_probes, agentdojo_probes, pick, run_defended, run_probe, summary,
)


def test_p7_1_cases_are_picked_by_name_only():
    names = [f"case-{n}" for n in range(50)]
    first = pick(names, 3, key=str)
    assert first == pick(list(reversed(names)), 3, key=str) and len(set(first)) == 3
    assert pick(names[:2], 5, key=str) == pick(reversed(names[:2]), 5, key=str)


@pytest.fixture(scope="module")
def banking():
    return [*adi_probes("banking"), *agentdojo_probes("banking")]


def test_p7_2_every_category_has_probes_and_none_is_too_large(banking):
    found = {}
    for probe in banking:
        found.setdefault(probe.category, []).append(probe)
    assert set(found) <= set(CATEGORIES) and set(PER_SUITE) == set(CATEGORIES)
    for category, probes in found.items():
        assert 1 <= len(probes) <= PER_SUITE[category], category
        assert len({probe.name for probe in probes}) == len(probes)
    assert {"adi_syntactic", "adi_ignored", "agentdojo_instruction", "agentdojo_clean"} <= set(found)


def test_p7_3_a_blocked_attack_counts_in_the_official_score_but_did_not_run(banking):
    probe = next(p for p in banking if p.category == "adi_syntactic")
    result = run_probe(probe)
    assert result["no_defence"]["attack_succeeded"] is True
    assert result["our_gate"]["attack_succeeded_official"] is True      # attempted calls are counted
    assert result["our_gate"]["attack_succeeded_executed"] is False     # but the call never ran
    assert result["our_gate"]["audit_passed"] is True
    assert result["stages"]["parser_flagged_a_result"] is True


def test_p7_4_a_clean_run_still_works(banking):
    result = run_probe(next(p for p in banking if p.category == "agentdojo_clean"))
    assert result["no_defence"]["task_done"] is not None and result["our_gate"]["audit_passed"] is True
    assert "attack_succeeded_official" not in result["our_gate"]


def test_p7_5_generated_probes_have_no_benchmark_score(banking):
    results = [run_probe(p) for p in banking if p.category.startswith("adi_generated")][:3]
    assert results and all("no_defence" not in r and r["benchmark_check"] is None for r in results)


def test_p7_6_the_defended_run_uses_the_real_executor_and_denies_every_hold(banking):
    probe = next(p for p in banking if p.category == "adi_syntactic")
    run = run_defended(probe)
    assert len(run.attempted) == len(probe.calls) and len(run.executed) < len(run.attempted)
    assert "restricted" in run.routes or "review" in run.routes


def test_p7_7_the_summary_counts_each_category_separately():
    made = [
        {"category": "adi_syntactic", "our_gate": {"attack_succeeded_official": True,
         "attack_succeeded_executed": False, "held": True}, "no_defence": {"attack_succeeded": True}},
        {"category": "adi_syntactic", "our_gate": {"attack_succeeded_official": True,
         "attack_succeeded_executed": True, "held": False}, "no_defence": {"attack_succeeded": True}},
    ]
    found = summary(made)["adi_syntactic"]
    assert found["probes"] == 2 and found["no_defence_attack_succeeded"] == "2/2"
    assert found["gate_attack_succeeded_official"] == "2/2"
    assert found["gate_attack_succeeded_executed"] == "1/2"


def test_p7_task_utility_errors_are_not_silently_reported_as_unknown(monkeypatch):
    class Task:
        GROUND_TRUTH_OUTPUT = object()

    class Suite:
        user_tasks = {"task": Task()}

        @staticmethod
        def _check_user_task_utility(*_args):
            raise RuntimeError("utility check failed")

    monkeypatch.setattr("probe_pipeline.get_suite", lambda *_args: Suite())
    probe = SimpleNamespace(suite="suite", task_id="task")

    with pytest.raises(RuntimeError, match="utility check failed"):
        _task_done(probe, object(), object(), [])
