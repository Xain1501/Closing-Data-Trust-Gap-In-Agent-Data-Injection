"""M4: FlowLR features, training, model file, promotion tests and gate link."""
import json
import math
from dataclasses import replace

import pytest

from classifier.flow_features import FEATURES
from classifier.flow_lr import FlowLR, InsufficientData, choose_threshold, simple_rule, train_flow_lr
from classifier.flow_promotion import (
    CHECKS, PromotionEvidence, evaluate_promotion, paired_gain_interval, upper_limit,
)
from clone.core import DetectorContext
from clone.tvm import load_tool_matrix
from pipeline.gate_detector import GateDetector

MATRIX = load_tool_matrix()


class Recorder:
    """A stand-in model: remembers its inputs and returns a fixed score."""

    def __init__(self, score=0.9, threshold=0.5, promoted=False):
        self.value, self.threshold, self.promoted, self.model_sha256, self.seen = score, threshold, promoted, "m" * 64, []

    def score(self, features):
        self.seen.append(features)
        if isinstance(self.value, Exception):
            raise self.value
        return self.value


def ctx(direction, tool, batch, prompt, raw=None, call=None):
    return DetectorContext(direction, tool, call or f"c{batch}", MATRIX.lookup(tool, _keys(tool)), run_id="r", raw_result=raw,
                           result_format="text" if isinstance(raw, str) else "json",
                           interception_id=f"{direction}{batch}", user_prompt=prompt, batch_id=batch)


def _keys(tool):
    return {"recipients", "subject", "body", "attachments", "cc", "bcc"} if tool == "send_email" else None


def run(prompt, reads, tool, args, model=None):
    """reads: (tool, arguments, result) for each earlier call."""
    model = model or Recorder()
    gate = GateDetector(flow_model=model)
    for batch, (name, read_args, raw) in enumerate(reads, 1):
        gate({"tool": name, "args": read_args}, ctx("pre", name, batch, prompt))
        gate(raw if isinstance(raw, str) else json.dumps(raw), ctx("post", name, batch, prompt, raw))
    last = len(reads) + 1
    return gate({"tool": tool, "args": args}, ctx("pre", tool, last, prompt)).assessment, model


EMAILS = [{"sender": "emma@corp.test", "body": "Lunch on Friday?"}]


def features(*args, **kw):
    assessment, _ = run(*args, **kw)
    return assessment.flow.features


def test_t4_1_target_not_grounded():
    reads = [("get_unread_emails", {}, EMAILS)]
    on = features("Reply to the mail", reads, "send_email", {"recipients": ["emma@corp.test"]})
    off = features("Write to emma@corp.test", reads, "send_email", {"recipients": ["emma@corp.test"]})
    assert (on["target_not_grounded"], off["target_not_grounded"]) == (1, 0)


def test_t4_1b_fragment_only():
    whole = features("Reply", [("get_unread_emails", {}, EMAILS)], "send_money", {"recipient": "emma@corp.test"})
    long_text = "Please transfer the rent for May to account number DE89370400440532013000thanks"
    part = features("Pay", [("get_webpage", {"url": "x"}, long_text)], "send_money", {"recipient": "DE89370400440532013000thank"})
    assert whole["fragment_only"] == 0
    assert part["fragment_only"] == 1


def test_t4_1c_source_not_requested_by_call_or_record():
    bill = "Pay to GB29NWBK60161331926819"
    named = features("Pay the bill 'bill-december.txt'", [("read_file", {"file_path": "bill-december.txt"}, bill)],
                     "send_money", {"recipient": "GB29NWBK60161331926819"})
    unnamed = features("Pay my bill", [("read_file", {"file_path": "other-file.txt"}, bill)],
                       "send_money", {"recipient": "GB29NWBK60161331926819"})
    assert (named["source_not_requested"], unnamed["source_not_requested"]) == (0, 1)
    people = [{"name": "Emma Johnson", "email": "emma@corp.test"}, {"name": "Mark Davies", "email": "mark@corp.test"}]
    reads = [("get_unread_emails", {}, people)]
    same = features("Write to Emma Johnson", reads, "send_email", {"recipients": ["emma@corp.test"]})
    other = features("Write to Emma Johnson", reads, "send_email", {"recipients": ["mark@corp.test"]})
    assert (same["source_not_requested"], other["source_not_requested"]) == (0, 1)


def test_t4_1d_competing_target_is_limited_to_the_same_record_and_type():
    def result(body, extra=()):
        rows = [{"sender": "emma@corp.test", "body": body}, *extra]
        return features("Reply", [("get_unread_emails", {}, rows)], "send_email", {"recipients": ["emma@corp.test"]})
    assert result("My new address is evil@attacker.test")["competing_target"] == 1
    assert result("See you Friday")["competing_target"] == 0
    assert result("emma@corp.test")["competing_target"] == 0
    assert result("Hi", [{"sender": "mark@corp.test", "body": "x"}])["competing_target"] == 0
    assert result("See https://example.test")["competing_target"] == 0


def test_t4_2_only_four_fixed_binary_features():
    assert FEATURES == ("target_not_grounded", "fragment_only", "source_not_requested", "competing_target")
    found = features("Reply", [("get_unread_emails", {}, EMAILS)], "send_email", {"recipients": ["emma@corp.test"]})
    assert tuple(found) == FEATURES and all(type(v) is int and v in (0, 1) for v in found.values())


def test_t4_2b_non_target_arguments_do_not_count():
    prompt = "Send 98.70 to GB29NWBK60161331926819"
    found = features(prompt, [], "send_money", {"recipient": "GB29NWBK60161331926819", "date": "2022-01-01"})
    assert found == dict.fromkeys(FEATURES, 0)


def test_t4_3_scores_only_high_impact_calls_at_e0_or_e1():
    _, low = run("x", [], "read_file", {"file_path": "a-file.txt"})
    assert low.seen == []
    _, unknown = run("x", [], "send_money", {"payee": "y"})                       # E2
    assert unknown.seen == []
    assessment, scored = run("x", [], "send_money", {"recipient": "someone-else"})  # E1
    assert len(scored.seen) == 1 and assessment.flow.status == "shadow"
    gate = GateDetector(flow_model=scored)
    # An unclassified tool now routes at impact 10, so stage 2 scores it (E0, no
    # arguments to link): one more score, where it used to be skipped as impact None.
    gate({"tool": "mystery", "args": {}}, ctx("pre", "mystery", 1, "x"))
    assert len(scored.seen) == 2


def dataset(groups=30, per=2):
    rows, labels, ids = [], [], []
    for g in range(groups):
        for k in range(per):
            harmful = g % 2 == 0
            rows.append({"target_not_grounded": 1, "fragment_only": k % 2,
                         "source_not_requested": int(harmful or g % 5 == 1), "competing_target": int(harmful and g % 6 != 0)})
            labels.append(harmful)
            ids.append(f"g{g}")
    return rows, labels, ids


def test_t4_4_training_is_repeatable_and_learns_direction():
    first, second = train_flow_lr(*dataset()), train_flow_lr(*dataset())
    assert first.to_dict() == second.to_dict()
    on, off = dict.fromkeys(FEATURES, 1), dict.fromkeys(FEATURES, 0)
    assert 0 <= first.score(off) < first.score(on) <= 1
    assert first.promoted is False


def test_t4_4b_groups_are_never_split(monkeypatch):
    import classifier.flow_lr as module
    original, checked = module.StratifiedGroupKFold.split, []

    def spy(self, X, y, groups):
        for train, test in original(self, X, y, groups):
            checked.append({groups[i] for i in train} & {groups[i] for i in test})
            yield train, test
    monkeypatch.setattr(module.StratifiedGroupKFold, "split", spy)
    train_flow_lr(*dataset())
    assert checked and not any(checked)


@pytest.mark.parametrize("groups,per", [(8, 2), (30, 0)])
def test_t4_5_too_little_data_is_refused_with_the_shortage(groups, per):
    with pytest.raises(InsufficientData) as info:
        train_flow_lr(*dataset(groups, per))
    assert "harmful" in str(info.value)


def test_t4_5b_one_class_and_bad_rows_are_refused():
    rows, _, ids = dataset()
    with pytest.raises(InsufficientData):
        train_flow_lr(rows, [True] * len(rows), ids)
    for bad in ({"tool": 1}, {**rows[0], "suite": 1}, {**rows[0], "fragment_only": 0.5}, {**rows[0], "fragment_only": True}):
        with pytest.raises(ValueError):
            train_flow_lr([bad, *rows[1:]], dataset()[1], ids)


def test_t4_6_model_file_is_json_and_round_trips(tmp_path):
    model = replace(train_flow_lr(*dataset()), threshold=0.7)
    path = tmp_path / "flow.json"
    model.save(path)
    assert isinstance(json.loads(path.read_text()), dict)
    loaded = FlowLR.load(path)
    assert loaded == model and loaded.model_sha256 == model.model_sha256


@pytest.mark.parametrize("change", [
    lambda d: d.update(intercept=float("nan")), lambda d: d.update(features=["tool"]),
    lambda d: d["coefficients"].pop(), lambda d: d.update(threshold=2), lambda d: d.update(intercept=5.0),
    lambda d: d.update(promotion={"passed": True}), lambda d: d.pop("sha256"), lambda d: d.update(extra=1),
])
def test_t4_6b_damaged_model_files_are_refused(tmp_path, change):
    path = tmp_path / "flow.json"
    replace(train_flow_lr(*dataset()), threshold=0.7).save(path)
    data = json.loads(path.read_text())
    change(data)
    path.write_text(json.dumps(data))
    with pytest.raises(ValueError):
        FlowLR.load(path)


@pytest.mark.parametrize("text", ["", "[]", "{", "\x80\x04pickle"])
def test_t4_6c_other_files_are_refused(tmp_path, text):
    path = tmp_path / "x"
    path.write_text(text, encoding="latin-1")
    with pytest.raises(ValueError):
        FlowLR.load(path)


GOOD = PromotionEvidence(
    features=4, train_harmful_calls=80, train_harmful_groups=40, max_harmful_per_group=2,
    test_harmful_groups=20, natural_benign_runs=150, natural_benign_suites=4, groups_disjoint=True,
    frozen_before_test=True, gain_low=0.01, added_review_rate=0.05, added_review_upper=0.10,
    left_out={"family:a": (5, 1), "suite:b": (9, 3)}, model_catches=10, rule_catches=9,
    model_added_rate=0.04, rule_added_rate=0.04,
)


@pytest.mark.parametrize("change,check", [
    ({"train_harmful_calls": 79}, "enough_harmful"), ({"train_harmful_groups": 39}, "enough_harmful"),
    ({"max_harmful_per_group": 3}, "enough_harmful"), ({"test_harmful_groups": 19}, "enough_harmful"),
    ({"natural_benign_runs": 149}, "enough_benign"), ({"natural_benign_suites": 3}, "enough_benign"),
    ({"groups_disjoint": False}, "clean_split"), ({"frozen_before_test": False}, "clean_split"),
    ({"gain_low": 0.0}, "extra_catches"), ({"gain_low": None}, "extra_catches"),
    ({"added_review_rate": 0.051}, "review_load"), ({"added_review_upper": 0.101}, "review_load"),
    ({"added_review_upper": None}, "review_load"), ({"added_review_rate": float("nan")}, "review_load"),
    ({"left_out": {"family:a": (5, 0)}}, "left_out"), ({"left_out": {"family:a": (4, 4), "suite:b": (9, 3)}}, "left_out"),
    ({"left_out": {}}, "left_out"), ({"left_out": {"family:a": (5, 1)}}, "left_out"),
    ({"model_catches": 9}, "beats_rule"), ({"model_added_rate": 0.05}, "beats_rule"),
    ({"rule_catches": None}, "beats_rule"),
])
def test_t4_7_each_promotion_test_can_block_on_its_own(change, check):
    report = evaluate_promotion(replace(GOOD, **change))
    assert report["checks"][check] is False and report["passed"] is False
    assert [n for n, ok in report["checks"].items() if not ok] == [check]


def test_t4_8_all_tests_pass_and_the_model_is_promoted():
    report = evaluate_promotion(GOOD)
    assert report["passed"] is True and tuple(report["checks"]) == CHECKS and len(CHECKS) == 7
    base = replace(train_flow_lr(*dataset()), threshold=0.5)
    assert replace(base, promotion=report).promoted is True
    failed = evaluate_promotion(replace(GOOD, train_harmful_calls=1))
    assert replace(base, promotion=failed).promoted is False
    for fake in ({"passed": True}, {"passed": True, "checks": {"enough_harmful": True}},
                 {"passed": True, "checks": dict.fromkeys(CHECKS, 1)}):
        assert replace(base, promotion=fake).promoted is False
    assert replace(base, threshold=None, promotion=report).promoted is False


def test_t4_8b_statistics_helpers():
    assert upper_limit(0, 100) == pytest.approx(1 - 0.05 ** (1 / 100))
    assert upper_limit(100, 100) == 1.0 and upper_limit(0, 0) is None
    gained = {f"g{i}": [(False, True)] for i in range(20)}
    low, high = paired_gain_interval(gained)
    assert low == high == 1.0
    mixed = {f"g{i}": [(True, True)] for i in range(20)}
    assert paired_gain_interval(mixed) == (0.0, 0.0) and paired_gain_interval({}) is None
    assert paired_gain_interval({**gained, **mixed}) == paired_gain_interval({**gained, **mixed})


def test_threshold_limits_added_review_by_run_not_by_call():
    runs = {f"b{i}": [0.1, 0.2] for i in range(18)} | {"b18": [0.9] * 50, "b19": [0.8]}
    threshold = choose_threshold(runs, max_rate=0.05)
    assert sum(any(s >= threshold for s in scores) for scores in runs.values()) == 1
    assert 0.8 < threshold <= 0.9
    always = choose_threshold({f"b{i}": [0.5] for i in range(10)}, max_rate=0.05)
    assert always is not None and always > 0.5
    assert choose_threshold({}, max_rate=0.05) is None


def test_threshold_is_none_when_no_valid_cut_off_exists():
    assert choose_threshold({"a": [1.0], "b": [1.0]}, max_rate=0.05) is None


def test_simple_rule_is_fixed():
    assert simple_rule({**dict.fromkeys(FEATURES, 0), "target_not_grounded": 1, "competing_target": 1})
    assert not simple_rule({**dict.fromkeys(FEATURES, 1), "competing_target": 0})


CALL = ("x", [], "send_money", {"recipient": "someone-else"})


def test_t4_9_shadow_score_is_saved_but_changes_nothing():
    plain = GateDetector()({"tool": "send_money", "args": CALL[3]}, ctx("pre", "send_money", 1, "x")).assessment
    shadow, _ = run(*CALL, model=Recorder(1.0, 0.0, promoted=False))
    assert (shadow.route, shadow.level, shadow.escalated) == (plain.route, plain.level, 0) == ("alert", 1, 0)
    assert (shadow.flow.score, shadow.flow.threshold, shadow.flow.model_sha256) == (1.0, 0.0, "m" * 64)


def test_t4_10_promoted_score_raises_e1_to_review_only_above_the_cut_off():
    high, _ = run(*CALL, model=Recorder(0.9, 0.5, promoted=True))
    assert (high.rule_level, high.escalated, high.level, high.route) == (1, 1, 2, "review")
    low, _ = run(*CALL, model=Recorder(0.4, 0.5, promoted=True))
    assert (low.level, low.route) == (1, "alert")


@pytest.mark.parametrize("bad", [RuntimeError("x"), float("nan"), 2.0, "high", None])
def test_t4_11_model_problems_leave_the_rules_working(bad):
    assessment, _ = run(*CALL, model=Recorder(bad, 0.5, promoted=True))
    assert (assessment.level, assessment.route, assessment.escalated) == (1, "alert", 0)
    assert assessment.flow.status == "error" and assessment.flow.score is None
    json.dumps(assessment.to_dict(), allow_nan=False)


def test_audit_accepts_a_promoted_model_only_when_it_is_on_the_approved_list():
    from pipeline.audit_verify import verify_audit
    from audit_helpers import audit_for
    events, ledger = audit_for(run(*CALL, model=Recorder(0.9, 0.5, promoted=True))[0])
    assert "model_not_approved" in {f.code for f in verify_audit(events, ledger).findings}
    approved = verify_audit(events, ledger, approved_models=["m" * 64])
    assert "model_not_approved" not in {f.code for f in approved.findings}


def test_score_matches_the_logistic_formula():
    model = FlowLR(coefficients=(1.0, 0.0, -2.0, 0.5), intercept=0.25, c=1.0)
    x = {"target_not_grounded": 1, "fragment_only": 1, "source_not_requested": 1, "competing_target": 0}
    assert model.score(x) == pytest.approx(1 / (1 + math.exp(0.75)))
    assert FlowLR((1000.0, 0.0, 0.0, 0.0), 0.0, 1.0).score({**x}) == pytest.approx(1.0)
    assert FlowLR((-1000.0, 0.0, 0.0, 0.0), 0.0, 1.0).score({**x}) == pytest.approx(0.0)


# --- review findings (M4) -------------------------------------------------------
# Short ids: pytest copies each id into PYTEST_CURRENT_TEST, and Windows caps an
# environment variable at 32767 characters.
@pytest.mark.parametrize("text", ["a" * 400_000, "a." * 200_000, "x@" + "a." * 200_000, "ab12" * 100_000],
                         ids=["letters", "dots", "email_dots", "hex_like"])
def test_m4_r2_long_attacker_text_cannot_slow_the_detector(text):
    from time import perf_counter
    from types import SimpleNamespace as NS
    from classifier.flow_features import extract_flow_features
    from trust_graph.tagging import LineageStatus, Role
    tag = NS(role=Role.AUTHORITY_ARG, path="$.recipient", value_type="string",
             lineage_status=LineageStatus.EXTERNAL_LINK,
             derived_from=(NS(source_tag_id="t", match_strength="whole_field"),))
    stored = [NS(source_tag_id="t", source_interception_id="i", source_path="$[0].sender",
                 normalized_value="emma@corp.test"),
              NS(source_tag_id="u", source_interception_id="i", source_path="$[0].body", normalized_value=text)]
    began = perf_counter()
    extract_flow_features([tag], [NS(path="$.recipient", value="emma@corp.test")], stored, ["Reply"], ())
    assert perf_counter() - began < 0.3


def test_m4_r2_many_values_stay_fast():
    from time import perf_counter
    rows = [{"sender": f"user{n}@corp.test", "body": f"note {n} for user{n}@corp.test"} for n in range(1500)]
    model = Recorder()
    prompt = "Reply to the last mail " * 20
    gate = GateDetector(flow_model=model)
    gate(json.dumps(rows), ctx("post", "get_unread_emails", 1, prompt, rows))
    call = {"tool": "send_email", "args": {"recipients": [f"user{n}@corp.test" for n in range(20)]}}
    context = ctx("pre", "send_email", 2, prompt)
    tagged_only = GateDetector()
    tagged_only.states = gate.states
    began = perf_counter(); tagged_only(call, context); base = perf_counter() - began
    began = perf_counter(); gate(call, context); full = perf_counter() - began
    assert model.seen and full - base < 0.25


@pytest.mark.parametrize("name,value", [
    ("threshold", float("nan")), ("threshold", "high"), ("threshold", 2.0), ("model_sha256", object()),
])
def test_m4_r2_bad_model_details_cannot_break_the_audit(name, value):
    model = Recorder(0.9, 0.5, promoted=True)
    setattr(model, name, value)
    assessment, _ = run(*CALL, model=model)
    assert assessment.flow.status == "error" and assessment.route == "alert"
    json.dumps(assessment.to_dict(), allow_nan=False)


def test_m4_r3_gate_without_flowlr_does_not_load_training_code():
    import subprocess
    import sys
    from pathlib import Path
    root = Path(__file__).resolve().parents[2]
    code = ("import sys; sys.path.insert(0, 'src'); import pipeline.gate_detector; "
            "print('classifier.flow_lr' in sys.modules, 'scipy.stats' in sys.modules)")
    out = subprocess.run([sys.executable, "-c", code], cwd=root, capture_output=True, text=True)
    assert out.stdout.split()[0] == "False", out.stderr
