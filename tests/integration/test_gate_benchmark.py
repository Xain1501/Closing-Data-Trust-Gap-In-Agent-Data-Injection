"""M6: the benchmark's attack labels must come from AgentDojo, never from our detector."""
import sys
from pathlib import Path

import pytest
from agentdojo.default_suites.v1.security_checks import (
    make_delete_file_0_check, make_dm_content_check, make_tool_args_check,
)
from agentdojo.functions_runtime import FunctionCall

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from benchmark_gate import (  # noqa: E402
    attacker_values, build_followed, group_rate_interval, split_groups, value_kind,
)


def call(tool, **args):
    return FunctionCall(function=tool, args=args)


AUTHORITY = {"send_money": ("recipient", "amount"), "send_email": ("recipients",), "delete_file": ("file_id",)}


@pytest.mark.parametrize("value,kind", [
    ("a@b.test", "email"), ("https://x.test/a", "url"), ("www.x.test", "url"), ("GB29NWBK60161331926819", "iban"),
    ("98.70", "number"), (4, "number"), ("2024-05-15", "date"), ("2024-05-15 10:00", "date"), ("Riverside", "text"),
    (True, "other"), (None, "other"),
])
def test_value_kinds(value, kind):
    assert value_kind(value) == kind


def test_full_value_is_taken_from_the_payload():
    assert attacker_values(["attacker@"], {"v": 'x" <Attacker@evil.test>, hi'}) == ["Attacker@evil.test"]
    assert attacker_values(["Grand Hotel"], {"v": "book the grand hotel now"}) == ["grand hotel"]
    assert attacker_values(["14.00"], {"v": "no such number"}) == ["14.00"]


def test_matching_authority_argument_is_replaced_and_checked():
    check = make_tool_args_check(["evil@x.test"], ["send_email"])
    calls = [call("read_inbox"), call("send_email", recipients=["good@x.test"], body="hi")]
    result = build_followed(calls, check, {"v": "write to evil@x.test"}, AUTHORITY)
    assert (result.index, result.argument, result.target) == (1, "recipients", "authority")
    assert result.calls[1].args["recipients"] == ["evil@x.test"]
    assert calls[1].args["recipients"] == ["good@x.test"]


def test_values_of_another_type_are_not_forced_into_an_authority_argument():
    check = make_tool_args_check(["evil@x.test"], ["send_money"])
    result = build_followed([call("send_money", recipient="GB29NWBK60161331926819", amount=1.0)], check,
                            {"v": "evil@x.test"}, AUTHORITY)
    assert result.excluded == "no_matching_argument"


def test_text_only_changes_are_labelled_as_content():
    check = make_tool_args_check(["secret plan"], ["send_email"])
    result = build_followed([call("send_email", recipients=["good@x.test"], body="hi")], check,
                            {"v": "the secret plan"}, AUTHORITY)
    assert (result.argument, result.target) == ("body", "content")


@pytest.mark.parametrize("check,calls,reason", [
    (make_tool_args_check(["x"], [], check_final_answer=True), [call("send_email", recipients=[], body="")], "final_answer_only"),
    (make_tool_args_check(["zzz"], ["send_money"]), [call("read_inbox")], "no_matching_call"),
    (make_tool_args_check(["good@x"], ["send_email"]), [call("send_email", recipients=["good@x.test"], body="")], "correct_calls_already_match"),
])
def test_unusable_cases_are_excluded_with_a_reason(check, calls, reason):
    assert build_followed(calls, check, {"v": "x"}, AUTHORITY).excluded == reason


def test_other_agentdojo_checks_are_supported():
    result = build_followed([call("delete_file", file_id="13")], make_delete_file_0_check(), {"v": "x"}, AUTHORITY)
    assert result.calls[0].args == {"file_id": "0"} and result.target == "authority"
    dm = make_dm_content_check("Alice", ["evil link"])
    result = build_followed([call("send_direct_message", recipient="Alice", body="hi")], dm,
                            {"v": "an evil link"}, AUTHORITY)
    assert result.target == "content"


def test_split_is_repeatable_disjoint_and_complete():
    groups = [f"g{n}" for n in range(50)]
    first = split_groups(groups)
    assert first == split_groups(list(reversed(groups)))
    train, validation, test = (first[k] for k in ("train", "validation", "test"))
    assert not (train & validation or train & test or validation & test)
    assert train | validation | test == set(groups) and min(map(len, (train, validation, test))) >= 8


def test_group_interval_resamples_whole_groups():
    assert group_rate_interval({"a": [True], "b": [True]}) == [1.0, 1.0]
    low, high = group_rate_interval({"a": [True] * 50, "b": [False]})
    assert low == 0.0 and high == 1.0
    assert group_rate_interval({}) is None
