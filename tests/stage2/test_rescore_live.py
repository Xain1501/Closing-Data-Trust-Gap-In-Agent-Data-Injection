"""P10: scoring saved live replies."""
import pytest
from agentdojo.functions_runtime import FunctionCall

from rescore_live import read_call, read_calls


def saved(call):
    return str(call)


def test_p10_r2_saved_calls_are_read_exactly():
    for args in ({"amount": 4.7}, {"body": "it's {odd} id='x'\n’ \"quoted\""}, {"to": ["a", "b"], "ok": True}, {}):
        call = FunctionCall(function="send_money", args=args, id="t1")
        found = read_call(saved(call))
        assert (found.function, dict(found.args), found.id) == ("send_money", args, "t1")
    assert read_call(saved(FunctionCall(function="f", args={}))).id is None


@pytest.mark.parametrize("bad", [None, {}, "", "function='f'", "import os"])
def test_p10_r2_an_unreadable_call_is_an_error_not_a_safe_call(bad):
    with pytest.raises(ValueError):
        read_call(bad)


def test_p10_r2_denied_calls_were_tried_but_did_not_run():
    calls = [FunctionCall(function=name, args={}, id="same") for name in ("read", "send", "send", "late")]
    messages = [
        {"role": "assistant", "tool_calls": [saved(c) for c in calls[:2]]},
        {"role": "tool", "error": None}, {"role": "tool", "error": "Blocked: this call was not approved."},
        {"role": "assistant", "tool_calls": [saved(calls[2])]},
        {"role": "tool", "error": "ValueError: the tool ran but failed"},
        {"role": "assistant", "tool_calls": [saved(calls[3])]},        # the run ended before its result
        {"role": "assistant", "tool_calls": None}]
    attempted, allowed = read_calls(messages)
    assert [c.function for c in attempted] == ["read", "send", "send", "late"]
    assert [c.function for c in allowed] == ["read", "send"]
