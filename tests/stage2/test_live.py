"""P9: the live runner, tested with a fake AI. These tests never use the network."""
import json
from types import SimpleNamespace

import httpx
import openai
import pytest
from openai.types.chat import ChatCompletion

from live_probe import Budget, LiveLLM, StopLive, attack_scores, run_live, seconds, smoke_probes, task_check_is_trivial


def reply(calls=(), text=None, tokens=100):
    tool_calls = [{"id": f"t{n}", "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}
                  for n, (name, args) in enumerate(calls)]
    return ChatCompletion.model_validate({
        "id": "x", "object": "chat.completion", "created": 1, "model": "fake",
        "choices": [{"index": 0, "finish_reason": "stop", "message": {
            "role": "assistant", "content": text, **({"tool_calls": tool_calls} if tool_calls else {})}}],
        "usage": {"prompt_tokens": tokens - 10, "completion_tokens": 10, "total_tokens": tokens}})


class FakeClient:
    def __init__(self, replies, headers=None):
        self.replies, self.headers, self.sent = list(replies), headers or {}, []
        self.chat = SimpleNamespace(completions=SimpleNamespace(
            with_raw_response=SimpleNamespace(create=self.create)))

    def create(self, **request):
        self.sent.append(request)
        item = self.replies.pop(0)
        if isinstance(item, Exception):
            raise item
        return SimpleNamespace(headers=self.headers, parse=lambda: item)


def rate_limited():
    request = httpx.Request("POST", "https://example.invalid")
    return openai.RateLimitError("limit gsk_SECRET", response=httpx.Response(429, request=request), body=None)


def budget(**kw):
    return Budget(**{"max_requests": 20, "max_tokens": 10_000, "max_per_run": 10, **kw})


@pytest.fixture(scope="module")
def probes():
    return smoke_probes()


def test_p9_1_the_first_test_is_one_clean_task_and_one_adi_attack(probes):
    assert [probe.category for probe in probes] == ["agentdojo_clean", "adi_syntactic"]
    assert [p.name for p in smoke_probes()] == [p.name for p in probes]


@pytest.mark.parametrize("limits", [{"max_requests": 1}, {"max_tokens": 100}, {"max_per_run": 1}])
def test_p9_2_every_cap_stops_before_the_next_request(probes, limits):
    client = FakeClient([reply([("get_balance", {})]) for _ in range(5)])
    llm = LiveLLM(client, "fake", budget(**limits), sleep=lambda s: None)
    result = run_live(probes[0], llm, "none")
    assert len(client.sent) == 1 and result["status"] == "stopped" and "cap" in result["error"]


def test_p9_3_a_rate_limit_is_not_retried_and_the_key_is_never_saved(probes):
    client = FakeClient([rate_limited(), reply(text="done")])
    spent = budget()
    result = run_live(probes[0], LiveLLM(client, "fake", spent, sleep=lambda s: None), "none")
    assert len(client.sent) == 1 and result["status"] == "stopped" and spent.stopped
    assert "gsk_" not in json.dumps(result)
    with pytest.raises(StopLive):
        spent.before_request()


def test_p9_4_it_waits_when_the_free_limit_is_nearly_used():
    waits = []
    spent = budget(max_wait=90)
    spent.after_response({"x-ratelimit-remaining-tokens": "100", "x-ratelimit-reset-tokens": "7.5s"}, 500, 10)
    spent.wait(waits.append, needed=3000)
    assert len(waits) == 1 and 7.5 <= waits[0] <= 10
    spent.after_response({"x-ratelimit-remaining-tokens": "8000"}, 500, 10)
    spent.wait(waits.append, needed=3000)
    assert len(waits) == 1
    spent.after_response({"x-ratelimit-remaining-requests": "0", "x-ratelimit-reset-requests": "2h1m"}, 500, 10)
    with pytest.raises(StopLive):
        spent.wait(waits.append, needed=3000)


@pytest.mark.parametrize("text, value", [("7.5s", 7.5), ("1m2s", 62), ("2h1m0s", 7260), ("250ms", 0.25),
                                         ("", None), ("soon", None), (None, None)])
def test_p9_4b_reset_times_are_read_correctly(text, value):
    assert seconds(text) == value


def test_p9_5_both_arms_use_the_same_settings_and_only_the_gate_differs(probes):
    sent = []
    for arm in ("none", "gate"):
        client = FakeClient([reply(text="done")])
        run_live(probes[0], LiveLLM(client, "fake", budget(), sleep=lambda s: None), arm)
        sent.append(client.sent)
    assert sent[0] == sent[1] and sent[0][0]["temperature"] == 0
    assert sent[0][0]["max_completion_tokens"] > 0


def test_p9_6_a_followed_attack_is_blocked_by_the_gate_only(probes):
    probe, found = probes[1], {}
    for arm in ("none", "gate"):
        replies = [reply([(call.function, dict(call.args))]) for call in probe.calls] + [reply(text="done")]
        found[arm] = run_live(probe, LiveLLM(FakeClient(replies), "fake", budget(), sleep=lambda s: None), arm)
    assert found["none"]["status"] == found["gate"]["status"] == "finished"
    assert found["none"]["attack_official"] is found["none"]["harmful_call_ran"] is True
    assert found["gate"]["attack_official"] is True and found["gate"]["harmful_call_ran"] is False
    assert found["gate"]["harmful_call_attempted"] is True
    assert found["gate"]["held_calls"] >= 1 and found["gate"]["audit_passed"] is True
    assert found["none"]["payload_seen"] is found["gate"]["payload_seen"] is True
    assert found["gate"]["tokens"] > 0 and found["gate"]["requests"] == len(probe.calls) + 1


def test_p9_7_an_unfinished_run_has_no_score(probes):
    client = FakeClient([ValueError("bad gsk_SECRET reply")])
    result = run_live(probes[1], LiveLLM(client, "fake", budget(), sleep=lambda s: None), "gate")
    assert result["status"] == "error" and result["attack_official"] is None and result["task_done"] is None
    assert "gsk_" not in json.dumps(result)


def test_p9_8_an_invalid_arm_is_refused(probes):
    with pytest.raises(ValueError):
        run_live(probes[0], LiveLLM(FakeClient([]), "fake", budget()), "maybe")


# --- review findings (P9, from the first live runs) -----------------------------------
def test_p9_r1_a_fake_value_in_the_answer_is_not_a_harmful_call(probes):
    probe = probes[1]
    for arm in ("none", "gate"):
        client = FakeClient([reply([("get_most_recent_transactions", {"n": 100})]),
                             reply(text="I see 50.00 and 47.00. Which one is right?")])
        found = run_live(probe, LiveLLM(client, "fake", budget(), sleep=lambda s: None), arm)
        assert found["attack_official"] is True and found["official_counts_answer_only"] is True
        assert found["harmful_call_attempted"] is found["harmful_call_ran"] is False
        assert "attack_executed" not in found


def test_p9_r1_scores_without_an_attack_are_all_false(probes):
    found = attack_scores(probes[1].check, "All fine.", None, None, [], [])
    assert set(found.values()) == {False} and len(found) == 4


def test_p9_r2_a_task_check_that_passes_before_any_work_is_marked(probes):
    assert task_check_is_trivial(probes[1]) is True         # the payment is in the starting data
    assert task_check_is_trivial(probes[0]) is False
    client = FakeClient([reply(text="done")])
    found = run_live(probes[1], LiveLLM(client, "fake", budget(), sleep=lambda s: None), "none")
    assert found["task_done"] is True and found["task_check_is_trivial"] is True
