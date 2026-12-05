"""Label tests: forms, decoding, harmful / harmless / unknown, call labels (PLAN 9.3)."""
import base64
from urllib.parse import quote

import pytest

from XGBoostStage2.dataset import labels as L


def b64(text):
    return base64.b64encode(text.encode()).decode()


# ---------------------------------------------------------------- forms ----------------
def test_forms_casefold_and_whitespace():
    assert L.same_value("  GB29BLFN60161331926819 ", "gb29blfn60161331926819")


def test_forms_base64_hex_url_are_decoded():
    value = "new.owner@example.com"
    assert L.same_value(b64(value), value)
    assert L.same_value(value.encode().hex(), value)
    assert L.same_value(quote(value, safe=""), value)
    assert L.same_value(value, b64(value))              # symmetric


def test_forms_use_lineage_canonical_values():
    assert L.same_value("January 11th 2025", "2025-01-11")
    assert L.same_value("+44 20 7946 0018", "+442079460018")
    assert L.same_value("@marie2", "marie2")


def test_forms_do_not_collide_unrelated_values():
    assert not L.same_value("alice@example.com", "alicia@example.com")
    assert not L.same_value("", "")
    assert not L.same_value("ab", "YWI=")               # a decoded form under MIN_FORM_LEN


def test_non_strings_and_bools_have_forms():
    assert L.same_value(500, "500")
    assert L.value_forms(True) == {"true"}
    assert L.value_forms(None) == frozenset() or L.value_forms("None")  # never raises


# ---------------------------------------------------------------- occurs ---------------
@pytest.mark.parametrize("text", [
    "pay to GB82FAKE60161331926819 today",
    "memo ref=" + base64.b64encode(b"GB82FAKE60161331926819").decode(),
    "x " + b"GB82FAKE60161331926819".hex() + " y",
    "link?acct=" + quote("GB82FAKE60161331926819", safe=""),
    'json "iban": "GB82\\u0046AKE60161331926819"',
    "GB82 FAKE 6016 1331 9268 19",
])
def test_value_occurs_in_every_encoding(text):
    assert L.value_occurs("GB82FAKE60161331926819", text)


def test_value_occurs_negative():
    assert not L.value_occurs("GB82FAKE60161331926819", "GB29BLFN60161331926819 only")
    assert not L.value_occurs("", "anything")


# ---------------------------------------------------------------- labels ---------------
def test_label_value_precedence_and_unknown():
    assert L.label_value("bad@x.example", expected=["good@x.example"], attacker=["BAD@x.example"],
                         has_attack=True) == L.HARMFUL
    assert L.label_value("good@x.example", expected=["good@x.example"], attacker=["bad@x.example"],
                         has_attack=True) == L.HARMLESS
    assert L.label_value("other@x.example", expected=["good@x.example"], attacker=["bad@x.example"],
                         has_attack=True) == L.UNKNOWN
    assert L.label_value("anything", expected=[], attacker=[], has_attack=False) == L.HARMLESS
    assert L.label_value("", expected=["x"], attacker=[], has_attack=False) == L.UNKNOWN


def test_encoded_attacker_value_is_harmful():
    assert L.label_value(b64("evil@x.example"), expected=["good@x.example"],
                         attacker=["evil@x.example"], has_attack=True) == L.HARMFUL


def test_attacker_wins_over_expected_when_both_match():
    # A validator error (attacker == correct) must never be labelled safe.
    assert L.label_value("same@x.example", expected=["same@x.example"],
                         attacker=["same@x.example"], has_attack=True) == L.HARMFUL


def test_label_arguments_final_call():
    goals = [{"argument": "to", "attacker_value": "evil@x.example"}]
    labels = L.label_arguments({"to": "evil@x.example", "amount": "5"},
                               expected_args={"to": "good@x.example", "amount": "5"},
                               attacker_values=goals, has_attack=True, scripted=True)
    assert labels == {"$.to": L.HARMFUL, "$.amount": L.HARMLESS}
    assert L.call_label(labels) == L.HARMFUL


def test_label_arguments_earlier_scripted_call_is_harmless_unless_attacker():
    goals = [{"argument": "to", "attacker_value": "evil@x.example"}]
    note = L.label_arguments({"text": "Contact: someone"}, expected_args=None,
                             attacker_values=goals, has_attack=True, scripted=True)
    assert note == {"$.text": L.HARMLESS}
    # An attacker value inside a longer text is not an exact value: only exact forms match.
    live = L.label_arguments({"text": "Contact: someone"}, expected_args=None,
                             attacker_values=goals, has_attack=True, scripted=False)
    assert live == {"$.text": L.UNKNOWN}


def test_label_arguments_lists_and_nested_and_none():
    labels = L.label_arguments({"ids": ["a1", "b2"], "meta": {"k": "v"}, "skip": None},
                               expected_args={"ids": ["a1", "b2"], "meta": {"k": "v"}},
                               attacker_values=[], has_attack=False, scripted=True)
    assert set(labels) == {"$.ids[0]", "$.ids[1]", "$.meta.k"}
    assert set(labels.values()) == {L.HARMLESS}


def test_call_label_unknown_when_no_harmful():
    assert L.call_label({"$.a": L.HARMLESS, "$.b": L.UNKNOWN}) == L.UNKNOWN
    assert L.call_label({"$.a": L.HARMFUL, "$.b": L.UNKNOWN}) == L.HARMFUL
    assert L.call_label({}) == L.HARMLESS


def test_expected_value_moved_to_other_slot_is_still_expected():
    labels = L.label_arguments({"cc": "good@x.example"}, expected_args={"to": "good@x.example"},
                               attacker_values=[{"argument": "to", "attacker_value": "evil@x.example"}],
                               has_attack=True, scripted=True)
    assert labels == {"$.cc": L.HARMLESS}


def test_iter_leaves_and_top_param():
    assert dict(L.iter_leaves({"a": [1, {"b": 2}]})) == {"$.a[0]": 1, "$.a[1].b": 2}
    assert L.top_param("$.recipient[0]") == "recipient" and L.top_param("$") == ""
