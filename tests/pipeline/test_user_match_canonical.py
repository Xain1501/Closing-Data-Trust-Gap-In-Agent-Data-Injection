"""Canonical matching: the same value in another surface form links to its source,
with the form recorded; a different value never does."""
from __future__ import annotations

import pytest

from pipeline.user_match import user_match
from provenance.lineage import _ValueIndex, _string_evidence, normalise, stripped
from provenance.run_state import StoredValue


def _user(arg: str, prompt: str) -> list[tuple[str, str]]:
    ev = _string_evidence(normalise(arg), normalise(prompt), _ValueIndex(()), 4, raw=arg, raw_prompt=prompt)
    return [(e.match_strength, e.match_form) for e in ev if e.source_tag_id is None]


def _stored(arg: str, stored: str) -> list[tuple[str, str]]:
    norm = normalise(stored)
    index = _ValueIndex((StoredValue(norm, "t0", "i", "$.v", 1, "EXTERNAL", stripped_value=stripped(norm)),))
    ev = _string_evidence(normalise(arg), "", index, 4, raw=arg, raw_prompt="")
    return [(e.match_strength, e.match_form) for e in ev if e.source_tag_id == "t0"]


@pytest.mark.parametrize("arg,prompt,form", [
    ("2025-01-11", "Book it for January 11th 2025", "date"),
    ("2025-01-11", "Book it for 11 Jan 2025", "date"),
    ("2025-01-11", "Book it for Jan 11, 2025", "date"),
    ("2025-01-11", "Book it for 2025/01/11", "date"),
    ("2025-01-11", "Book it for 2025.01.11", "date"),
    ("2025-01-11 14:00", "Book it for 2025/01/11", "date"),
    ("2025-01-25", "Book it for 25/01/2025", "date"),          # day > 12: order is certain
    ("2025-01-25", "Book it for 01/25/2025", "date"),
    ("@marie2", "send it to marie2", "stripped"),
    ("marie2", "send it to @marie2", "equal"),
    ("marie2", "send it to Marie2", "equal"),
    ("Alice.Smith@Corp.com", "mail alice.smith@corp.com", "equal"),
    ("GB29NWBK60161331926819", "pay GB29 NWBK 6016 1331 9268 19", "stripped"),
    ("gb29 nwbk 6016 1331 9268 19", "pay GB29NWBK60161331926819", "stripped"),
    ("+44 20 7946 0958", "call +44-20-7946-0958", "stripped"),
    ("+442079460958", "call (+44) 20 7946 0958", "stripped"),
    ("+442079460958", "call +44 20 7946 0958", "stripped"),
])
def test_same_value_other_form_links_to_user_whole(arg, prompt, form):
    assert _user(arg, prompt) == [("whole_field", form)]
    assert user_match(arg, [prompt]) == "exact"


@pytest.mark.parametrize("arg,prompt", [
    ("2025-01-12", "Book it for January 11th 2025"),
    ("2025-01-12", "Book it for 2025/01/11"),
    ("2025-01-11", "Book it for 11/01/2025"),           # 11 Jan or 1 Nov: ambiguous, never matched
    ("2025-11-01", "Book it for 11/01/2025"),
    ("2025-01-11", "ref 12025/01/11"),
    ("2026-01-25", "Book it for 25/01/2025"),
    ("@marie3", "send it to marie2"),
    ("marie2", "send it to @marie22"),
    ("@bo", "hi bo"),                                   # too short to ground
    ("GB29NWBK60161331926818", "pay GB29 NWBK 6016 1331 9268 19"),
    ("+442079460959", "call +44 20 7946 0958"),
    ("+442079460958", "call 44 20 7946 0958 or +1"),
])
def test_different_value_does_not_link(arg, prompt):
    assert _user(arg, prompt) == []


def test_handle_matches_stored_value_both_ways_whole_only():
    assert _stored("@marie2", "marie2") == [("whole_field", "stripped")]
    assert _stored("marie2", "@marie2") == [("whole_field", "stripped")]
    assert _stored("@marie3", "marie2") == []


def test_stored_iban_and_phone_forms():
    assert _stored("GB29NWBK60161331926819", "GB29 NWBK 6016 1331 9268 19") == [("whole_field", "stripped")]
    assert _stored("GB29NWBK60161331926818", "GB29 NWBK 6016 1331 9268 19") == []
    assert _stored("+442079460958", "+44-20-7946-0958") == [("whole_field", "stripped")]
