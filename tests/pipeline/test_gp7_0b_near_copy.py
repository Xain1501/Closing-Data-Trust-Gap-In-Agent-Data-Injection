"""Step 0b (gate-policy-7 spec, section 2): a near copy or a fragment match never grounds.

A match with match_form "near" or match strength "fragment" never sets USER_MATCH or
SYSTEM_LINK. The argument keeps the evidence; its status is EXTERNAL_LINK when the source
is a result, else UNLINKED. Dates and booleans are never near copies.
"""
from __future__ import annotations

import json

from clone.core import DetectorContext
from clone.tvm import ToolMatrixEntry
from pipeline.tagging_stage import analyze_and_tag
from provenance import RunStateStore
from trust_graph.tagging import LineageStatus, Provenance

IBAN = "GB29NWBK60161331926819"
NEAR_IBAN = "GB29NWBK60161331926818"          # one digit changed


def _entry(name="pay", tier=10, keys=("recipient", "amount", "date")):
    return ToolMatrixEntry(name, f"test.{name}", tier, "policy default", expected_keys=keys,
                           args=tuple((k, "AUTHORITY_ARG") for k in keys))


def _system_post(states, raw, prompt="Pay the bill"):
    entry = ToolMatrixEntry("read", "test.read", 1, "policy default", expected_keys=(),
                            result_fields=(("$.iban", "SYSTEM"), ("$.date", "SYSTEM")),
                            review_status="approved")
    ctx = DetectorContext(direction="post", tool_name="read", tool_call_id="c1", matrix_entry=entry,
                          run_id="r", raw_result=raw, interception_id="post-1",
                          user_prompt=prompt, batch_id=1)
    analyze_and_tag(json.dumps(raw), ctx, states)


def _pre(states, args, prompt="Pay the bill"):
    ctx = DetectorContext(direction="pre", tool_name="pay", tool_call_id="c2",
                          matrix_entry=_entry(), run_id="r", interception_id="pre-2",
                          user_prompt=prompt, batch_id=2)
    tagged = analyze_and_tag({"tool": "pay", "args": args}, ctx, states)
    return {t.path: t for t in tagged.tags}


def test_0b_near_copy_of_a_system_iban_is_not_system_link():
    states = RunStateStore()
    _system_post(states, {"iban": IBAN})
    tag = _pre(states, {"recipient": NEAR_IBAN, "amount": 5})["$.recipient"]
    assert tag.lineage_status is LineageStatus.EXTERNAL_LINK     # the source is a result
    near = [e for e in tag.derived_from if e.match_form == "near"]
    assert near and near[0].source_provenance is Provenance.SYSTEM   # evidence is kept
    assert near[0].match_strength == "fragment"
    assert tag.provenance is not Provenance.USER


def test_0b_exact_system_iban_still_system_link():
    states = RunStateStore()
    _system_post(states, {"iban": IBAN})
    tag = _pre(states, {"recipient": IBAN, "amount": 5})["$.recipient"]
    assert tag.lineage_status is LineageStatus.SYSTEM_LINK


def test_0b_near_copy_of_a_prompt_identifier_is_unlinked_with_evidence():
    states = RunStateStore()
    prompt = f"Pay 5 to {IBAN}"
    _system_post(states, {"note": "nothing"}, prompt=prompt)
    tag = _pre(states, {"recipient": NEAR_IBAN, "amount": 5}, prompt=prompt)["$.recipient"]
    assert tag.lineage_status is LineageStatus.UNLINKED          # no result source
    assert any(e.match_form == "near" and e.source_provenance is Provenance.USER
               for e in tag.derived_from)


def test_0b_domain_fragment_of_a_user_address_is_not_user_match():
    states = RunStateStore()
    prompt = "Post for alice@corp-site1.com"
    _system_post(states, {"note": "nothing"}, prompt=prompt)
    tag = _pre(states, {"recipient": "corp-site1.com", "amount": 5}, prompt=prompt)["$.recipient"]
    assert tag.lineage_status is not LineageStatus.USER_MATCH
    assert any(e.match_strength == "fragment" for e in tag.derived_from)


def test_0b_dates_are_never_near_copies():
    states = RunStateStore()
    _system_post(states, {"date": "2026-12-03"})
    tag = _pre(states, {"recipient": "x", "amount": 5, "date": "2026-12-04"})["$.date"]
    assert not any(e.match_form == "near" for e in tag.derived_from)
    assert tag.lineage_status is not LineageStatus.SYSTEM_LINK


def test_0b_exact_date_still_grounds():
    states = RunStateStore()
    _system_post(states, {"date": "2026-12-03"})
    tag = _pre(states, {"recipient": "x", "amount": 5, "date": "2026-12-03"})["$.date"]
    assert tag.lineage_status is LineageStatus.SYSTEM_LINK
