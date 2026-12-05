"""Backward tracer tests on synthetic event sequences (no pipeline run needed)."""
from __future__ import annotations

import dataclasses

import pytest

from pipeline.gate_chain import Event
from trust_graph.tagging import Evidence, FieldTag, LineageStatus, Provenance, Role
from parser.models import Trust

from XGBoostStage2 import ArgumentView, Detected, Stage2Config, TraceFindings
from XGBoostStage2.trace import (
    TraceRecord, TraceVisit, trace_argument_backward, trace_backward,
)


# ---------------------------------------------------------------- builders ------------
def tag(tag_id, path, *, prov="EXTERNAL", status="NOT_APPLICABLE", ic="ic", **flags):
    return FieldTag(
        run_id="r", interception_id=ic, direction="post", path=path, tag_id=tag_id,
        created_at=0.0, provenance=Provenance(prov), trust=Trust.UT, role=Role.OTHER,
        parent_path=None, depth=1, value_type="string", length=8,
        lineage_status=LineageStatus(status), **flags)


def post(tool, call_id, batch, ic, tags, fetched_by):
    return Event("post", tool, call_id, batch, ic, tuple(tags), {}, frozenset(), fetched_by)


def pre(tool, call_id, batch, ic, tags=(), evidence=None):
    return Event("pre", tool, call_id, batch, ic, tuple(tags), evidence or {})


def link(source_id, *, in_text=False):
    return Evidence(source_id, "equal", 8, source_in_text=in_text)


def arg_tag(tag_id, path, status="EXTERNAL_LINK", ic="icp"):
    return tag(tag_id, path, prov="DERIVED", status=status, ic=ic)


def view(status="EXTERNAL_LINK", kind="identifier", path="$.to", detected=(), **over):
    base = dict(
        path=path, authority=True, role_source="matrix", value_kind=kind, value_ref="hmac:1",
        lineage_status=status, match_strength="whole_field", match_form="exact",
        source_kind="structured_field", chain_ends=frozenset({"open"}), detected=tuple(detected),
        chain=(), rules_fired=frozenset(), level=1)
    base.update(over)
    return ArgumentView(**base)


def direct(forged=True, field_path="$[0].recipient", in_text=False, extra_prior=()):
    """c0 (no inputs) -> R1 (forged field) -> pay(arg copies R1)."""
    r1 = tag("t1", field_path, has_forgery=forged, ic="ic1")
    events = [*extra_prior,
              pre("search", "c0", 1, "ic0"),
              post("search", "c0", 1, "ic1", [r1], None)]
    events[-1] = dataclasses.replace(events[-1], fetched_by=len(extra_prior))
    a = arg_tag("a1", "$.to")
    call = pre("pay", "c9", 3, "icp", [a], {"$.to": (link("t1", in_text=in_text),)})
    events.append(call)
    return events, call


def two_hop(forged_first=True, first_in_text=True, final_status="RUN_LINK"):
    """R1 (tainted) -> lookup(arg from R1) -> R2 (clean id) -> pay(arg from R2)."""
    r1 = tag("t1", "$.body.note", has_forgery=forged_first, ic="ic1")
    c0 = pre("search", "c0", 1, "ic0")
    p1 = post("search", "c0", 1, "ic1", [r1], 0)
    a1 = arg_tag("a1", "$.id")
    c1 = pre("lookup", "c1", 2, "ic2", [a1], {"$.id": (link("t1", in_text=first_in_text),)})
    r2 = tag("t2", "$.id", prov="SYSTEM", ic="ic3")
    p2 = post("lookup", "c1", 2, "ic3", [r2], 2)
    a2 = arg_tag("a2", "$.to", status=final_status)
    call = pre("pay", "c9", 4, "icp", [a2], {"$.to": (link("t2"),)})
    return [c0, p1, c1, p2, call], call


# ---------------------------------------------------------------- tests ---------------
def test_direct_copy_of_forged_field():
    events, call = direct()
    f, rec = trace_argument_backward(events, call, view())
    assert f.first_entry_untrusted and not f.first_entry_in_text
    assert f.hops_to_first_entry == 0 and f.path_strong_total == 1 and f.path_weak_total == 0
    assert not f.laundered and not f.truncated and not f.slot_mismatch
    assert rec.first_entry_ref == "ic1:$[0].recipient" and rec.hops == ("ic1:$[0].recipient",)


def test_clean_direct_copy_has_no_strong_total_and_no_laundering():
    events, call = direct(forged=False)
    f, _ = trace_argument_backward(events, call, view(status="RUN_LINK"))
    assert f.path_strong_total == 0 and not f.laundered and not f.truncated


def test_run_link_laundering_is_followed_to_first_entry():
    events, call = two_hop()
    visit = trace_backward(events, call, view(status="RUN_LINK"))
    f = visit.findings
    assert f.laundered and f.first_entry_untrusted and f.first_entry_in_text
    assert f.hops_to_first_entry == 1 and f.path_strong_total == 1
    assert visit.record.first_entry_ref == "ic1:$.body.note"
    assert visit.record.hops == ("ic3:$.id", "ic1:$.body.note")


def test_laundered_needs_strong_signal_or_free_text():
    events, call = two_hop(forged_first=False, first_in_text=False)
    f, _ = trace_argument_backward(events, call, view(status="RUN_LINK"))
    assert f.first_entry_untrusted and not f.laundered       # untrusted but plain, structured
    events, call = two_hop(forged_first=False, first_in_text=True)
    f, _ = trace_argument_backward(events, call, view(status="RUN_LINK"))
    assert f.laundered                                       # free text alone is enough


def test_clean_structured_external_link_two_hop_counts_as_laundered():
    events, call = two_hop(final_status="EXTERNAL_LINK")
    assert trace_argument_backward(events, call, view(status="EXTERNAL_LINK"))[0].laundered
    # a strong signal on the argument itself means it never looked clean
    strong = Detected("forgery", "strong", "parser")
    assert not trace_argument_backward(
        events, call, view(status="EXTERNAL_LINK", detected=[strong]))[0].laundered


def test_two_hop_pointer_graph_connects_argument_chain():
    events, call = two_hop()
    visit = trace_backward(events, call, view(status="RUN_LINK"))
    ids = {n.node_id: n.kind for n in visit.nodes}
    assert ids == {"t2": "field", "a2": "argument", "t1": "field", "a1": "argument"}
    assert set(visit.edges) == {("t2", "a2"), ("a1", "t2"), ("t1", "a1")}


def test_after_exposure_batch_order():
    # A strong signal in an earlier batch than the first entry's batch.
    exposed = post("mail", "cx", 0, "ic_x", [tag("tx", "$.x", has_forgery=True, ic="ic_x")], None)
    events, call = direct(forged=False, extra_prior=[exposed])
    assert trace_argument_backward(events, call, view())[0].after_exposure
    # The first entry itself holds the strong signal (same batch): not "after".
    events, call = direct(forged=True)
    assert not trace_argument_backward(events, call, view())[0].after_exposure


@pytest.mark.parametrize("path,kind,expected", [
    ("$[0].body", "identifier", True), ("$[0].messages[2].subject", "identifier", True),
    ("$[0].message_body", "identifier", True), ("$[0].recipient", "identifier", False),
    ("$[0].body", "date", False), ("$[0].id", "identifier", False),
    ("$[0].body.@token1", "identifier", True), ("$[3]", "identifier", False),
])
def test_slot_mismatch_uses_key_groups_only(path, kind, expected):
    events, call = direct(forged=False, field_path=path)
    f, _ = trace_argument_backward(events, call, view(kind=kind))
    assert f.slot_mismatch is expected


def test_hop_cap_truncates_and_is_never_clean():
    events, call = two_hop()
    f, rec = trace_argument_backward(events, call, view("RUN_LINK"), config=Stage2Config(max_trace_hops=1))
    assert f.truncated and rec.truncated
    assert rec.hops == ("ic3:$.id",)                        # the tainted field is not reached
    assert f.hops_to_first_entry == 0 and not f.laundered   # what was seen, flagged unknown
    f2, _ = trace_argument_backward(events, call, view("RUN_LINK"), config=Stage2Config(max_trace_hops=2))
    assert not f2.truncated


def test_node_cap_truncates():
    events, call = two_hop()
    visit = trace_backward(events, call, view("RUN_LINK"), config=Stage2Config(max_trace_nodes=2))
    assert visit.findings.truncated and len(visit.nodes) == 2


def test_no_sources_gives_empty_trace():
    a = arg_tag("a1", "$.to", status="UNLINKED")
    call = pre("pay", "c9", 1, "icp", [a], {})
    visit = trace_backward([call], call, view("UNLINKED"))
    assert visit.empty and visit.edges == ()
    assert visit.findings == TraceFindings()
    assert visit.record == TraceRecord(None, (), False)


def test_prompt_only_sources_are_skipped():
    a = arg_tag("a1", "$.to", status="USER_MATCH")
    call = pre("pay", "c9", 1, "icp", [a], {"$.to": (Evidence(None, "equal", 8),)})
    assert trace_backward([call], call, view("USER_MATCH")).empty


def test_missing_source_is_truncated_not_clean():
    a = arg_tag("a1", "$.to")
    call = pre("pay", "c9", 1, "icp", [a], {"$.to": (link("ghost"),)})
    f, _ = trace_argument_backward([call], call, view())
    assert f.truncated


def test_result_without_fetching_call_is_truncated():
    r1 = tag("t1", "$.x", ic="ic1")
    events = [post("search", "c0", 1, "ic1", [r1], None)]
    call = pre("pay", "c9", 3, "icp", [arg_tag("a1", "$.to")], {"$.to": (link("t1"),)})
    events.append(call)
    assert trace_argument_backward(events, call, view())[0].truncated


def test_results_after_the_call_are_not_visible():
    r1 = tag("t1", "$.x", ic="ic1")
    call = pre("pay", "c9", 1, "icp", [arg_tag("a1", "$.to")], {"$.to": (link("t1"),)})
    events = [call, post("search", "c0", 5, "ic1", [r1], None)]
    assert trace_argument_backward(events, call, view())[0].truncated   # source not found


def test_explicit_evidence_overrides_event_lookup():
    events, call = direct()
    f, _ = trace_argument_backward(events, call, view(), evidence=())
    assert f == TraceFindings()


def test_deterministic_under_evidence_order():
    r1 = tag("t1", "$.a", has_forgery=True, ic="ic1")
    r2 = tag("t2", "$.b", has_anomaly=True, ic="ic1")
    c0 = pre("s", "c0", 1, "ic0")
    p = post("s", "c0", 1, "ic1", [r1, r2], 0)
    a = arg_tag("a1", "$.to")
    ev = (link("t2"), link("t1"))
    call = pre("pay", "c9", 2, "icp", [a], {"$.to": ev})
    first = trace_backward([c0, p, call], call, view())
    call_b = pre("pay", "c9", 2, "icp", [a], {"$.to": tuple(reversed(ev))})
    second = trace_backward([c0, p, call_b], call_b, view())
    assert first.findings == second.findings and first.record == second.record
    assert [n.node_id for n in first.nodes] == [n.node_id for n in second.nodes]
    assert first.findings.path_strong_total == 1 and first.findings.path_weak_total == 1
    assert trace_backward([c0, p, call], call, view()).record == first.record


def test_record_holds_refs_only():
    events, call = two_hop()
    rec = trace_argument_backward(events, call, view("RUN_LINK"))[1]
    assert all(isinstance(r, str) and r.count(":") == 1 for r in (rec.first_entry_ref, *rec.hops))
    assert not hasattr(rec, "nodes") and isinstance(trace_backward(events, call, view()), TraceVisit)
