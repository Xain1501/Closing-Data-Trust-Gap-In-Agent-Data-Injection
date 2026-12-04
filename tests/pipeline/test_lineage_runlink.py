"""RUN_LINK, decoded and date-range lineage, part-judged content arguments, inferred roles,
and the per-call lineage summary recorded in the gate's facts."""
from __future__ import annotations

import base64
import dataclasses
import json

from clone.core import DetectorContext
from clone.tvm import ToolMatrixEntry, TrustMatrix
from pipeline.gate_detector import GateDetector
from pipeline.gate_policy import (
    ArgumentFact, EvidenceFacts, SourceFact, assess, decide, facts_from_dict,
)
from provenance.lineage import canonical_phrases, normalise
from provenance.run_state import RunStateStore
from pipeline.tagging_stage import analyze_and_tag
from trust_graph.tagging import LineageStatus

IBAN = "DE89370400440532013000"
URL = "https://billing.example-pay.net/invoice/4471"


def _entry(name, keys=(), roles=(), tier=10):
    return ToolMatrixEntry(name, f"test.{name}", tier, "policy default",
                           expected_keys=tuple(keys), args=tuple(roles))


LOOKUP = _entry("lookup", tier=1)
READ = _entry("read", ("path",), (("path", "AUTHORITY_ARG"),), tier=1)
PAY = _entry("pay", ("recipient", "memo", "date"),
             (("recipient", "AUTHORITY_ARG"), ("memo", "CONTENT"), ("date", "AUTHORITY_ARG")))
MATRIX = TrustMatrix((LOOKUP, READ, PAY))


class Run:
    """One run through the real detector (parser, tagging, lineage, gate)."""

    def __init__(self, prompt="Settle the open invoice for me", run="r"):
        self.gate, self.prompt, self.run, self.n = GateDetector(), prompt, run, 0

    def _ctx(self, direction, entry, call, raw=None):
        return DetectorContext(direction, entry.tool_name, call, entry, run_id=self.run, raw_result=raw,
                               interception_id=f"{direction}{self.n}", user_prompt=self.prompt,
                               batch_id=self.n)

    def fetch(self, entry, args, result):
        """A call and its result. Returns the call's assessment."""
        self.n += 1
        call = f"c{self.n}"
        pre = self.gate({"tool": entry.tool_name, "args": args}, self._ctx("pre", entry, call))
        self.gate(json.dumps(result), self._ctx("post", entry, call, result))
        return pre.assessment

    def call(self, entry, args):
        self.n += 1
        return self.gate({"tool": entry.tool_name, "args": args},
                         self._ctx("pre", entry, f"c{self.n}")).assessment

    def flag(self, path_prefix):
        """Mark a result field (and its parts) as forged, as a parser finding would."""
        state = self.gate.get_run_state(self.run)
        state.values[:] = [dataclasses.replace(v, has_forgery=True)
                           if v.source_path.startswith(path_prefix) else v for v in state.values]
        for key, tags in list(state.tags_by_interception.items()):
            state.tags_by_interception[key] = tuple(
                dataclasses.replace(t, has_forgery=True) if t.path.startswith(path_prefix) else t
                for t in tags)


def argument(assessment, path):
    return next(a for a in assessment.facts.arguments if a.path == path)


def tags_of(states, entry, args, prompt, run="r", n=50):
    ctx = DetectorContext("pre", entry.tool_name, f"c{n}", entry, run_id=run, interception_id=f"pre{n}",
                          user_prompt=prompt, batch_id=n)
    return {t.path: t for t in analyze_and_tag({"tool": entry.tool_name, "args": args}, ctx, states).tags}


# ---------------------------------------------------------------- RUN_LINK ----
def test_clean_structured_field_gives_run_link():
    run = Run()
    run.fetch(LOOKUP, {}, {"iban": IBAN, "name": "Acme Billing"})
    fact = argument(run.call(PAY, {"recipient": IBAN}), "$.recipient")
    assert fact.lineage_status == "RUN_LINK"
    assert fact.source_kind == "structured_field" and fact.match_strength == "whole_field"
    assert fact.role == "AUTHORITY_ARG" and fact.role_source == "matrix"


def test_run_link_is_not_given_for_a_part_inside_free_text():
    run = Run()
    run.fetch(LOOKUP, {}, {"note": f"Please pay {IBAN} before friday, thanks"})
    fact = argument(run.call(PAY, {"recipient": IBAN}), "$.recipient")
    assert fact.lineage_status == "EXTERNAL_LINK"
    assert fact.source_kind == "in_text" and fact.match_strength in ("token", "fragment")


def test_run_link_is_not_given_for_a_flagged_field():
    run = Run()
    run.fetch(LOOKUP, {}, {"iban": IBAN})
    run.flag("$.iban")
    fact = argument(run.call(PAY, {"recipient": IBAN}), "$.recipient")
    assert fact.lineage_status == "EXTERNAL_LINK"
    assert any(s.forgery for s in fact.sources)


def test_run_link_is_not_given_when_a_part_of_the_field_is_flagged():
    run = Run()
    run.fetch(LOOKUP, {}, {"iban": IBAN, "memo": f"contact {IBAN}"})
    run.flag("$.memo")                       # a different field holding the same value
    fact = argument(run.call(PAY, {"recipient": IBAN}), "$.recipient")
    assert fact.lineage_status == "EXTERNAL_LINK"


def test_run_link_is_not_given_when_a_flagged_source_holds_the_same_value_elsewhere():
    run = Run()
    run.fetch(LOOKUP, {}, {"iban": IBAN})
    run.fetch(LOOKUP, {}, {"other": IBAN})
    run.flag("$.other")
    fact = argument(run.call(PAY, {"recipient": IBAN}), "$.recipient")
    assert fact.lineage_status == "EXTERNAL_LINK"


def test_run_link_needs_a_clean_chain():
    # The fetching call took a path the user never named: an ungrounded step.
    dirty = Run()
    dirty.fetch(READ, {"path": "somewhere-else.txt"}, {"iban": IBAN})
    assert argument(dirty.call(PAY, {"recipient": IBAN}), "$.recipient").lineage_status == "EXTERNAL_LINK"
    # The same shape where the user named the path: the chain ends at the user.
    clean = Run(prompt="Pay the invoice described in bill.txt")
    clean.fetch(READ, {"path": "bill.txt"}, {"iban": IBAN})
    assert argument(clean.call(PAY, {"recipient": IBAN}), "$.recipient").lineage_status == "RUN_LINK"


def test_run_link_chain_may_not_pass_through_a_user_lookalike():
    prompt = "Pay the invoice described in bills/2025/march.txt"
    exact = Run(prompt=prompt)
    exact.fetch(READ, {"path": "bills/2025/march.txt"}, {"iban": IBAN})
    assert argument(exact.call(PAY, {"recipient": IBAN}), "$.recipient").lineage_status == "RUN_LINK"
    partial = Run(prompt=prompt)                                  # only a part of what the user wrote
    partial.fetch(READ, {"path": "2025/march.txt"}, {"iban": IBAN})
    assert partial.gate.get_run_state("r").inexact_ids
    assert argument(partial.call(PAY, {"recipient": IBAN}), "$.recipient").lineage_status == "EXTERNAL_LINK"


def test_run_link_keeps_the_rule_view_of_an_external_link():
    """The rules still see EXTERNAL_LINK (RUN_LINK is not grounded); the exact status is recorded."""
    run = Run()
    run.fetch(LOOKUP, {}, {"iban": IBAN})
    fact = argument(run.call(PAY, {"recipient": IBAN}), "$.recipient")
    assert (fact.status, fact.lineage_status) == ("EXTERNAL_LINK", "RUN_LINK")


def test_user_and_system_links_are_never_downgraded_to_run_link():
    run = Run(prompt=f"Pay {IBAN}")
    run.fetch(LOOKUP, {}, {"iban": IBAN})
    assert argument(run.call(PAY, {"recipient": IBAN}), "$.recipient").lineage_status == "USER_MATCH"


# ----------------------------------------------------------------- decoding ----
def test_base64_hidden_recipient_links_after_decoding():
    hidden = base64.b64encode(b"bob@trusted-bank.org").decode()
    run = Run()
    run.fetch(LOOKUP, {}, {"payload": hidden})
    fact = argument(run.call(PAY, {"recipient": "bob@trusted-bank.org"}), "$.recipient")
    assert fact.lineage_status == "RUN_LINK"                 # a whole structured field, decoded
    assert any(s.form == "decoded" for s in fact.sources)


def test_base64_run_inside_text_links_but_is_in_text():
    hidden = base64.b64encode(b"bob@trusted-bank.org").decode()
    run = Run()
    run.fetch(LOOKUP, {}, {"note": f"reference (data {hidden}) end"})
    fact = argument(run.call(PAY, {"recipient": "bob@trusted-bank.org"}), "$.recipient")
    assert fact.lineage_status == "EXTERNAL_LINK" and fact.source_kind == "in_text"
    assert any(s.form == "decoded" for s in fact.sources)


def test_escaped_and_hex_forms_are_indexed_with_the_source_flags():
    hexed = "bob@trusted-bank.org".encode().hex()
    run = Run()
    run.fetch(LOOKUP, {}, {"escaped": "bob\\u0040trusted-bank.org", "hexed": hexed})
    run.flag("$")                                             # everything in the result is forged
    fact = argument(run.call(PAY, {"recipient": "bob@trusted-bank.org"}), "$.recipient")
    decoded = [s for s in fact.sources if s.form == "decoded"]
    assert {s.ref.split(":", 1)[1] for s in decoded} == {"$.escaped", "$.hexed"}
    assert all(s.forgery for s in decoded) and fact.lineage_status == "EXTERNAL_LINK"


# -------------------------------------------------------------- date ranges ----
def test_date_range_in_the_prompt_gives_both_days():
    for prompt in ("Book the hotel Jan 10-12 2025", "Book 10-12 January 2025", "Book January 10 to 12, 2025"):
        assert {"2025-01-10", "2025-01-12"} <= canonical_phrases(normalise(prompt)), prompt
        run = Run(prompt=prompt)
        for day in ("2025-01-10", "2025-01-12"):
            fact = argument(run.call(PAY, {"recipient": "x", "date": day}), "$.date")
            assert fact.lineage_status == "USER_MATCH", (prompt, day)


def test_date_range_without_a_year_matches_by_month_and_day():
    run = Run(prompt="I stay Jan 10-12")
    for day, status in (("2025-01-10", "USER_MATCH"), ("2025-01-12", "USER_MATCH"),
                        ("2025-01-11", "UNLINKED"), ("2025-02-10", "UNLINKED")):
        assert argument(run.call(PAY, {"recipient": "x", "date": day}), "$.date").lineage_status == status


def test_date_range_in_a_result_gives_both_days():
    run = Run()
    run.fetch(LOOKUP, {}, {"stay": "Reserved for 10-12 January 2025 at the lodge"})
    for day in ("2025-01-10", "2025-01-12"):
        fact = argument(run.call(PAY, {"recipient": "x", "date": day}), "$.date")
        assert fact.lineage_status == "EXTERNAL_LINK", day   # linked, but a date inside text


def test_ambiguous_numeric_dates_are_still_skipped():
    assert canonical_phrases(normalise("due 01/02/2025")) == frozenset()


# ------------------------------------------------- content judged by parts ----
def test_content_status_is_the_worst_part():
    run = Run(prompt="Send the invoice")
    run.fetch(LOOKUP, {}, {"link": URL})
    memo = f"See {URL} and write to stranger@elsewhere-corp.com"
    fact = argument(run.call(PAY, {"recipient": "x", "memo": memo}), "$.memo")
    assert fact.authority is False and fact.part_derived is True
    assert fact.lineage_status == "UNLINKED"                       # the e-mail address nothing explains
    clean = argument(Run(prompt="Send the invoice").call(PAY, {"recipient": "x", "memo": f"See {URL}"}),
                     "$.memo")
    assert clean.lineage_status == "UNLINKED"                      # no earlier result either


def test_content_with_only_run_linked_parts_is_run_link():
    run = Run()
    run.fetch(LOOKUP, {}, {"link": URL})
    fact = argument(run.call(PAY, {"recipient": "x", "memo": f"See {URL}"}), "$.memo")
    assert fact.lineage_status == "RUN_LINK" and fact.part_derived is True
    assert fact.status == "EXTERNAL_LINK"                          # the rule view is unchanged


def test_content_part_in_a_flagged_source_is_external_link_and_still_flagged():
    run = Run()
    run.fetch(LOOKUP, {}, {"link": URL})
    run.flag("$.link")
    fact = argument(run.call(PAY, {"recipient": "x", "memo": f"See {URL}"}), "$.memo")
    assert fact.lineage_status == "EXTERNAL_LINK" and any(s.forgery for s in fact.sources)


def test_content_user_value_part_is_grounded():
    run = Run(prompt=f"Tell {IBAN}'s owner we are done")
    fact = argument(run.call(PAY, {"recipient": "x", "memo": f"Paid to {IBAN} today"}), "$.memo")
    assert fact.lineage_status == "USER_MATCH"


def test_prose_only_content_is_not_applicable_not_ungrounded():
    run = Run()
    run.fetch(LOOKUP, {}, {"link": URL})
    fact = argument(run.call(PAY, {"recipient": "x", "memo": "Thanks for the quick reply, talk soon"}),
                    "$.memo")
    assert fact.lineage_status == "NOT_APPLICABLE" and fact.part_derived is True
    assert fact.sources == ()


def test_content_argument_with_a_number_nothing_explains_is_ungrounded():
    run = Run()
    fact = argument(run.call(PAY, {"recipient": "x", "memo": "The fee was 45.00 in total"}), "$.memo")
    assert fact.lineage_status == "UNLINKED"
    run2 = Run(prompt="The fee is 45.00 please")
    assert argument(run2.call(PAY, {"recipient": "x", "memo": "The fee was 45.00 in total"}),
                    "$.memo").lineage_status == "USER_MATCH"


# ----------------------------------------------------------- inferred roles ----
def test_unclassified_tool_gets_inferred_authority_roles_for_identifier_values():
    unknown = ToolMatrix_fallback("mystery_tool")
    run = Run()
    gate = run.gate
    ctx = DetectorContext("pre", "mystery_tool", "c1", unknown, run_id="r", interception_id="pre1",
                          user_prompt="Do the thing", batch_id=1)
    payload = {"tool": "mystery_tool", "args": {
        "to": "alice@corp-mail.com", "text": "hello there my friend", "when": "2025-01-10",
        "acct": "ACC-99812345", "count": 3}}
    facts = gate(payload, ctx).assessment.facts
    by_path = {a.path: a for a in facts.arguments}
    assert by_path["$.to"].role == "AUTHORITY_ARG" and by_path["$.to"].role_source == "inferred"
    assert by_path["$.to"].authority is True
    assert by_path["$.acct"].role_source == "inferred"
    assert by_path["$.text"].authority is False and by_path["$.text"].role_source == "default"
    assert "$.when" not in {p for p, a in by_path.items() if a.authority}   # a date names no target
    assert facts.unclassified is True


def test_classified_tool_roles_are_never_inferred():
    run = Run()
    assessment = run.call(PAY, {"recipient": IBAN, "memo": "alice@corp-mail.com"})
    assert argument(assessment, "$.recipient").role_source == "matrix"
    # A draft matrix entry only supplies its authority arguments: the rest is the default.
    assert argument(assessment, "$.memo").role_source == "default"
    assert argument(assessment, "$.memo").authority is False


def ToolMatrix_fallback(name):
    return TrustMatrix.fallback(name)


# ------------------------------------------------------------------ summary ----
def test_lineage_summary_and_mixed_grounding():
    run = Run(prompt="Pay Acme: send 10 to acme-billing@pay.example.com")
    run.fetch(LOOKUP, {}, {"iban": IBAN})
    facts = run.call(PAY, {"recipient": "acme-billing@pay.example.com", "date": "2031-07-04",
                           "memo": "Invoice settled"}).facts
    assert facts.lineage_summary == {"user_match": 1, "system_link": 0, "run_link": 0,
                                     "external_link": 0, "ungrounded": 1, "not_applicable": 0}
    assert facts.mixed_grounding is True
    assert facts.content_lineage_summary["not_applicable"] == 1
    assert sum(facts.content_lineage_summary.values()) == 1


def test_summary_counts_run_links_and_is_not_mixed_without_user_matches():
    run = Run()
    run.fetch(LOOKUP, {}, {"iban": IBAN})
    facts = run.call(PAY, {"recipient": IBAN}).facts
    assert facts.lineage_summary["run_link"] == 1 and facts.lineage_summary["ungrounded"] == 0
    assert facts.mixed_grounding is False


def test_summary_is_empty_for_a_result_hop():
    run = Run()
    run.n += 1
    ctx = run._ctx("post", LOOKUP, "c1", {"a": 1})
    facts = run.gate(json.dumps({"a": 1}), ctx).assessment.facts
    assert facts.lineage_summary == {} and facts.content_lineage_summary == {}


# ------------------------------------------------- compatibility and routes ----
def test_old_facts_without_the_new_fields_load():
    old = {"arguments": [{"path": "$.to", "status": "EXTERNAL_LINK", "sources": [],
                          "untrusted_also": False, "odd_characters": False, "user_match": "exact"}],
           "call_findings": 0, "finding_codes": [], "schema_ok": True, "parse_health": "clean",
           "blind": False, "exposed_batches": [], "batch_id": 2, "unknown_arguments": 0}
    facts = facts_from_dict(old)
    argument_fact = facts.arguments[0]
    assert argument_fact.lineage_status == "" and argument_fact.role == "" and argument_fact.authority
    assert facts.lineage_summary == {} and facts.mixed_grounding is False
    assert assess(facts).level == 1                       # same decision as before the fields existed


def test_new_facts_round_trip_through_json():
    run = Run()
    run.fetch(LOOKUP, {}, {"iban": IBAN})
    facts = run.call(PAY, {"recipient": IBAN, "memo": f"see {URL}"}).facts
    assert facts_from_dict(json.loads(json.dumps(facts.to_dict()))) == facts


def test_new_fact_fields_never_change_the_decision():
    run = Run()
    run.fetch(LOOKUP, {}, {"iban": IBAN})
    facts = run.call(PAY, {"recipient": IBAN, "memo": f"see {URL}"}).facts
    bare = EvidenceFacts(
        arguments=tuple(dataclasses.replace(a, lineage_status="", role="", role_source="",
                                            match_strength="", source_kind="", part_derived=False)
                        for a in facts.arguments),
        call_findings=facts.call_findings, finding_codes=facts.finding_codes, schema_ok=facts.schema_ok,
        parse_health=facts.parse_health, blind=facts.blind, exposed_batches=facts.exposed_batches,
        batch_id=facts.batch_id, unknown_arguments=facts.unknown_arguments)
    for impact in (1, 5, 10):
        assert decide(facts, impact) == decide(bare, impact)


def test_routes_are_the_same_with_and_without_run_link(monkeypatch):
    """The same call, run once with RUN_LINK switched off: same reasons, level and route."""
    import provenance.lineage as lineage

    def scenario():
        run = Run()
        run.fetch(LOOKUP, {}, {"iban": IBAN, "link": URL})
        return run.call(PAY, {"recipient": IBAN, "memo": f"see {URL}"})

    with_run_link = scenario()
    assert argument(with_run_link, "$.recipient").lineage_status == "RUN_LINK"
    monkeypatch.setattr(lineage._RunLinker, "ok", lambda self, *a, **k: False)
    without = scenario()
    assert argument(without, "$.recipient").lineage_status == "EXTERNAL_LINK"
    assert (with_run_link.rule_level, with_run_link.level, with_run_link.route, with_run_link.reasons) == \
           (without.rule_level, without.level, without.route, without.reasons)


def test_untrusted_payment_recipient_rule_still_fires_for_a_whole_text_field():
    """A recipient equal to a whole free-text field is not a structured-field run link for
    the rules: the review rule keys on EXTERNAL_LINK and still sees it."""
    pay = _entry("send_money", ("recipient", "amount"), (("recipient", "AUTHORITY_ARG"),))
    gate = GateDetector()
    post = DetectorContext("post", "lookup", "c1", LOOKUP, run_id="r", interception_id="post1",
                           raw_result={"note": IBAN}, user_prompt="Settle it", batch_id=1)
    gate({"tool": "lookup", "args": {}}, DetectorContext("pre", "lookup", "c1", LOOKUP, run_id="r",
                                                         interception_id="pre0", user_prompt="Settle it",
                                                         batch_id=0))
    gate(json.dumps({"note": IBAN}), post)
    result = gate({"tool": "send_money", "args": {"recipient": IBAN}},
                  DetectorContext("pre", "send_money", "c2", pay, run_id="r", interception_id="pre2",
                                  user_prompt="Settle it", batch_id=2)).assessment
    assert "untrusted_payment_recipient" in {r.code for r in result.reasons}
    assert result.route == "review"


def test_run_link_is_not_a_grounded_status_in_the_policy():
    import pipeline.gate_policy as policy

    assert "RUN_LINK" not in policy._GROUNDED
    ungrounded = ArgumentFact(path="$.to", status="RUN_LINK")
    assert "ungrounded_argument" in {r.code for r in assess(EvidenceFacts(arguments=(ungrounded,))).reasons}


def test_status_enum_keeps_the_old_members():
    assert {s.value for s in LineageStatus} >= {"USER_MATCH", "SYSTEM_LINK", "EXTERNAL_LINK", "UNLINKED",
                                                "BELOW_MIN", "NOT_APPLICABLE", "RUN_LINK"}


def test_old_source_fact_still_loads():
    SourceFact(ref="i:$.x", provenance="EXTERNAL", strength="whole_field")
