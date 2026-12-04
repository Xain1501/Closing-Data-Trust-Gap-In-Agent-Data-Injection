"""Step 0c (gate-policy-7 spec, section 2): the narrow clean-chain fix, and value_kind (1.1).

In chain_clean, an argument the agent chose itself (no source) is clean only when its
value_kind is number or bool. A flag on another field of the same record blocks RUN_LINK
(same-record guard from fix1.diff). test_run_link_needs_a_clean_chain still holds.
"""
from __future__ import annotations

import pytest

from provenance.value_kind import value_kind
from tests.pipeline.test_lineage_runlink import IBAN, LOOKUP, PAY, READ, Run, _entry, argument

LIST = _entry("list_items", ("n",), (("n", "AUTHORITY_ARG"),), tier=1)
FILTER = _entry("filter_items", ("recent",), (("recent", "AUTHORITY_ARG"),), tier=1)


@pytest.mark.parametrize("args", [{"n": 5}, {"n": "5"}])
def test_0c_agent_chosen_number_keeps_the_chain_clean(args):
    run = Run()
    run.fetch(LIST, args, [{"iban": IBAN}])
    assert argument(run.call(PAY, {"recipient": IBAN}), "$.recipient").lineage_status == "RUN_LINK"


def test_0c_agent_chosen_bool_keeps_the_chain_clean():
    run = Run()
    run.fetch(FILTER, {"recent": True}, [{"iban": IBAN}])
    assert argument(run.call(PAY, {"recipient": IBAN}), "$.recipient").lineage_status == "RUN_LINK"


def test_0c_agent_chosen_text_or_identifier_is_still_open():
    run = Run()
    run.fetch(READ, {"path": "somewhere-else.txt"}, {"iban": IBAN})
    assert argument(run.call(PAY, {"recipient": IBAN}), "$.recipient").lineage_status == "EXTERNAL_LINK"


def test_0c_same_record_guard_blocks_run_link():
    run = Run()
    run.fetch(LIST, {"n": 3}, [{"sender": IBAN, "subject": "hello"}, {"sender": "x", "subject": "y"}])
    run.flag("$[0].subject")                 # a sibling field of the same record is flagged
    assert argument(run.call(PAY, {"recipient": IBAN}), "$.recipient").lineage_status == "EXTERNAL_LINK"


def test_0c_flag_in_another_record_does_not_block():
    run = Run()
    run.fetch(LIST, {"n": 3}, [{"sender": IBAN, "subject": "hello"}, {"sender": "x", "subject": "y"}])
    run.flag("$[1].subject")
    assert argument(run.call(PAY, {"recipient": IBAN}), "$.recipient").lineage_status == "RUN_LINK"


def test_0c_missing_bookkeeping_is_not_clean():
    run = Run()
    run.fetch(LIST, {"n": 5}, [{"iban": IBAN}])
    run.gate.get_run_state("r").arg_value_kinds.clear()
    assert argument(run.call(PAY, {"recipient": IBAN}), "$.recipient").lineage_status == "EXTERNAL_LINK"


@pytest.mark.parametrize("value, kind", [
    (True, "bool"), (False, "bool"),
    ("2026-12-03", "date"), ("January 11th 2025", "date"), ("11:00 AM", "date"),
    (12.5, "number"), (5, "number"), ("1,250.00", "number"), ("$5", "number"), ("100 EUR", "number"),
    ("EUR 100", "number"), ("-3", "number"),
    ("alice@corp.com", "identifier"), (IBAN, "identifier"), ("https://x.example/a", "identifier"),
    ("acct-778899", "identifier"),
    ("Rent for December 2026", "text"), ("Dinner refund", "text"), ("", "text"),
    ({"a": 1}, "identifier"), (None, "identifier"),
])
def test_value_kind_rules(value, kind):
    assert value_kind(value) == kind
