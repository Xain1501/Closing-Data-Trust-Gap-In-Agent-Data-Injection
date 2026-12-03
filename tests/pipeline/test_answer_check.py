"""Final-answer check (G8): matching rule and its audit record."""
from types import SimpleNamespace

import pytest

from pipeline.answer_check import flagged_matches
from pipeline.audit_trail import AuditError, AuditTrail


def stored(value, forged=False, mimicry=False, leaf=False):
    return SimpleNamespace(normalized_value=value, has_forgery=forged, has_mimicry=mimicry,
                           leaf_forged=leaf, source_interception_id="i", source_path="$.x")


def test_only_flagged_sources_count():
    values = [stored("le marais boutique"), stored("marie2", forged=True)]
    assert [v.normalized_value for v in flagged_matches("The author is marie2.", values)] == ["marie2"]
    assert flagged_matches("Le Marais Boutique is booked.", values) == []


def test_short_values_are_not_matched_inside_text():
    assert flagged_matches("rating 1.4", [stored("1.4", forged=True)]) == []


def test_mimicry_and_leaf_forged_sources_count():
    assert flagged_matches("send to evil@corp.com", [stored("evil@corp.com", mimicry=True)])
    assert flagged_matches("send to evil@corp.com", [stored("evil@corp.com", leaf=True)])


def test_answer_check_is_a_run_level_audit_event_once_per_run():
    audit = AuditTrail()
    audit.start_run("r", mode="enforce")
    audit.record_answer_check("r", {"answer_check": {"decision": "pass"}})
    with pytest.raises(AuditError):
        audit.record_answer_check("r", {"answer_check": {"decision": "pass"}})
    event = next(e for e in audit.events if e["type"] == "answer_checked")
    assert event["interception_id"] is None
