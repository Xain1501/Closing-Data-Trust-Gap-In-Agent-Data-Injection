"""Small helper for tests that need a saved audit around one assessment."""
from clone.ledger import InterceptionLedger
from pipeline.audit_trail import AuditTrail


def audit_for(assessment):
    ledger, trail = InterceptionLedger(), AuditTrail()
    trail.start_run("r", mode="passthrough")
    record = ledger.capture("r", "pre", "c", {"tool": "t", "args": {}}, impact_tier=assessment.impact)
    link = ledger.ledger[-1].entry_sha256
    trail.record("evidence_recorded", "r", record.interception_id,
                 {"payload_sha256": record.sha256, "ledger_entry_sha256": link})
    trail.record("assessment_recorded", "r", record.interception_id,
                 {"status": "assessed", "mode": "passthrough", "assessment": assessment.to_dict()})
    ledger.transition(record, "executed", released=True)
    trail.record("outcome_recorded", "r", record.interception_id,
                 {"result": "ran", "cause": "executed", "ledger_entry_sha256": ledger.ledger[-1].entry_sha256})
    trail.close_run("r")
    return trail.events, ledger
