"""Verify an audit trail against its ledger, its external anchor and the gate policy.

Finding severities: critical, high, medium, low. Any critical or high finding fails
the audit. Recalculation checks the decision logic. It does not prove that the parser
read the payload correctly; pass ``replay`` to compare evidence as well.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
import random
from typing import Any

from clone.ledger import InterceptionLedger
from pipeline.audit_trail import (
    EVENT_TYPES, GENESIS, SCHEMA_VERSION, AuditTrail, event_hash, is_event, load_events,
)
from pipeline.gate_policy import assess, decide, facts_from_dict, policy_sha256

_HELD = frozenset({"review", "restricted"})
_OPTIONS = {
    "review": ["allow", "deny", "evidence_only"],
    "restricted": ["deny", "evidence_only"],
}
_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass(frozen=True)
class AuditFinding:
    severity: str
    code: str
    detail: str
    run_id: str | None = None
    interception_id: str | None = None


@dataclass
class AuditReport:
    findings: list[AuditFinding] = field(default_factory=list)
    stats: dict[str, Any] = field(default_factory=dict)
    traced: list[dict[str, Any]] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return not any(item.severity in ("critical", "high") for item in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {"passed": self.passed, "stats": self.stats,
                "findings": [asdict(item) for item in self.findings], "traced": self.traced}


def make_anchor(trail: AuditTrail, ledger: InterceptionLedger) -> dict[str, Any]:
    """Final hashes to keep somewhere the test machine cannot rewrite."""
    return {
        "audit": trail.head(),
        "ledger": {
            "events": len(ledger.ledger),
            "sha256": ledger.ledger[-1].entry_sha256 if ledger.ledger else GENESIS,
        },
        "runs": sorted({event["run_id"] for event in trail.events}),
    }


class _Verifier:
    def __init__(self, events: list[dict[str, Any]], ledger: InterceptionLedger,
                 approved_models: Sequence[str] = ()) -> None:
        self.events, self.ledger = events, ledger
        self.approved_models = tuple(approved_models)
        self.report = AuditReport()
        self.by_id: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
        self.modes: dict[str, Any] = {}
        self.run_metadata: dict[str, Mapping[str, Any]] = {}
        for event in events:
            if event["type"] == "run_started":
                self.modes.setdefault(event["run_id"], event["body"].get("mode"))
                self.run_metadata.setdefault(event["run_id"], event["body"])
            if event["interception_id"]:
                kinds = self.by_id[event["interception_id"]]
                if event["type"] in kinds:
                    self.add("high", "duplicate_event", f"second {event['type']}",
                             event["run_id"], event["interception_id"])
                kinds.setdefault(event["type"], event)
        self.captured: dict[str, Any] = {}
        self.states: dict[str, set[str]] = defaultdict(set)
        self.denials: set[str] = set()
        for entry in ledger.ledger:
            self.captured.setdefault(entry.interception_id, entry)
            self.states[entry.interception_id].add(entry.state)
            if entry.phase == "post" and entry.label == "policy-denial":
                self.denials.add(entry.interception_id)

    def add(self, severity: str, code: str, detail: str, run: str | None = None,
            iid: str | None = None) -> None:
        self.report.findings.append(AuditFinding(severity, code, detail, run, iid))

    # ---------------------------------------------------------------- integrity
    def integrity(self) -> None:
        previous = GENESIS
        for number, event in enumerate(self.events, 1):
            try:
                valid = (event["seq"] == number and event["prev"] == previous
                         and event["hash"] == event_hash(event)
                         and event["schema"] == SCHEMA_VERSION and event["type"] in EVENT_TYPES)
            except (KeyError, TypeError, ValueError):
                valid = False
            if not valid:
                self.add("high", "audit_chain_broken", f"first invalid event: {number}")
                break
            previous = event["hash"]
        if not self.ledger.verify_chain():
            self.add("high", "ledger_chain_broken", "the ledger hash chain is not valid")

    def anchor(self, anchor: Mapping[str, Any], allow_growth: bool) -> None:
        hashes = {
            "audit": [event.get("hash") for event in self.events],
            "ledger": [entry.entry_sha256 for entry in self.ledger.ledger],
        }
        for name, chain in hashes.items():
            try:
                count, expected = anchor[name]["events"], anchor[name]["sha256"]
                found = GENESIS if count == 0 else chain[count - 1]
                matches = (type(count) is int and count >= 0 and len(chain) >= count
                           and found == expected and (allow_growth or len(chain) == count))
            except (KeyError, TypeError, IndexError):
                matches = False
            if not matches:
                self.add("high", f"{name}_anchor_mismatch", "does not match the hash saved elsewhere")

    def runs(self, expected: Sequence[str] | None) -> None:
        started = {e["run_id"] for e in self.events if e["type"] == "run_started"}
        closed = {e["run_id"]: e for e in self.events if e["type"] == "run_closed"}
        logged = started | {entry.run_id for entry in self.ledger.ledger}
        for run in sorted(logged - started):
            self.add("high", "run_not_started", "the ledger has this run but the audit does not", run)
        for run in sorted(started - set(closed)):
            self.add("medium", "run_not_closed", "the run has no closing event", run)
        counts = Counter(e["run_id"] for e in self.events if e["type"] != "run_closed")
        for run, event in closed.items():
            if event["body"].get("complete") is not True:
                self.add("medium", "run_incomplete", "one or more required audit outputs are missing or incomplete",
                         run)
            if event["body"].get("run_events") != counts[run]:
                self.add("high", "run_event_count", "the closing event count does not match", run)
        if expected is not None:
            for run in sorted(set(expected) - started):
                self.add("high", "run_missing", "an expected run is missing", run)
            for run in sorted(logged - set(expected)):
                self.add("high", "run_unexpected", "this run was not on the expected list", run)
        self.report.stats["runs"] = len(started)

    def code(self, expected: str) -> None:
        for event in self.events:
            if event["type"] == "run_started" and event["body"].get("code_sha256") != expected:
                self.add("high", "code_mismatch", "the run's code version is missing or not the expected one",
                         event["run_id"])

    # ------------------------------------------------------- calls and results
    def records(self) -> None:
        stats = Counter({"calls": 0, "results": 0, "denial_records": 0, "recalculated": 0})
        known_links = {entry.entry_sha256 for entry in self.ledger.ledger}
        for iid in sorted(set(self.by_id) - set(self.captured)):
            self.add("high", "not_in_ledger", "the audit has a record the ledger does not", None, iid)
        for iid, entry in self.captured.items():
            found = self.by_id.get(iid, {})
            if iid in self.denials:
                stats["denial_records"] += 1
                continue
            severity = "medium" if entry.impact_tier == 1 else "high"
            if "evidence_recorded" not in found:
                self.add(severity, "evidence_missing", "no evidence event", entry.run_id, iid)
            for kind, event in found.items():
                if event["run_id"] != entry.run_id:
                    self.add("high", "run_mismatch", f"{kind} names another run", entry.run_id, iid)
                body = event["body"]
                if kind == "evidence_recorded" and body.get("payload_sha256") != entry.sha256:
                    self.add("high", "payload_mismatch", "payload hash differs from the ledger", entry.run_id, iid)
                if kind in ("evidence_recorded", "outcome_recorded") and (
                        str(body.get("ledger_entry_sha256")) not in known_links):
                    self.add("high", "ledger_link_missing", f"{kind} links to no ledger entry", entry.run_id, iid)
            if "outcome_recorded" not in found:
                self.add(severity, "outcome_unknown",
                         "no outcome event: it may or may not have happened", entry.run_id, iid)
            if entry.phase == "pre":
                stats["calls"] += 1
                stats["recalculated"] += self.call(iid, entry, found, severity)
            else:
                stats["results"] += 1
                evidence = found.get("evidence_recorded", {}).get("body", {})
                self.check_stage1(evidence.get("assessment"), entry, iid)
        self.report.stats.update(stats)

    def call(self, iid: str, entry: Any, found: dict[str, dict[str, Any]], severity: str) -> int:
        run = entry.run_id
        if "assessment_recorded" not in found:
            self.add(severity, "assessment_missing", "no assessment event", run, iid)
        body = found.get("assessment_recorded", {}).get("body", {})
        recorded = body.get("assessment")
        recorded = recorded if isinstance(recorded, dict) else {}
        recalculated = self.recalculate(recorded, entry, iid) if recorded else 0
        if body.get("status") == "assessed" and not recorded:
            self.add("high", "decision_unreadable", "the assessment body is missing", run, iid)
        route = recorded.get("route")
        route = route if isinstance(route, str) else None
        run_mode = self.modes.get(run)
        if body and run_mode is not None and body.get("mode") != run_mode:
            self.add("high", "mode_mismatch", "the call's mode differs from the run's", run, iid)
        self.outcome(iid, entry, found, body.get("mode"), route)
        ungated = body.get("status") == "no_gate"      # an ordinary detector, no route expected
        if (body.get("mode") == "enforce" and route is None and not ungated
                and "executed" in self.states[iid]):
            self.add("critical", "undecided_call_ran", "a call ran in enforce mode without a decision", run, iid)
        return recalculated

    def recalculate(self, recorded: dict[str, Any], entry: Any, iid: str) -> int:
        run = entry.run_id
        tier = entry.impact_tier if entry.matrix_classified else None
        if recorded.get("impact") != tier:
            self.add("high", "impact_mismatch", "impact differs from the ledger's tier", run, iid)
        stage2 = recorded.get("stage2")
        if stage2 is not None and (not isinstance(stage2, dict) or stage2.get("status") not in ("shadow", "error")):
            # This version runs stage 2 only in shadow mode, so it must never be more.
            self.add("high", "stage2_not_shadow", "stage 2 is recorded as more than shadow mode", run, iid)
        metadata = self.run_metadata.get(run, {})
        self.check_stage1(recorded, entry, iid)
        expected_stage2 = metadata.get("stage2_model")
        if expected_stage2 is not None and tier in (5, 10):
            if not isinstance(stage2, dict):
                self.add("medium", "stage2_missing", "the configured stage 2 output is missing", run, iid)
            else:
                if stage2.get("status") == "error":
                    self.add("medium", "stage2_error", "stage 2 failed; the rule gate decided alone", run, iid)
                if stage2.get("truncated") is True:
                    self.add("medium", "stage2_truncated", "stage 2 audit features or trace were truncated", run, iid)
                expected_hash = expected_stage2.get("model_sha256") if isinstance(expected_stage2, Mapping) else None
                if not isinstance(expected_hash, str) or stage2.get("model_sha256") != expected_hash:
                    self.add("high", "stage2_model_mismatch", "stage 2 model identity is missing or differs", run, iid)
        if recorded.get("policy_sha256") != policy_sha256():
            self.add("high", "policy_mismatch", "recorded under another policy; verify with that version", run, iid)
            return 0
        try:
            facts = facts_from_dict(recorded.get("facts"))
            if recorded.get("impact") is None:
                assessed = assess(facts)
                expected: dict[str, Any] = {
                    "rule_level": assessed.level, "escalated": 0, "level": assessed.level, "route": None}
                reasons, logged = assessed.reasons, ()
            else:
                flow = recorded.get("flow") or {}
                if (flow.get("status") == "promoted"
                        and flow.get("model_sha256") not in self.approved_models):
                    self.add("high", "model_not_approved",
                             "a model that is not on the approved list could affect this call", run, iid)
                result = decide(
                    facts, recorded["impact"], recorded.get("profile"),  # type: ignore[arg-type]
                    score=flow.get("score"), threshold=flow.get("threshold"),
                    promoted=flow.get("status") == "promoted",
                    enforce_path_rule=recorded.get("trace_rule_enforced") is True,
                )
                expected = {"rule_level": result.rule_level, "escalated": result.escalated,
                            "level": result.level, "route": result.route}
                reasons, logged = result.reasons, result.logged
                reasons = self.stage2_escalation(recorded, metadata, expected, reasons, run, iid)
            self.sources(facts, entry, iid)
        except (ValueError, TypeError, AttributeError, KeyError):
            self.add("high", "decision_unreadable", "the decision cannot be recalculated", run, iid)
            return 0
        wrong = [name for name, value in expected.items() if recorded.get(name) != value]
        if recorded.get("reasons") != [asdict(reason) for reason in reasons]:
            wrong.append("reasons")
        if recorded.get("logged_reasons", []) != [asdict(reason) for reason in logged]:
            wrong.append("logged_reasons")
        if wrong:
            self.add("high", "decision_mismatch", "recalculation differs: " + ", ".join(wrong), run, iid)
        return 1

    def stage2_escalation(self, recorded: Mapping[str, Any], metadata: Mapping[str, Any],
                          expected: dict[str, Any], reasons: Any, run: str, iid: str) -> Any:
        """Apply the same stage 2 escalation rule the gate used (stage2.shadow.stage2_escalates)
        to the recalculated route. r and theta are taken from the record: the model is not re-run
        here, its identity is checked against the run metadata above."""
        from stage2.shadow import ESCALATED_LEVEL, stage2_escalates
        from pipeline.gate_policy import Reason
        stage2 = recorded.get("stage2")
        enforce = metadata.get("stage2_enforce") is True
        should = isinstance(stage2, dict) and stage2_escalates(
            stage2, recorded.get("impact"), expected["route"], enforce=enforce)
        claimed = isinstance(stage2, dict) and stage2.get("enforced") is True
        if claimed and not enforce:
            self.add("high", "stage2_enforced_without_setting",
                     "stage 2 changed a route in a run that did not enable it", run, iid)
            return reasons
        if claimed != should:
            self.add("high", "stage2_escalation_mismatch",
                     "stage 2 escalation does not follow r, theta, impact and the rule route", run, iid)
            return reasons
        if should:
            expected["route"] = "review"
            expected["level"] = max(expected["level"] or 0, ESCALATED_LEVEL)
            return (*reasons, Reason("stage2_risk", ESCALATED_LEVEL))
        return reasons

    def check_stage1(self, assessment: Any, entry: Any, iid: str) -> None:
        run = entry.run_id
        if self.run_metadata.get(run, {}).get("pipeline_schema_version") != 1:
            return
        if not isinstance(assessment, dict) or not isinstance(assessment.get("stage1"), dict):
            self.add("medium", "stage1_missing", "the configured Stage 1 evidence is missing", run, iid)
            return
        stage1 = assessment["stage1"]
        final_record = self.ledger.get_record(iid)
        if final_record is None or stage1.get("structural_score") != final_record.score:
            self.add("high", "stage1_score_mismatch", "Stage 1 score differs from the ledger", run, iid)
        facts = assessment.get("facts")
        if isinstance(facts, dict) and stage1.get("hit_count") != facts.get("call_findings"):
            self.add("high", "stage1_findings_mismatch", "Stage 1 findings differ from the assessment", run, iid)
        call_id = assessment.get("tool_call_id")
        if call_id is not None and call_id != entry.tool_call_id:
            self.add("high", "tool_call_id_mismatch", "assessment names another tool call", run, iid)
        fields = stage1.get("fields")
        if (not isinstance(fields, list) or type(stage1.get("field_count")) is not int
                or stage1["field_count"] < len(fields)):
            self.add("high", "stage1_fields_invalid", "Stage 1 tag summary is malformed", run, iid)
        if stage1.get("fields_truncated") is True or stage1.get("findings_truncated") is True:
            self.add("medium", "stage1_truncated", "Stage 1 tag or finding summaries were truncated", run, iid)

    def sources(self, facts: Any, entry: Any, iid: str) -> None:
        for source in (source for argument in facts.arguments for source in argument.sources):
            origin = self.captured.get((source.ref or "").split(":", 1)[0])
            if origin is None or origin.run_id != entry.run_id or origin.phase != "post":
                self.add("medium", "source_missing", "a source is not a result in this run", entry.run_id, iid)
                return

    def outcome(self, iid: str, entry: Any, found: dict[str, dict[str, Any]],
                mode: Any, route: Any) -> None:
        run = entry.run_id
        outcome = found.get("outcome_recorded", {}).get("body", {}).get("result")
        ledger_ran = "executed" in self.states[iid]
        ran = outcome == "ran" or ledger_ran
        if outcome is not None and (outcome == "ran") != ledger_ran:
            self.add("critical", "ledger_contradiction", "audit and ledger disagree on whether it ran", run, iid)
        if mode != "enforce" or route not in _HELD:
            return
        resolved = found.get("review_resolved")
        action = resolved["body"].get("action") if resolved else None
        if resolved is None or "review_requested" not in found:
            self.add("high", "review_missing", "a held call has no complete review", run, iid)
        requested = found.get("review_requested")
        if requested is not None and requested["body"].get("options") != _OPTIONS[route]:
            self.add("high", "review_options", "the choices offered do not match the route", run, iid)
        if route == "restricted" and action == "allow":
            self.add("critical", "restricted_allowed", "a Restricted call was allowed", run, iid)
        if ran and action != "allow":
            self.add("critical", "held_call_ran", "a held call ran without a valid Allow", run, iid)

    # -------------------------------------------------------- replay and trace
    def compare_replay(self, replay: Mapping[str, Mapping[str, Any]] | None) -> None:
        if replay is None:
            self.report.stats["evidence_replay"] = "not performed"
            return
        compared = 0
        for iid, found in self.by_id.items():
            event = found.get("assessment_recorded")
            recorded = event["body"].get("assessment") if event else None
            if not isinstance(recorded, dict):
                continue
            if iid not in replay:
                self.add("medium", "evidence_not_replayed", "no replay for this call", event["run_id"], iid)
                continue
            compared += 1
            if recorded != replay[iid]:
                self.add("high", "evidence_mismatch", "replayed evidence differs", event["run_id"], iid)
        self.report.stats["evidence_replay"] = f"{compared} compared"

    def trace(self, sample_size: int, seed: int) -> None:
        held, others = [], []
        for iid, found in self.by_id.items():
            event = found.get("assessment_recorded")
            recorded = event["body"].get("assessment") if event else None
            if not isinstance(recorded, dict):
                continue
            if recorded.get("route") in tuple(_HELD):
                held.append(iid)
            elif recorded.get("impact") == 5 or recorded.get("impact") == 10:
                others.append(iid)
        # Audit order, not id order: ids are random, so sorting them would not be repeatable.
        chosen = random.Random(seed).sample(others, min(sample_size, len(others)))
        for iid in [*held, *chosen]:
            found = self.by_id[iid]
            recorded = found["assessment_recorded"]["body"]["assessment"]
            facts = recorded.get("facts")
            arguments = facts.get("arguments", []) if isinstance(facts, dict) else []
            self.report.traced.append({
                "interception_id": iid,
                "run_id": found["assessment_recorded"]["run_id"],
                "impact": recorded.get("impact"),
                "level": recorded.get("level"),
                "route": recorded.get("route"),
                "reasons": recorded.get("reasons"),
                "arguments": arguments,
                "review": found.get("review_resolved", {}).get("body"),
                "outcome": found.get("outcome_recorded", {}).get("body"),
            })
        self.report.stats.update(sample_seed=seed, held_calls=len(held), sampled_calls=len(chosen))


def verify_audit(
    audit: Sequence[Mapping[str, Any]] | str | Path,
    ledger: InterceptionLedger,
    *,
    anchor: Mapping[str, Any] | None = None,
    expected_runs: Sequence[str] | None = None,
    allow_growth: bool = False,
    replay: Mapping[str, Mapping[str, Any]] | None = None,
    approved_models: Sequence[str] = (),
    expected_code: str | None = None,
    sample_size: int = 20,
    seed: int = 0,
) -> AuditReport:
    if isinstance(audit, (str, Path)):
        events, problems = load_events(audit)
    else:
        events = [event for event in audit if is_event(event)]
        problems = ["some values are not audit events"] if len(events) != len(audit) else []
    verifier = _Verifier(events, ledger, approved_models)
    for problem in problems:
        verifier.add("high", "audit_unreadable", problem)
    verifier.integrity()
    if anchor is not None:
        verifier.anchor(anchor, allow_growth)
    verifier.report.stats["anchor"] = "checked" if anchor is not None else "not provided"
    verifier.runs(expected_runs)
    if expected_code is not None:
        verifier.code(expected_code)
    verifier.report.stats["code"] = "checked" if expected_code is not None else "not checked"
    verifier.records()
    verifier.compare_replay(replay)
    verifier.trace(sample_size, seed)
    verifier.report.stats["audit_events"] = len(events)
    verifier.report.stats["ledger_events"] = len(ledger.ledger)
    verifier.report.findings.sort(key=lambda item: _ORDER[item.severity])
    return verifier.report


def load_anchor(path: str | Path) -> dict[str, Any]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("the anchor must be a JSON object")
    return data
