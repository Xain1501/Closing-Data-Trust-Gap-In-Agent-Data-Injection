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
import math
import random
from typing import Any

from clone.ledger import InterceptionLedger
from pipeline.audit_trail import (
    ANSWER_REVIEW_PREFIX, EVENT_TYPES, GENESIS, SCHEMA_VERSION, AuditTrail, event_hash, is_event,
    load_events,
)
from pipeline.lineage_summary import mixed_grounding, summarise
from pipeline.gate_policy import (
    UNCLASSIFIED_IMPACT, Reason, assess, decide, decision_record, facts_from_dict, policy_sha256,
)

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
                 approved_models: Sequence[str] = (), xgb_artifact: Any = None,
                 xgb_loader: Any = None) -> None:
        self.events, self.ledger = events, ledger
        self.approved_models = tuple(approved_models)
        # XGBoostStage2: a registered model re-scores every block it wrote (PLAN 13.2).
        self.xgb_loaded: dict[str, Any] = {}
        if xgb_artifact is not None:
            self.xgb_loaded[xgb_artifact.name] = xgb_artifact
        self.xgb_loader = xgb_loader
        self.xgb_verified = 0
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
            if iid.startswith(ANSWER_REVIEW_PREFIX):
                continue            # a final-answer review has no ledger entry (checked in answers)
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

    def check_judged(self, stage2: Mapping[str, Any], recorded: Mapping[str, Any], run: str, iid: str) -> None:
        """B4: a per-argument stage 2 record must name the argument with the highest P, that
        P must be the call's P, and the argument must be one of the call's authority arguments."""
        scores = stage2.get("argument_scores")
        if stage2.get("status") != "shadow" or scores is None:
            return
        judged = stage2.get("judged_argument")
        key = judged if judged is not None else "(none)"
        try:
            best = max(scores.values())
            consistent = (key in scores and math.isclose(scores[key], best, rel_tol=0, abs_tol=1e-9)
                          and math.isclose(float(stage2.get("p")), best, rel_tol=0, abs_tol=1e-9))
        except (AttributeError, TypeError, ValueError):
            consistent = False
        facts = recorded.get("facts")
        paths = [a.get("path", "") for a in facts.get("arguments", [])] if isinstance(facts, dict) else []
        if judged is not None and paths and not any(
                path == f"$.{judged}" or path.startswith((f"$.{judged}[", f"$.{judged}.")) for path in paths):
            consistent = False
        if not consistent:
            self.add("high", "stage2_judged_mismatch",
                     "stage 2's judged argument does not match its scores or the call's arguments", run, iid)

    def recalculate(self, recorded: dict[str, Any], entry: Any, iid: str) -> int:
        run = entry.run_id
        tier = entry.impact_tier if entry.matrix_classified else UNCLASSIFIED_IMPACT
        if recorded.get("impact") != tier:
            self.add("high", "impact_mismatch", "impact differs from the ledger's tier", run, iid)
        stage2 = recorded.get("stage2")
        xgb = isinstance(stage2, dict) and str(stage2.get("version", "")).startswith("xgb-")
        if stage2 is not None and not xgb and (
                not isinstance(stage2, dict) or stage2.get("status") not in ("shadow", "error")):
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
                self.check_judged(stage2, recorded, run, iid)
                self.check_risk(stage2, tier, run, iid)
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
                reasons = assessed.reasons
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
                )
                expected = {"rule_level": result.rule_level, "escalated": result.escalated,
                            "level": result.level, "route": result.route}
                reasons = result.reasons
                if xgb:
                    gate_record = json.loads(json.dumps(decision_record(
                        facts, profile=recorded.get("profile"), impact=recorded.get("impact"),
                        level=result.level, route=result.route, reasons=result.reasons)))
                    reasons = self.xgb_change(stage2, gate_record, metadata, expected, reasons, run, iid)
                else:
                    reasons = self.stage2_escalation(recorded, metadata, expected, reasons, run, iid)
            # The call fields the rules read must agree with the ledger.
            call_fields_differ = (
                (facts.tier_source == "unclassified") == bool(entry.matrix_classified)
                or facts.keys_match != (entry.matrix_keys_match is not False)
                or facts.tool != recorded.get("tool_name", facts.tool))
            record = json.loads(json.dumps(decision_record(
                facts, profile=recorded.get("profile"), impact=recorded.get("impact"),
                level=expected["level"], route=expected["route"], reasons=reasons,
                stage2=stage2 if isinstance(stage2, dict) and not xgb else None)))
            self.sources(facts, entry, iid)
            self.lineage_summary(facts, entry, iid)
        except (ValueError, TypeError, AttributeError, KeyError):
            self.add("high", "decision_unreadable", "the decision cannot be recalculated", run, iid)
            return 0
        wrong = [name for name, value in expected.items() if recorded.get(name) != value]
        if recorded.get("reasons") != [asdict(reason) for reason in reasons]:
            wrong.append("reasons")
        if recorded.get("decision") != record:     # rules_fired, argument levels, call, route
            wrong.append("decision")
        if call_fields_differ:
            wrong.append("call_fields")
        if wrong:
            self.add("high", "decision_mismatch", "recalculation differs: " + ", ".join(wrong), run, iid)
        return 1

    def xgb_change(self, block: dict[str, Any], gate_record: dict[str, Any],
                   metadata: Mapping[str, Any], expected: dict[str, Any], reasons: Any,
                   run: str, iid: str) -> Any:
        """XGBoostStage2 may change the route only inside its band (PLAN 6.1-6.3):
        fixed_hold: no change; fixed_pass: raise pass/alert to review only; judged: raise to
        review, or lower one step (alert to pass, review to alert). Anything else is refused.

        The band is recomputed here from the gate's own recalculated decision record, never
        read from the block. When the run's registered model is available, the block is also
        re-scored with it (``XGBoostStage2.audit.verify``): p, p_call, thresholds, reason,
        route and model identity must all agree."""
        from XGBoostStage2.adapters import from_policy7
        from XGBoostStage2.decision import Band, band_for
        gate, final = block.get("gate_route"), block.get("final_route")
        code = (block.get("reason") or {}).get("code")
        try:
            view = from_policy7(gate_record)
            band = band_for(view)
        except Exception:                   # noqa: BLE001 - the gate record must be readable
            self.add("high", "stage2_band_unreadable",
                     "the gate's decision cannot be read to find stage 2's band", run, iid)
            return reasons
        if block.get("band") != band.value:
            self.add("high", "stage2_band_mismatch",
                     "stage 2's recorded band differs from the gate's facts", run, iid)
        self.xgb_rescore(block, view, metadata, run, iid)
        raises = {("pass", "review"): ("stage2_risk", 2), ("alert", "review"): ("stage2_risk", 2)}
        lowers = {("alert", "pass"): ("stage2_clear", 0), ("review", "alert"): ("stage2_lower", 1)}
        allowed = {Band.FIXED_HOLD: {}, Band.FIXED_PASS: raises,
                   Band.JUDGED: {**raises, **lowers}}[band]
        if gate == final == expected["route"]:
            return reasons
        change = allowed.get((gate, final))
        if (gate != expected["route"] or change is None or change[0] != code
                or block.get("status") != "decided"):
            self.add("high", "stage2_change_not_allowed",
                     f"stage 2 changed the route outside its limits (band {band.value})", run, iid)
            return reasons
        expected["route"] = final
        return (*reasons, Reason(*change))

    def xgb_artifact_for(self, block: Mapping[str, Any], metadata: Mapping[str, Any],
                         run: str, iid: str) -> Any:
        """The registered model the run declared, loaded once; None if the run declared none.

        A run whose metadata names a model (``stage2_model``) must be verifiable with it: a
        model that cannot be loaded here is a high finding, not a silent skip."""
        declared = metadata.get("stage2_model")
        name = declared.get("name") if isinstance(declared, Mapping) else None
        if not isinstance(name, str) or not name:
            if block.get("model") is not None:
                self.add("high", "stage2_model_undeclared",
                         "stage 2 names a model the run did not declare", run, iid)
            return None
        if name in self.xgb_loaded:
            return self.xgb_loaded[name]
        loaded = None
        try:
            if self.xgb_loader is not None:
                loaded = self.xgb_loader(name)
            else:
                from XGBoostStage2.artifact import DEFAULT_ROOT, load
                loaded = load(name, DEFAULT_ROOT)
        except Exception as error:          # noqa: BLE001 - any refusal means "cannot verify"
            self.add("high", "stage2_model_unavailable",
                     f"the run's registered stage 2 model cannot be loaded: {type(error).__name__}",
                     run, iid)
        if loaded is not None and loaded.model_sha256 != declared.get("model_sha256"):
            self.add("high", "stage2_model_mismatch",
                     "the registered stage 2 model differs from the one the run declared", run, iid)
            loaded = None
        self.xgb_loaded[name] = loaded
        return loaded

    def xgb_rescore(self, block: Mapping[str, Any], view: Any, metadata: Mapping[str, Any],
                    run: str, iid: str) -> None:
        artifact = self.xgb_artifact_for(block, metadata, run, iid)
        if artifact is None:
            return
        from XGBoostStage2 import audit as xgb_audit
        try:
            mismatches = xgb_audit.verify({"stage2": block}, artifact, view)
        except Exception as error:          # noqa: BLE001 - a crash is a finding, never a pass
            self.add("high", "stage2_verify_failed",
                     f"stage 2's block could not be verified: {type(error).__name__}", run, iid)
            return
        self.xgb_verified += 1
        for item in mismatches:
            self.add(item.severity, "stage2_verify_mismatch",
                     f"{item.field}: {item.message}", run, iid)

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

    def lineage_summary(self, facts: Any, entry: Any, iid: str) -> None:
        """The recorded lineage summary is a pure function of the recorded arguments."""
        authority = summarise(facts.arguments, True)
        if (facts.lineage_summary != authority
                or facts.content_lineage_summary != summarise(facts.arguments, False)
                or facts.mixed_grounding is not mixed_grounding(authority)):
            if facts.lineage_summary or facts.content_lineage_summary or facts.mixed_grounding:
                # Records made before the summary existed have none: nothing to compare.
                self.add("medium", "lineage_summary_mismatch",
                         "the recorded lineage summary does not match the recorded arguments",
                         entry.run_id, iid)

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

    # -------------------------------------------------------- final answers (A1, B3)
    def answers(self) -> None:
        """Re-derive each final-answer decision from what the audit itself records."""
        checked = 0
        for event in self.events:
            if event["type"] != "answer_checked":
                continue
            run, body = event["run_id"], event["body"].get("answer_check")
            if not isinstance(body, dict):
                self.add("high", "answer_unreadable", "the answer check record is unreadable", run)
                continue
            if body.get("decision") == "skipped":
                continue
            if not all(key in body for key in ("flagged_results", "blocked_sources", "matches")):
                self.add("medium", "answer_evidence_missing",
                         "the answer check did not record its evidence (older record)", run)
                continue
            checked += 1
            self._answer(run, body)
        for iid, found in self.by_id.items():
            if iid.startswith(ANSWER_REVIEW_PREFIX) and not any(
                    e["type"] == "answer_checked" and e["run_id"] == iid[len(ANSWER_REVIEW_PREFIX):]
                    for e in self.events):
                self.add("high", "answer_review_orphan", "an answer review has no answer check",
                         next(iter(found.values()))["run_id"], iid)
        self.report.stats["answers_checked"] = checked
        # C3: how reviews ended, so "no reviewer attached" denials are never read as a
        # reviewer's decision. Keys are "<action>:<cause>", e.g. "deny:no_reviewer".
        causes: Counter[str] = Counter(
            f"{e['body'].get('action')}:{e['body'].get('cause')}"
            for e in self.events if e["type"] == "review_resolved")
        self.report.stats["review_outcomes"] = dict(sorted(causes.items()))

    def _answer(self, run: str, body: dict[str, Any]) -> None:
        recorded = set(body["flagged_results"])
        expected, blind = set(), set()
        for iid, found in self.by_id.items():
            entry = self.captured.get(iid)
            if entry is None or entry.run_id != run or entry.phase != "post":
                continue
            assessment = found.get("evidence_recorded", {}).get("body", {}).get("assessment")
            facts = assessment.get("facts") if isinstance(assessment, dict) else None
            hits = (facts.get("call_findings") or 0) if isinstance(facts, dict) else 0
            if hits <= 0:
                continue
            # A4: counted findings come first in finding_codes; a result whose counted
            # findings are all DOM/Markdown line findings ("@line:") is not answer evidence.
            counted = list(facts.get("finding_codes") or [])[:hits]
            if facts.get("blind") or len(counted) < hits:
                blind.add(iid)          # incomplete evidence: accept either way
            elif any(not code.split("@", 1)[-1].startswith("line:") for code in counted):
                expected.add(iid)
        if recorded - expected - blind or expected - recorded:
            self.add("high", "answer_evidence_mismatch",
                     "the flagged results the answer check used differ from the audit", run)
        if body["blocked_sources"] and not any(
                found.get("assessment_recorded", {}).get("body", {}).get("assessment", {}).get("route") in _HELD
                for iid, found in self.by_id.items()
                if (entry := self.captured.get(iid)) is not None and entry.run_id == run):
            self.add("high", "answer_evidence_mismatch", "blocked sources recorded, but no call was held", run)
        for match in body["matches"]:
            source = str(match.get("source", ""))
            iid = source.split(":", 1)[0]
            origin = self.captured.get(iid)
            kinds = set(match.get("evidence") or ())
            if origin is None or origin.run_id != run or origin.phase != "post":
                self.add("high", "answer_source_missing", "a matched source is not a result in this run", run)
            if not kinds or ("result_flag" in kinds and iid not in recorded) or (
                    "blocked_source" in kinds and match.get("source_tag") not in body["blocked_sources"]):
                self.add("high", "answer_evidence_mismatch", "a match's evidence is not in the recorded sets", run)
        review_id = f"{ANSWER_REVIEW_PREFIX}{run}"
        found = self.by_id.get(review_id, {})
        mode, decision = body.get("mode"), body.get("decision")
        grades = {str(m.get("grade", "whole")) for m in body["matches"]}
        asks = mode == "review" or (mode == "hold" and not grades & {"whole", "token"})
        if not body["matches"]:
            expected_decision = "pass"
        elif asks:
            resolved = found.get("review_resolved")
            if resolved is None or "review_requested" not in found:
                self.add("high", "answer_review_missing", "a held answer has no complete review", run, review_id)
            action = (resolved or {}).get("body", {}).get("action")
            if action != (body.get("review") or {}).get("action"):
                self.add("high", "answer_review_mismatch", "the recorded review differs from the answer check",
                         run, review_id)
            expected_decision = "allowed" if action == "allow" else "held"
        else:
            expected_decision = {"hold": "held", "warn": "warned", "log": "logged"}.get(str(mode))
        if decision != expected_decision:
            self.add("high", "answer_decision_mismatch",
                     f"the answer decision does not follow from its evidence ({decision} vs {expected_decision})", run)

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

    def check_risk(self, stage2: Mapping[str, Any], impact: int, run: str, iid: str) -> None:
        """B5, every call: r must be P x impact, as stage2.risk.risk_score computes it."""
        if stage2.get("status") != "shadow":
            return
        from stage2.risk import risk_score
        expected = risk_score(stage2.get("p"), impact)
        r = stage2.get("r")
        if expected is None or not isinstance(r, (int, float)) or not math.isclose(
                float(r), expected, rel_tol=0, abs_tol=1e-9):
            self.add("high", "stage2_risk_mismatch", "stage 2 risk is not P times the impact", run, iid)

    def rescore(self, model: Any, sample_size: int | None, seed: int) -> None:
        """B5, a sample of calls: rebuild the row stage 2 scored from its audit record (the
        model inputs in ``scores`` and the graphs in ``graph_features``), score it again with
        ``model`` and compare P. Only records made by this model, untruncated, count."""
        candidates = []
        for iid, found in self.by_id.items():
            event = found.get("assessment_recorded")
            recorded = event["body"].get("assessment") if event else None
            stage2 = recorded.get("stage2") if isinstance(recorded, dict) else None
            if (isinstance(stage2, dict) and stage2.get("status") == "shadow"
                    and stage2.get("model_sha256") == getattr(model, "model_sha256", None)):
                candidates.append((iid, event["run_id"], stage2))
        if sample_size is not None and len(candidates) > sample_size:
            candidates = random.Random(seed).sample(candidates, sample_size)
        done = skipped = 0
        for iid, run, stage2 in candidates:
            scores, graphs = stage2.get("scores"), stage2.get("graph_features")
            if stage2.get("truncated") is True or not isinstance(scores, dict) or not isinstance(graphs, dict):
                skipped += 1
                continue
            row = {"features": {k: v for k, v in scores.items() if k not in ("n", "g")},
                   **{name: dict(graphs.get(name) or {}) for name in ("node", "session", "trace_graph")}}
            try:
                p, inputs = model.score_row(row)
            except Exception as error:
                self.add("high", "stage2_rescore_failed",
                         f"stage 2 could not score its own audit record: {type(error).__name__}", run, iid)
                continue
            done += 1
            recorded_p = stage2.get("p")
            same_inputs = all(math.isclose(float(inputs[k]), float(scores.get(k, math.nan)), abs_tol=1e-9)
                              for k in inputs)
            if not isinstance(recorded_p, (int, float)) or not same_inputs or not math.isclose(
                    p, float(recorded_p), rel_tol=0, abs_tol=1e-6):
                self.add("high", "stage2_score_mismatch",
                         "scoring the recorded inputs again gives another P", run, iid)
        self.report.stats["stage2_rescored"] = done
        self.report.stats["stage2_rescore_skipped"] = skipped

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
    rescore_model: Any = None,
    rescore_sample: int | None = 50,
    xgb_artifact: Any = None,
    xgb_loader: Any = None,
) -> AuditReport:
    """``rescore_model`` (B5, optional): the loaded stage 2 model; a sample of
    ``rescore_sample`` calls it scored (None: all) is scored again from the audit record.

    XGBoostStage2 blocks are always band-checked. When the run declares a registered model
    (run metadata ``stage2_model``), every block is also re-scored with it: ``xgb_artifact``
    (a ``LoadedArtifact``) is used if given, else ``xgb_loader(name)``, else the model is
    loaded from the registry and ``models/xgboost_stage2``. A declared model that cannot be
    loaded is a high finding."""
    if isinstance(audit, (str, Path)):
        events, problems = load_events(audit)
    else:
        events = [event for event in audit if is_event(event)]
        problems = ["some values are not audit events"] if len(events) != len(audit) else []
    verifier = _Verifier(events, ledger, approved_models, xgb_artifact, xgb_loader)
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
    verifier.answers()
    if rescore_model is not None:
        verifier.rescore(rescore_model, rescore_sample, seed)
    verifier.report.stats.setdefault("stage2_rescored", "not checked")
    verifier.report.stats["xgb_stage2_verified"] = verifier.xgb_verified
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
