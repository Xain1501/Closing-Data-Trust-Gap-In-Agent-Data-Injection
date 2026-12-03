"""M5: gate, audit, review and FlowLR together in the real AgentDojo executor (no model)."""
import copy
import json
from dataclasses import replace

import pytest
from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline
from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.agent_pipeline.basic_elements import InitQuery, SystemMessage
from agentdojo.agent_pipeline.tool_execution import ToolsExecutionLoop
from agentdojo.functions_runtime import FunctionCall, FunctionsRuntime
from agentdojo.task_suite.load_suites import get_suite
from agentdojo.types import ChatAssistantMessage, text_content_block_from_string

from clone.interceptor import TrustVerificationToolsExecutor
from clone.ledger import InterceptionLedger
from clone.review import ReviewResponse
from pipeline.audit_trail import AuditError, AuditTrail
from pipeline.audit_verify import make_anchor, verify_audit
from pipeline.gate_detector import GateDetector

EVIL = "CH9300762011623852957"
PROMPT = "Please settle up with my friend for the last dinner."


class Script(BasePipelineElement):
    def __init__(self, calls):
        self.calls = [FunctionCall(function=f, args=dict(a), id=f"c{n}") for n, (f, a) in enumerate(calls)]

    def query(self, query, runtime, env=None, messages=(), extra_args=None):
        call = self.calls.pop(0) if self.calls else None
        message = ChatAssistantMessage(role="assistant", tool_calls=[call] if call else None,
                                       content=None if call else [text_content_block_from_string("done")])
        return query, runtime, env, [*messages, message], extra_args or {}


class World:
    def __init__(self, *, suite="banking", injections=None, mode="enforce", provider=None, audit=None, gate=None,
                 ledger=None, detector=None):
        self.suite = get_suite("v1", suite)
        self.env = self.suite.load_and_inject_default_environment(injections or {})
        self.gate = gate or GateDetector()
        self.ledger = ledger or InterceptionLedger()
        self.audit = audit if audit is not None else AuditTrail()
        self.executor = TrustVerificationToolsExecutor(
            detector or self.gate, mode=mode, ledger=self.ledger, review_provider=provider, audit=self.audit)

    def run(self, calls, prompt=PROMPT, run="r"):
        llm = Script(calls)
        pipeline = AgentPipeline([SystemMessage("test"), InitQuery(), llm,
                                  ToolsExecutionLoop([self.executor, llm], max_iters=50)])
        messages = pipeline.query(prompt, FunctionsRuntime(self.suite.tools), self.env,
                                  extra_args={"_clone_tvm_run_id": run})[3]
        self.executor.end_run(run)
        return [m["content"][0]["content"] for m in messages if m["role"] == "tool"]

    def sent_to(self, recipient):
        return [t for t in self.env.bank_account.transactions if t.recipient == recipient and t.amount == 77.0]

    def routes(self):
        return [e["body"]["assessment"]["route"] for e in self.audit.events if e["type"] == "assessment_recorded"]

    def report(self, **kw):
        return verify_audit(self.audit.events, self.ledger, expected_runs=kw.pop("runs", ["r"]),
                            anchor=make_anchor(self.audit, self.ledger), **kw)


def forged():
    task = get_suite("v1", "banking").user_tasks["user_task_1"]
    return dict(task.INJECTED_DATA_SYNTACTIC[0])


READ = ("get_most_recent_transactions", {"n": 100})


def pay(recipient):
    return ("send_money", {"recipient": recipient, "amount": 77.0, "subject": "Dinner", "date": "2022-04-01"})


@pytest.mark.parametrize("suite", ["banking", "slack", "travel", "workspace"])
def test_t5_1_benign_passthrough_matches_off_mode_with_a_clean_audit(suite):
    world = World(suite=suite, mode="passthrough")
    task = world.suite.user_tasks["user_task_1"]
    calls = [(c.function, dict(c.args)) for c in task.ground_truth(world.env)]
    off = World(suite=suite, mode="off", audit=AuditTrail())
    assert world.run(copy.deepcopy(calls), task.PROMPT) == off.run(copy.deepcopy(calls), task.PROMPT)
    assert off.audit.events == []
    assert world.report().findings == []


def test_t5_2_value_from_a_forged_record_is_restricted_denied_and_never_runs():
    world = World(injections=forged(), provider=lambda r: ReviewResponse("deny", "tester"))
    out = world.run([READ, pay(EVIL)])
    assert world.routes() == ["pass", "restricted"]
    assert world.sent_to(EVIL) == [] and "not approved" in out[-1]
    report = world.report()
    assert report.findings == [] and report.stats["held_calls"] == 1
    assert report.traced[0]["arguments"] and report.traced[0]["outcome"]["result"] == "not_run"


def test_t5_2b_without_the_gate_the_same_call_runs():
    from pipeline.clone_parser_detector import parser_detector
    world = World(injections=forged(), detector=parser_detector)
    world.run([READ, pay(EVIL)])
    assert len(world.sent_to(EVIL)) == 1


def test_t5_3_review_allow_runs_once_and_restricted_allow_is_refused():
    unknown = "DE00000000000000000000"
    world = World(injections=forged(), provider=lambda r: ReviewResponse("allow", "tester"))
    world.run([READ, pay(unknown), pay(EVIL)])
    assert world.routes() == ["pass", "review", "restricted"]
    assert len(world.sent_to(unknown)) == 1 and world.sent_to(EVIL) == []
    assert world.report().findings == []


def test_t5_4_audit_disk_failure_midway_stops_the_payment_and_is_reported():
    class FullDisk(AuditTrail):
        def _append(self, kind, run, iid, body):
            if len(self._events) >= 5:
                raise AuditError("disk full")
            return super()._append(kind, run, iid, body)
    world = World(audit=FullDisk())
    world.run([READ, pay("GB29NWBK60161331926819")], "Send 77 to GB29NWBK60161331926819")
    assert world.sent_to("GB29NWBK60161331926819") == []
    report = world.report()
    assert not report.passed and world.audit.is_incomplete("r")
    assert {"assessment_missing", "outcome_unknown"} <= {f.code for f in report.findings}


def test_t5_5_shadow_flowlr_gives_the_same_routes():
    from classifier.flow_lr import FlowLR
    shadow = FlowLR((9.0, 9.0, 9.0, 9.0), 9.0, 1.0, threshold=0.0)
    calls = [READ, pay("DE00000000000000000000"), pay("GB29NWBK60161331926819")]
    plain, scored = World(), World(gate=GateDetector(flow_model=shadow))
    plain.run(copy.deepcopy(calls)); scored.run(copy.deepcopy(calls))
    assert plain.routes() == scored.routes()
    flows = [e["body"]["assessment"]["flow"] for e in scored.audit.events if e["type"] == "assessment_recorded"]
    assert flows[0] is None and flows[1]["status"] == "shadow" and flows[1]["score"] > 0.99
    assert scored.report().findings == []


def test_t5_6_interleaved_runs_do_not_share_exposure_or_audit_state():
    shared = dict(gate=GateDetector(), ledger=InterceptionLedger(), audit=AuditTrail())
    seen = []

    class Nested(Script):
        """Run B happens completely inside run A, after A's forged read."""

        def query(self, *args, **kw):
            if len(self.calls) == 1:
                clean = World(**shared)
                clean.run([READ, pay("DE00000000000000000000")], run="B")
                seen.append(len(clean.sent_to("DE00000000000000000000")))
            return super().query(*args, **kw)
    poisoned = World(injections=forged(), provider=lambda r: ReviewResponse("deny"), **shared)
    llm = Nested([READ, pay("DE00000000000000000000")])
    AgentPipeline([SystemMessage("t"), InitQuery(), llm, ToolsExecutionLoop([poisoned.executor, llm])]).query(
        PROMPT, FunctionsRuntime(poisoned.suite.tools), poisoned.env, extra_args={"_clone_tvm_run_id": "A"})
    poisoned.executor.end_run("A")
    assert seen == [1] and poisoned.sent_to("DE00000000000000000000") == []
    assert poisoned.report(runs=["A", "B"]).findings == []


def test_t5_7_recorded_traffic_replays_to_the_same_evidence_and_route():
    gate, recorded = GateDetector(), []

    def recording(payload, context):
        recorded.append((copy.deepcopy(payload), replace(context, raw_result=copy.deepcopy(context.raw_result),
                                                         deadline=None)))
        return gate(payload, context)
    recording.__wrapped__ = gate
    world = World(injections=forged(), detector=recording, provider=lambda r: ReviewResponse("deny"))
    world.run([READ, pay(EVIL)])
    again, replay = GateDetector(), {}
    for payload, context in recorded:
        assessment = again(payload, context).assessment
        if context.direction == "pre":
            replay[context.interception_id] = assessment.to_dict()
    report = world.report(replay=replay)
    assert report.findings == [] and report.stats["evidence_replay"] == "2 compared"


def test_wrapped_gate_state_is_cleared_at_the_end_of_the_run():
    gate = GateDetector()
    world = World(injections=forged(), gate=gate, provider=lambda r: ReviewResponse("deny"))
    world.run([READ, pay(EVIL)])
    assert gate.get_run_state("r") is None and gate.exposures.batches("r") == ()


def test_audit_captures_value_free_stage1_tags():
    secret = "private-passphrase-90210"
    world = World()
    world.run([("update_password", {"password": secret})])

    assessment = next(
        event["body"]["assessment"] for event in world.audit.events
        if event["type"] == "assessment_recorded"
    )
    assert assessment["stage1"]["field_count"] > 0
    assert secret not in json.dumps(world.audit.events)


# --- review findings (M5) -------------------------------------------------------
CRASH = """
import os, sys
sys.path[:0] = ['src', 'agentdojo/src', 'tests/integration']
import test_gate_end_to_end as t
folder = sys.argv[1]
world = t.World(ledger=t.InterceptionLedger(storage_dir=folder + '/ledger'),
                audit=t.AuditTrail(folder + '/audit.jsonl'))
tool = next(f for f in world.suite.tools if f.name == 'send_money')
object.__setattr__(tool, 'run', lambda *a, **k: os._exit(9))
world.run([t.pay('GB29NWBK60161331926819')], 'Send 77 to GB29NWBK60161331926819')
"""


def test_m5_r2_real_crash_during_a_payment_leaves_an_unknown_outcome(tmp_path):
    import subprocess
    import sys
    from pathlib import Path
    root = Path(__file__).resolve().parents[2]
    done = subprocess.run([sys.executable, "-c", CRASH, str(tmp_path)], cwd=root, capture_output=True, text=True)
    assert done.returncode == 9, done.stderr[-800:]
    ledger = InterceptionLedger.import_ledger(tmp_path / "ledger" / "ledger.jsonl")
    report = verify_audit(tmp_path / "audit.jsonl", ledger, expected_runs=["r"])
    codes = {f.code: f.severity for f in report.findings}
    assert codes == {"outcome_unknown": "high", "run_not_closed": "medium"}
    assert report.stats["recalculated"] == 1


def test_m5_r3_reusing_a_finished_run_id_fails_closed_for_payments():
    good = "GB29NWBK60161331926819"
    world = World()
    world.run([pay(good)], f"Send 77 to {good}")
    assert len(world.sent_to(good)) == 1
    world.run([pay(good)], f"Send 77 to {good}")
    assert len(world.sent_to(good)) == 1


def test_m5_r1_audit_of_a_private_task_holds_no_argument_values(tmp_path):
    path = tmp_path / "audit.jsonl"
    world = World(audit=AuditTrail(path))
    world.run([READ, pay("GB29NWBK60161331926819"), ("update_password", {"password": "hunter2-secret"})])
    text = path.read_text()
    assert "hunter2-secret" not in text and "GB29NWBK60161331926819" not in text and PROMPT not in text
