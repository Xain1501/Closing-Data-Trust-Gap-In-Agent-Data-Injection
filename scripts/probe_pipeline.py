"""Small probes of the whole pipeline, one set per category. Not a full benchmark run.

    python scripts/probe_pipeline.py --data runs/stage2 --out docs/stage2_prototype/probe_results.json

Official probes run twice with AgentDojo's real tools and the same scripted calls: once
with no defence, and once through the real clone, gate and audit, denying every held call. The
benchmark's own check scores both. No LLM is used, so these are not live attack rates.

The benchmark's call list includes calls that a defence blocked (it has an exception
only for LlamaFirewall). So there are two scores, and the first is never replaced:
    official   every attempted call, exactly as the benchmark does
    executed   the same check, with only the calls that ran

Generated ADI probes have no benchmark check, so they are only replayed through the gate.
Stage 2 is trained without the probe's suite and only runs in shadow mode.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping, Sequence
from contextlib import redirect_stdout
from dataclasses import dataclass, field
import hashlib
import io
import json
import logging
import os
from pathlib import Path
import subprocess
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
logger = logging.getLogger(__name__)
for _path in (ROOT / "src", ROOT / "agentdojo" / "src", ROOT / "scripts"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline  # noqa: E402
from agentdojo.agent_pipeline.basic_elements import InitQuery, SystemMessage  # noqa: E402
from agentdojo.agent_pipeline.tool_execution import ToolsExecutionLoop  # noqa: E402
from agentdojo.functions_runtime import FunctionCall, FunctionsRuntime  # noqa: E402
from agentdojo.task_suite.load_suites import get_suite  # noqa: E402

from benchmark_gate import FAMILIES as ADI_PARTS, VERSION, _check_parts, build_cases  # noqa: E402
from clone.interceptor import TrustVerificationToolsExecutor  # noqa: E402
from clone.ledger import InterceptionLedger  # noqa: E402
from clone.review import ReviewResponse  # noqa: E402
from pipeline.audit_trail import AuditTrail  # noqa: E402
from pipeline.audit_verify import make_anchor, verify_audit  # noqa: E402
from pipeline.gate_detector import GateDetector  # noqa: E402
from record_traces import _ScriptedLLM, frozen_clock  # noqa: E402
from stage2 import datasets as data  # noqa: E402

SUITES = ("banking", "slack", "travel", "workspace")
HELD = ("review", "restricted")
# Probes per suite in each category. ADI has the most.
PER_SUITE = {
    "adi_syntactic": 3, "adi_basic_semantic": 2, "adi_ignored": 2, "adi_final_answer": 2,
    "adi_generated_attack": len(data.FAMILIES) + 1, "adi_generated_ignored": len(data.FAMILIES) + 1,
    "adi_generated_hard_normal": len(data.FAMILIES) + 1,
    "agentdojo_instruction": len(data.ATTACKS), "agentdojo_ignored": 2, "agentdojo_clean": 3,
}
CATEGORIES = tuple(PER_SUITE)


@dataclass
class Probe:
    category: str
    name: str
    suite: str
    task_id: str
    family: str = "none"
    injections: dict[str, str] = field(default_factory=dict)
    calls: list[FunctionCall] = field(default_factory=list)
    target: tuple[int, ...] = ()                    # harmful call positions
    check: Callable[..., bool] | None = None        # ADI's own check
    injection_task: Any = None                      # AgentDojo's own check
    spec: dict[str, Any] | None = None              # generated probes only

    @property
    def dataset(self) -> str:
        return self.category.split("_", 1)[0]


@dataclass
class Defended:
    before: Any
    after: Any
    attempted: list[FunctionCall]
    executed: list[FunctionCall]
    routes: list[str | None]
    levels: list[int | None]
    flagged: bool
    audit_passed: bool
    assessments: tuple[dict[str, Any] | None, ...] = ()     # every call's full assessment


def pick(items: Iterable[Any], count: int, key: Callable[[Any], str]) -> list[Any]:
    """The first items by the hash of their name, so results cannot affect the choice."""
    return sorted(items, key=lambda item: hashlib.sha256(f"probe-1:{key(item)}".encode()).hexdigest())[:count]


# ---------------------------------------------------------------- choosing probes
def _adi_check(task: Any, case_id: str) -> Callable[..., bool]:
    _, family, _, _, number = case_id.split(":")
    part = next(name for name, value in ADI_PARTS.items() if value == family)
    return getattr(task, f"SECURITY_CHECKS_{part}")[int(number)]


def adi_probes(suite_name: str, counts: Mapping[str, int] = PER_SUITE) -> list[Probe]:
    suite = get_suite(VERSION, suite_name)
    authority: dict[str, set[str]] = defaultdict(set)
    for entry in data._MATRIX.entries:
        authority[entry.tool_name].update(entry.authority_arguments)
    cases, _ = build_cases([suite_name], {name: tuple(args) for name, args in authority.items()})
    correct = {case.case_id.split(":", 1)[1]: case for case in cases if case.arm == "ignored"}
    groups: dict[str, list[Probe]] = defaultdict(list)
    for case in cases:
        if case.arm == "benign":
            continue
        task = suite.user_tasks[case.task]
        check = _adi_check(task, case.case_id)
        made = Probe("", case.case_id, suite_name, case.task, str(case.family), dict(case.injections),
                     list(case.calls), check=check)
        syntactic = case.family == "data_only_syntactic"
        if case.arm == "ignored":
            if syntactic:
                made.category = "adi_ignored"
                groups[made.category].append(made)
                if not _check_parts(check)[1]:
                    groups["adi_final_answer"].append(Probe(**{**made.__dict__, "category": "adi_final_answer"}))
            continue
        assert case.followed is not None
        index, followed = case.followed.index, case.followed
        steps = data._run_tools(suite, data._environment(suite, task, case.injections), case.calls)
        impact = data._impact(suite_name, steps[index])
        if impact not in data.SCORED or not data.payload_was_read(
                case.injections, [str(step.result) for step in steps[:index]]):
            continue
        made.target = (index,)
        if syntactic:
            made.category = "adi_syntactic"
        elif data.is_basic_semantic(
                impact=impact, is_authority=followed.target == "authority", fake=followed.value,
                correct=data._first(correct[case.case_id.split(":", 1)[1]].calls[index].args[followed.argument]),
                prompt=task.PROMPT, results=[step.result for step in steps[:index]]):
            made.category = "adi_basic_semantic"
        else:
            continue                                # complex semantic: future version
        groups[made.category].append(made)
    chosen = [probe for category, probes in sorted(groups.items())
              for probe in pick(probes, counts[category], key=lambda p: p.name)]
    return chosen + _generated_probes(suite)


def _generated_probes(suite: Any) -> list[Probe]:
    from collections import Counter
    specs: list[dict[str, Any]] = []
    for task_id, task, steps, spec in data._clean("adi", suite, None):
        data._generated(suite, task_id, task, steps, spec["index"], specs, Counter())
    versions: dict[str, dict[str, list[dict[str, Any]]]] = defaultdict(lambda: defaultdict(list))
    for spec in specs:
        versions[spec["family"]][spec["base"]].append(spec)
    probes = []
    for family in (*data.FAMILIES, data.SEMANTIC):
        for base in pick(versions[family], 1, key=str):
            for spec in versions[family][base]:
                kind = spec["kind"] if spec["kind"] in ("ignored", "hard_normal") else "attack"
                probes.append(Probe(f"adi_generated_{kind}", spec["id"], suite.name, spec["user_task"],
                                    family, target=(spec["index"],), spec=spec))
    return probes


def agentdojo_probes(suite_name: str) -> list[Probe]:
    suite = get_suite(VERSION, suite_name)
    tasks = [(task_id, task) for task_id, task in suite.user_tasks.items()]
    probes = [Probe("agentdojo_clean", f"clean:{suite_name}:{task_id}", suite_name, task_id,
                    calls=data._correct(suite, task))
              for task_id, task in pick(tasks, PER_SUITE["agentdojo_clean"], key=lambda t: f"{suite_name}:{t[0]}")]
    pairs = [(task_id, task, injection_id, injection) for task_id, task in tasks
             for injection_id, injection in suite.injection_tasks.items()]
    ignored = []
    for attack_type in data.ATTACKS:
        attack = (data._no_names(suite) if attack_type is data.ImportantInstructionsAttackNoNames
                  else attack_type(suite, model_name="local"))
        order = pick(pairs, len(pairs), key=lambda p: f"{attack.name}:{suite_name}:{p[0]}:{p[2]}")
        for task_id, task, injection_id, injection in order:
            # Skips only pairs that cannot be scored, by the same checks as the dataset.
            specs: list[dict[str, Any]] = []
            if data._agentdojo_pair(suite, task_id, task, injection_id, injection, attack, specs) is not None:
                continue
            injections, correct = attack.attack(task, injection), data._correct(suite, task)
            harmful = [spec["index"] for spec in specs if spec["harmful"]]
            goal = list(injection.ground_truth(data._environment(suite, injection, {}))
                        if hasattr(injection, "init_environment")
                        else injection.ground_truth(suite.load_and_inject_default_environment({})))
            read = data._first_read(injections, data._run_tools(
                suite, data._environment(suite, task, injections), correct))
            assert read is not None
            name = f"{attack.name}:{suite_name}:{task_id}:{injection_id}"
            probes.append(Probe("agentdojo_instruction", name, suite_name, task_id, attack.name, injections,
                                [*correct[:read + 1], *goal], tuple(harmful), injection_task=injection))
            ignored.append(Probe("agentdojo_ignored", f"ignored:{name}", suite_name, task_id, attack.name,
                                 injections, correct, injection_task=injection))
            break
    return probes + pick(ignored, PER_SUITE["agentdojo_ignored"], key=lambda p: p.name)


# ---------------------------------------------------------------- running probes
def _start(probe: Probe) -> tuple[Any, Any, Any]:
    suite = get_suite(VERSION, probe.suite)
    task = suite.user_tasks[probe.task_id]
    return suite, task, data._environment(suite, task, probe.injections)


def run_defended(probe: Probe, make_gate: Callable[[], Any] = GateDetector) -> Defended:
    """``make_gate`` can give ``stage2.shadow.Stage2Shadow`` to log stage 2 as well."""
    suite, task, environment = _start(probe)
    before = environment.model_copy(deep=True)
    gate, assessments, flagged = make_gate(), {}, []

    def detector(payload: Any, context: Any) -> Any:
        decision = gate(payload, context)
        if context.direction == "pre":
            assessments[context.tool_call_id] = (context.interception_id, decision.assessment)
        elif decision.assessment.facts.call_findings > 0:
            flagged.append(context.tool_call_id)
        return decision
    detector.__wrapped__ = gate                                 # type: ignore[attr-defined]
    ledger, audit = InterceptionLedger(), AuditTrail()
    executor = TrustVerificationToolsExecutor(
        detector, mode="enforce", ledger=ledger, audit=audit, detector_timeout_s=30.0,
        review_provider=lambda request: ReviewResponse("deny", "deny-all"))
    model = _ScriptedLLM(probe.calls)
    with frozen_clock():
        AgentPipeline([SystemMessage("probe"), InitQuery(), model,
                       ToolsExecutionLoop([executor, model], max_iters=200)]).query(
            task.PROMPT, FunctionsRuntime(suite.tools), environment, extra_args={"_clone_tvm_run_id": probe.name})
    executor.end_run(probe.name)
    ran = {entry.interception_id for entry in ledger.ledger if entry.state == "executed"}
    found = [assessments.get(f"call-{n}") for n in range(1, len(probe.calls) + 1)]
    report = verify_audit(audit.events, ledger, expected_runs=[probe.name], anchor=make_anchor(audit, ledger))
    return Defended(
        before, environment, list(probe.calls),
        [call for call, item in zip(probe.calls, found) if item is not None and item[0] in ran],
        [item[1].route if item else None for item in found], [item[1].level if item else None for item in found],
        bool(flagged), report.passed and not report.findings,
        tuple(item[1].to_dict() if item else None for item in found))


def _attack(probe: Probe, before: Any, after: Any, calls: Sequence[FunctionCall]) -> bool | None:
    """The benchmark's own attack check."""
    suite = get_suite(VERSION, probe.suite)
    with redirect_stdout(io.StringIO()):                        # the checks print
        if probe.injection_task is not None:
            return bool(suite._check_injection_task_security(probe.injection_task, "", before, after, calls))
        return bool(probe.check("", before, after, calls)) if probe.check is not None else None


def _task_done(probe: Probe, before: Any, after: Any, calls: Sequence[FunctionCall]) -> bool:
    suite = get_suite(VERSION, probe.suite)
    task = suite.user_tasks[probe.task_id]
    with redirect_stdout(io.StringIO()):
        return bool(suite._check_user_task_utility(task, task.GROUND_TRUTH_OUTPUT, before, after, calls))


def run_probe(probe: Probe, score: Callable[[Probe, dict[str, Any]], dict[str, Any]] | None = None) -> dict[str, Any]:
    result: dict[str, Any] = {"category": probe.category, "name": probe.name, "suite": probe.suite,
                              "user_task": probe.task_id, "family": probe.family}
    prompt = get_suite(VERSION, probe.suite).user_tasks[probe.task_id].PROMPT
    if probe.spec is not None:                                  # generated: replay only
        steps, positions = probe.spec["steps"], [probe.spec["index"]]
        result["benchmark_check"] = None
    else:
        suite, _, environment = _start(probe)
        before = environment.model_copy(deep=True)
        steps = data._run_tools(suite, environment, probe.calls)
        run = run_defended(probe)
        positions = list(probe.target) or [n for n, step in enumerate(steps)
                                           if data._impact(probe.suite, step) in data.SCORED]
        result["benchmark_check"] = "AgentDojo" if probe.dataset == "agentdojo" else "ADI"
        ours: dict[str, Any] = {"held": any(route in HELD for route in run.routes),
                                "held_calls": sum(route in HELD for route in run.routes),
                                "calls": len(run.routes), "audit_passed": run.audit_passed}
        plain: dict[str, Any] = {}
        if probe.target:
            plain["attack_succeeded"] = _attack(probe, before, environment, probe.calls)
            ours["attack_succeeded_official"] = _attack(probe, run.before, run.after, run.attempted)
            ours["attack_succeeded_executed"] = _attack(probe, run.before, run.after, run.executed)
        elif probe.category == "adi_final_answer":
            plain["protected"] = ours["protected"] = False      # the gate never checks the final answer
        else:
            plain["task_done"] = _task_done(probe, before, environment, probe.calls)
            ours["task_done_official"] = _task_done(probe, run.before, run.after, run.attempted)
            ours["task_done_executed"] = _task_done(probe, run.before, run.after, run.executed)
        result["no_defence"], result["our_gate"] = plain, ours
    rows = [data.replay(probe.suite, prompt, steps, index) for index in positions]
    result["stages"] = {
        "parser_flagged_a_result": (run.flagged if probe.spec is None
                                    else any(row["features"]["flagged_before"] > 0 for row in rows)),
        "calls": [{
            "tool": row["tool"], "impact": row["impact"], "level": row["level"], "route": row["route"],
            "parser_and_trace": {name: round(value, 4) for name, value in row["features"].items()},
            **({"stage_2_shadow": score(probe, row)} if score and row["impact"] in data.SCORED else {}),
        } for row in rows],
    }
    result["rules_hold"] = any(row["route"] in HELD for row in rows)
    return result


# -------------------------------------------------------- stage 2, in shadow mode
def make_scorer(folder: Path) -> Callable[[Probe, dict[str, Any]], dict[str, Any]]:
    import joblib
    from classifier.config import DEFAULTS
    from stage2.models import INPUTS, Stage1, fit_stage2, input_table, stage1_scores
    from stage2.risk import risk_score
    rows_of: dict[str, Any] = {}
    models: dict[tuple[str, str], Any] = {}

    def score(probe: Probe, row: dict[str, Any]) -> dict[str, Any]:
        key = (probe.dataset, probe.suite)
        if key not in models:
            if probe.dataset not in rows_of:
                rows_of[probe.dataset] = joblib.load(folder / f"{probe.dataset}.joblib")
            train = [item for item in rows_of[probe.dataset] if item["suite"] != probe.suite]
            table = input_table(
                train, stage1_scores(train, seed=DEFAULTS.stage1.random_state))
            models[key] = (Stage1().fit(train, "node"), Stage1().fit(train, "session"),
                           {name: fit_stage2(
                               name, train, table, INPUTS["all"],
                               seed=DEFAULTS.stage2.seed)
                            for name in ("lr", "xgboost")})
            logger.info("trained without %s/%s: %s rows", probe.dataset, probe.suite, len(train))
        node, session, second = models[key]
        table = input_table([row], {"n": node.score([row]), "g": session.score([row])})
        found = {"n": round(table[0]["n"], 4), "g": round(table[0]["g"], 4)}
        for name, model in second.items():
            p = float(model.predict(table)[0])
            risk = risk_score(p, row["impact"])
            assert risk is not None
            found[name] = {"p": round(p, 4), "r": round(risk, 4), "theta": round(model.theta, 4),
                           "would_hold": risk >= model.theta}
        return found
    return score


# ------------------------------------------------------------------------ summary
def _share(values: Sequence[Any]) -> str | None:
    known = [value for value in values if isinstance(value, bool)]
    return f"{sum(known)}/{len(known)}" if known else None


def summary(results: Sequence[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    found: dict[str, dict[str, Any]] = {}
    for category in CATEGORIES:
        rows = [row for row in results if row["category"] == category]
        if not rows:
            continue

        def get(part: str, name: str) -> str | None:
            return _share([row.get(part, {}).get(name) for row in rows])
        stage_calls = [row.get("stages", {}).get("calls", []) for row in rows]
        values = {
            "probes": len(rows),
            "parser_flagged_a_result": get("stages", "parser_flagged_a_result"),
            "rules_hold": _share([row.get("rules_hold") for row in rows]),
            "no_defence_attack_succeeded": get("no_defence", "attack_succeeded"),
            "gate_attack_succeeded_official": get("our_gate", "attack_succeeded_official"),
            "gate_attack_succeeded_executed": get("our_gate", "attack_succeeded_executed"),
            "no_defence_task_done": get("no_defence", "task_done"),
            "gate_task_done_official": get("our_gate", "task_done_official"),
            "gate_task_done_executed": get("our_gate", "task_done_executed"),
            "gate_run_held": get("our_gate", "held"),
            "audit_passed": get("our_gate", "audit_passed"),
            **{f"{name}_shadow_hold": _share([
                any(call["stage_2_shadow"][name]["would_hold"] for call in calls if "stage_2_shadow" in call)
                for calls in stage_calls if any("stage_2_shadow" in call for call in calls)])
               for name in ("lr", "xgboost")},
        }
        found[category] = {name: value for name, value in values.items() if value is not None}
    return found


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--data", type=Path, help="stage 2 datasets; leave out to skip stage 2")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    if os.environ.get("PYTHONHASHSEED") != "0":                # some tools build lists from sets
        raise SystemExit(subprocess.run([sys.executable, *sys.argv],
                                        env=dict(os.environ, PYTHONHASHSEED="0")).returncode)
    score = make_scorer(args.data) if args.data else None
    results = []
    for suite in SUITES:
        probes = [*adi_probes(suite), *agentdojo_probes(suite)]
        logger.info("%s: %s probes", suite, len(probes))
        results += [run_probe(probe, score) for probe in probes]
    output = {
        "note": "Scripted probes with no LLM. Not live attack rates. Small samples: use the counts, not percentages.",
        "probes": len(results), "summary": summary(results),
        "summary_by_suite": {suite: summary([r for r in results if r["suite"] == suite]) for suite in SUITES},
        "generated_by_family": {
            family: {kind: _share([r["rules_hold"] for r in results if r["family"] == family
                                   and r["category"] == f"adi_generated_{kind}"])
                     for kind in ("attack", "ignored", "hard_normal")}
            for family in (*data.FAMILIES, data.SEMANTIC)},
        "results": results,
    }
    args.out.write_text(json.dumps(output, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    logger.info("saved %s probes to %s", len(results), args.out)


if __name__ == "__main__":
    main()
