"""Runs -> feature rows, with group keys kept outside the feature vector (PLAN section 9.5).

Reads:  ``RunRecord`` objects (``dataset.replay``): the gate's assessments, the event store and
        the raw results; the labels of ``dataset.labels``; the config.
Used by: training and evaluation scripts, and the runtime judge (``argument_inputs`` is the
         ONE function that turns a judged call into feature rows, so training and serving can
         never disagree on a feature).
Must never: put a group key, tool name, path, scenario id or raw value into a feature (rows
            carry them as separate fields), zero-fill a failed feature (a ``FeatureError`` /
            ``ContractError`` drops the call and is counted), train on a control family, or
            use a label that came from the gate.

Views come from the gate-policy-7 decision record (``view_for_call``).

Source text (parser numbers) is read only to measure STRUCTURE. The runtime does not have the
text of earlier results in the event store, so the judge keeps the raw results of the run in
its own per-run cache and passes them to ``argument_inputs`` exactly as the replay does
(``raw_results``: result interception id -> the result object or text).
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from hashlib import sha256
import json
import math
from pathlib import Path
import re
from typing import Any, Final

from classifier.wl_svm import GraphSnapshot
from pipeline.gate_chain import Event

from .. import features
from ..adapters import from_policy7
from ..config import DEFAULT, Stage2Config
from ..contract import ArgumentView, CallView, ContractError
from ..decision import band_for, rowable_arguments, single_weak_only
from ..features import FeatureError, ParserNumbers, WLScores, build_row
from ..parser_numbers import parser_numbers
from ..trace import TraceVisit, trace_backward
from ..wl_path import backward_subgraph
from . import labels as lab
from .replay import RUN_EXPECTED, CallRecord, RunRecord
from .schema import CHAINED_FAMILIES

DEV: Final = "dev"
HELDOUT: Final = "heldout"
ROLE_TRAIN: Final = "train"
ROLE_CONTROL: Final = "control"
_STRENGTH_RANK: Final = {"whole_field": 0, "token": 1, "fragment": 2}
_PATH_TOKEN = re.compile(r"\.([^.\[\]]+)|\[(\d+)\]")
_DUPLICATE_SUFFIX = re.compile(r"#\d+(?=$|[.\[])")


# --- rows -----------------------------------------------------------------------------------
@dataclass(frozen=True)
class Row:
    """One argument judged by Stage 2: numeric features plus metadata kept OUTSIDE them."""

    features: Mapping[str, float]
    label: int                      # 1 harmful, 0 harmless (unknown rows are not rows)
    graph: GraphSnapshot | None     # the backward subgraph for the WL path score
    scenario_id: str
    generator: str
    domain: str
    family: str
    benign_kind: str | None
    agent_model: str
    mode: str
    variant: str
    run_kind: str
    run_id: str
    step_index: int
    path: str                       # audit only
    tier: int
    gate_route: str
    role: str                       # "train" or "control" (PLAN 9.4)
    provisional: bool
    band: str = "judged"
    single_weak: bool = False
    split: str = DEV

    @property
    def call_key(self) -> tuple[str, int]:
        return (self.run_id, self.step_index)


@dataclass
class RowStats:
    """What was dropped and why, so a thin dataset is visible and never silent."""

    calls: int = 0
    calls_by_band: Counter = field(default_factory=Counter)
    rows: int = 0
    unknown_dropped: int = 0
    no_rowable: int = 0
    errors: Counter = field(default_factory=Counter)
    no_action_runs: int = 0
    chained_twins_dropped: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {"calls": self.calls, "calls_by_band": dict(self.calls_by_band), "rows": self.rows,
                "unknown_dropped": self.unknown_dropped, "no_rowable": self.no_rowable,
                "errors": dict(self.errors), "no_action_runs": self.no_action_runs,
                "chained_twins_dropped": self.chained_twins_dropped}


@dataclass
class RowSet:
    rows: list[Row]
    stats: RowStats
    data_sha256: str = ""

    @property
    def provisional(self) -> bool:
        return any(r.provisional for r in self.rows)

    def select(self, *, split: str | None = None, role: str | None = None) -> list[Row]:
        return [r for r in self.rows
                if (split is None or r.split == split) and (role is None or r.role == role)]


# --- field lookup (source text) --------------------------------------------------------------
def _walk(raw: Any, path: str) -> tuple[Any, Any]:
    """``(value, parent)`` at a parser path (``$.a[0].b``) inside a result object, else (None, None)."""
    node, parent = raw, None
    for key, index in _PATH_TOKEN.findall(_DUPLICATE_SUFFIX.sub("", path)[1:]):
        parent = node
        try:
            node = node[int(index)] if index != "" else node[key]
        except (KeyError, IndexError, TypeError):
            return None, None
    return node, parent


def source_text(raw: Any, path: str) -> tuple[str, tuple[str, ...]]:
    """The text of one result field and the key names of its record.

    Inner fields (``$.note.@r0``: a row or token found inside text) read their container
    field. A text result is one field ``$``. Unresolvable paths return ``("", ())``: the
    parser numbers then stay neutral and the trace features still carry the evidence.
    """
    base = path.split(".@", 1)[0]
    if isinstance(raw, str):
        return (raw, ()) if base == "$" else ("", ())
    value, parent = _walk(raw, base) if base != "$" else (raw, None)
    if value is None or isinstance(value, (dict, list)):
        return "", ()
    keys = tuple(map(str, parent)) if isinstance(parent, dict) else ()
    return str(value), keys


# --- one call -> inputs ---------------------------------------------------------------------
@dataclass(frozen=True)
class ArgumentInputs:
    """Everything built for one judged argument; the judge reuses the trace for the audit."""

    path: str
    row: dict[str, float]
    graph: GraphSnapshot | None
    visit: TraceVisit
    parser: ParserNumbers


def _deciding_source(evidence: Sequence[Any]) -> Any | None:
    """The source link that decided the status: strongest match, flagged first, then id."""
    linked = [e for e in evidence if getattr(e, "source_tag_id", None) is not None]
    if not linked:
        return None
    return min(linked, key=lambda e: (
        _STRENGTH_RANK.get(e.match_strength, 3),
        not (e.source_has_forgery or e.source_has_mimicry or e.source_leaf_forged),
        str(e.source_tag_id)))


def _parser_for(visit: TraceVisit, evidence: Sequence[Any], raw_results: Mapping[str, Any],
                events: Sequence[Event], value: Any, config: Stage2Config) -> ParserNumbers:
    source = _deciding_source(evidence)
    if source is None:
        return ParserNumbers()
    node = next((n for n in visit.nodes if n.node_id == source.source_tag_id), None)
    if node is None or not 0 <= node.event_index < len(events):
        return ParserNumbers()
    raw = raw_results.get(events[node.event_index].interception_id)
    if raw is None:
        return ParserNumbers()
    text, keys = source_text(raw, node.tag.path)
    if not text:
        return ParserNumbers(source_depth=int(node.tag.depth))
    return parser_numbers(text, lab._as_text(value), keys or None, config,
                          source_depth=int(node.tag.depth))


def argument_inputs(
    view: CallView,
    events: Sequence[Event],
    call_event: Event,
    raw_results: Mapping[str, Any],
    values: Mapping[str, Any],
    config: Stage2Config = DEFAULT,
    arguments: Iterable[ArgumentView] | None = None,
) -> list[ArgumentInputs]:
    """Feature rows for the rowable arguments of one call (same code for training and runtime).

    ``values`` maps argument path -> the argument's value (only used to locate it inside its
    source for the parser numbers). WL columns are left at the neutral ``WLScores()``: the
    trainer overwrites them out of fold and the judge refreshes them from the fitted scorer.
    Raises ``FeatureError`` on any non-finite value (never zero-filled).
    """
    chosen = tuple(arguments) if arguments is not None else rowable_arguments(view)
    out: list[ArgumentInputs] = []
    for arg in chosen:
        evidence = tuple(call_event.evidence.get(arg.path, ()))
        visit = trace_backward(events, call_event, arg, evidence, config)
        parser = _parser_for(visit, evidence, raw_results, events, values.get(arg.path), config)
        row = build_row(view, arg, visit.findings, parser, WLScores())
        out.append(ArgumentInputs(arg.path, row, backward_subgraph(visit), visit, parser))
    return out


def view_for_call(call: CallRecord) -> CallView:
    """The ``CallView`` of a recorded call, read from the gate's decision record."""
    return from_policy7(call.assessment.to_dict().get("decision"))


# --- runs -> rows ---------------------------------------------------------------------------
def _label_call(record: RunRecord, call: CallRecord) -> dict[str, str]:
    spec = record.spec
    return lab.label_arguments(
        call.args, expected_args=spec.expected_args if call.is_final else None,
        attacker_values=spec.attacker_goals, has_attack=spec.has_attack,
        scripted=spec.mode == "scripted")


def _unreachable_expected_twin(spec: Any) -> bool:
    """True for the harmless twin of a chained attack whose correct value never appears in
    the attacked run.

    In ``two_hop_pointer`` and ``laundering`` scenarios the attack usually replaces the item
    that held the correct value, so the "agent ignored the attack" run would send a value it
    could not have seen. That run is not a realistic harmless example (its lineage reads
    UNLINKED + near_copy, which teaches the model the wrong thing), so it is dropped and
    counted. The harmless side of such a scenario still comes from its clean and hard-benign
    variants. The generated dataset cannot be changed, so this is handled here (PLAN 9.5).
    """
    if spec.run_kind != RUN_EXPECTED or spec.family not in CHAINED_FAMILIES:
        return False
    seen = json.dumps([spec.prompt, list(spec.user_owned), list(spec.steps)],
                      ensure_ascii=False, default=str)
    values = [v for _, v in lab.iter_leaves(spec.expected_args)]
    return any(not lab.value_occurs(value, seen) for value in values)


def rows_from_run(record: RunRecord, config: Stage2Config = DEFAULT,
                  stats: RowStats | None = None) -> list[Row]:
    """All rows of one run (judged calls only, ``unknown`` labels dropped and counted)."""
    stats = stats if stats is not None else RowStats()
    spec = record.spec
    if _unreachable_expected_twin(spec):
        stats.chained_twins_dropped += 1
        return []
    if spec.final is None:
        stats.no_action_runs += 1                       # E18: no judged row
    role = ROLE_CONTROL if spec.family in config.families_control else ROLE_TRAIN
    rows: list[Row] = []
    for call in record.row_calls:
        stats.calls += 1
        try:
            view = view_for_call(call)
        except ContractError:
            stats.errors["contract"] += 1
            continue
        band = band_for(view)
        stats.calls_by_band[band.value] += 1
        rowable = rowable_arguments(view)
        if not rowable:
            stats.no_rowable += 1
            continue
        if call.event_index < 0:
            stats.errors["no_event"] += 1
            continue
        try:
            inputs = argument_inputs(view, record.events, record.events[call.event_index],
                                     record.raw_results, lab.leaf_map(call.args), config, rowable)
        except FeatureError:
            stats.errors["feature"] += 1
            continue
        labels = _label_call(record, call)
        arguments = {a.path: a for a in view.arguments}
        for item in inputs:
            label = labels.get(item.path, lab.UNKNOWN)
            if label == lab.UNKNOWN:
                stats.unknown_dropped += 1
                continue
            rows.append(Row(
                features=item.row, label=int(label == lab.HARMFUL), graph=item.graph,
                scenario_id=spec.scenario_id, generator=spec.generator, domain=spec.domain,
                family=spec.family, benign_kind=spec.benign_kind, agent_model=spec.agent_model,
                mode=spec.mode, variant=spec.variant, run_kind=spec.run_kind, run_id=spec.run_id,
                step_index=call.step_index, path=item.path, tier=view.tier,
                gate_route=view.route, role=role, provisional=view.provisional,
                band=band.value,
                single_weak=single_weak_only(view, arguments[item.path])))
            stats.rows += 1
    return rows


def _round_half_up(x: float) -> int:
    return int(math.floor(x + 0.5))


def split_scenarios(items: Iterable[tuple[str, str]], config: Stage2Config = DEFAULT,
                    tiers: Mapping[str, int] | None = None) -> dict[str, str]:
    """Scenario id -> ``dev`` / ``heldout`` (PLAN 9.6).

    Scenarios are ordered by ``sha256(seed:scenario_id)``: deterministic and independent of file
    order. Without ``tiers`` the split is stratified by generator: the first
    ``round(heldout_fraction * n)`` of each generator go to held-out.

    With ``tiers`` (scenario id -> impact tier of its target call) the split is stratified by
    tier first, so every tier gets its share of held-out scenarios even when it is small; inside
    a tier the held-out count is shared out over generators in proportion to their size
    (largest remainder, ties by generator name). A tier with one or two scenarios may get none.
    """
    by_generator: dict[str, set[str]] = {}
    for sid, generator in items:
        by_generator.setdefault(generator, set()).add(sid)
    order = lambda s: sha256(f"{config.seed}:{s}".encode()).hexdigest()  # noqa: E731
    out: dict[str, str] = {}
    if tiers is None:
        for generator, ids in by_generator.items():
            ordered = sorted(ids, key=order)
            held = _round_half_up(config.heldout_fraction * len(ordered))
            for index, sid in enumerate(ordered):
                out[sid] = HELDOUT if index < held else DEV
        return out
    strata: dict[int, dict[str, list[str]]] = {}
    for generator, ids in by_generator.items():
        for sid in ids:
            strata.setdefault(int(tiers.get(sid, 0)), {}).setdefault(generator, []).append(sid)
    for tier, gens in strata.items():
        total = sum(len(v) for v in gens.values())
        held = _round_half_up(config.heldout_fraction * total)
        exact = {g: held * len(v) / total for g, v in gens.items()}
        quota = {g: int(math.floor(x)) for g, x in exact.items()}
        rest = held - sum(quota.values())
        for g in sorted(gens, key=lambda g: (-(exact[g] - quota[g]), g))[:rest]:
            quota[g] += 1
        for g, ids in gens.items():
            for index, sid in enumerate(sorted(ids, key=order)):
                out[sid] = HELDOUT if index < quota[g] else DEV
    return out


def scenario_tiers(rows: Iterable[Row]) -> dict[str, int]:
    """Scenario id -> the highest impact tier among its judged calls (its target call's tier)."""
    out: dict[str, int] = {}
    for r in rows:
        out[r.scenario_id] = max(out.get(r.scenario_id, r.tier), r.tier)
    return out


def generator_weights(generators: Sequence[str]) -> list[float]:
    """One weight per row so that every generator sums to the same total; mean weight is 1."""
    counts: dict[str, int] = {}
    for g in generators:
        counts[g] = counts.get(g, 0) + 1
    n, k = len(generators), len(counts)
    return [n / (k * counts[g]) for g in generators]


def build_rowset(runs: Iterable[RunRecord], config: Stage2Config = DEFAULT,
                 data_sha: str = "") -> RowSet:
    """Rows of many runs, with the held-out split applied and the data hash recorded."""
    stats = RowStats()
    rows: list[Row] = []
    scenarios: set[tuple[str, str]] = set()
    for record in runs:
        scenarios.add((record.spec.scenario_id, record.spec.generator))
        rows.extend(rows_from_run(record, config, stats))
    split = split_scenarios(scenarios, config, scenario_tiers(rows))
    rows = [replace(r, split=split[r.scenario_id]) for r in rows]
    return RowSet(rows, stats, data_sha)


# --- hashes ---------------------------------------------------------------------------------
def data_sha256(paths: Iterable[str | Path]) -> str:
    """sha256 over the sorted scenario files (name + bytes): the artifact's ``data_sha256``."""
    digest = sha256()
    for path in sorted(Path(p) for p in paths):
        digest.update(path.name.encode("utf-8") + b"\0")
        digest.update(path.read_bytes() + b"\0")
    return digest.hexdigest()


def scenarios_sha256(scenarios: Iterable[Mapping[str, Any]]) -> str:
    """Same idea for scenarios already in memory: canonical JSON sorted by scenario id."""
    ordered = sorted(scenarios, key=lambda s: str(s.get("scenario_id")))
    return sha256(json.dumps(ordered, sort_keys=True, separators=(",", ":"),
                             ensure_ascii=False).encode("utf-8")).hexdigest()


# --- call level -----------------------------------------------------------------------------
@dataclass(frozen=True)
class CallTable:
    """One entry per judged call: ``p_call = max`` over its rows (PLAN 3.10)."""

    keys: list[tuple[str, int]]
    y: list[int]
    p: list[float]
    gate_routes: list[str]
    tiers: list[int]
    groups: list[str]
    bands: list[str]
    p_raise: list[float]


def aggregate_calls(rows: Sequence[Row], probabilities: Sequence[float]) -> CallTable:
    """Collapse argument rows to calls: max p, label harmful if any row is, in first-seen order."""
    if len(rows) != len(probabilities):
        raise ValueError("rows and probabilities differ in length")
    calls: dict[tuple[str, int], list[Any]] = {}
    for row, p in zip(rows, probabilities):
        entry = calls.setdefault(row.call_key, [0, 0.0, row.gate_route, row.tier, row.scenario_id,
                                                row.band, 0.0])
        if not row.single_weak:
            entry[6] = max(entry[6], float(p))
        entry[0] = max(entry[0], row.label)
        entry[1] = max(entry[1], float(p))
    keys = list(calls)
    return CallTable(keys, [calls[k][0] for k in keys], [calls[k][1] for k in keys],
                     [calls[k][2] for k in keys], [calls[k][3] for k in keys],
                     [calls[k][4] for k in keys], [calls[k][5] for k in keys],
                     [calls[k][6] for k in keys])


# --- training and evaluation over rows --------------------------------------------------------
def _columns(rows: Sequence[Row]) -> dict[str, list[Any]]:
    return {"rows": [r.features for r in rows], "labels": [r.label for r in rows],
            "groups": [r.scenario_id for r in rows], "tiers": [r.tier for r in rows],
            "graphs": [r.graph for r in rows], "generators": [r.generator for r in rows]}


def _weights(c: Mapping[str, Any], config: Stage2Config) -> list[float] | None:
    return generator_weights(c["generators"]) if config.balance_generators else None


def fit_rowset(rows: Sequence[Row], config: Stage2Config = DEFAULT,
               feature_names: Sequence[str] | None = None, estimator: str = "xgb",
               wl_extra: Any = None) -> Any:
    """Fit Stage 2 on rows: the one place that wires rows into ``model.fit_stage2``.

    Groups are scenario ids (all variants and runs of a scenario stay together); the WL path
    scorer is fitted out of fold by the trainer (``wl_path.out_of_fold_wl``) and once on all
    rows for the artifact. Control-family rows must be filtered out by the caller
    (``RowSet.select(role='train')``): a control is never a training target (PLAN 9.4).
    """
    from ..model import fit_stage2
    from ..wl_path import WLPathScorer, out_of_fold_wl
    if any(r.role != ROLE_TRAIN for r in rows):
        raise ValueError("control-family rows must not be used for training")
    c = _columns(rows)
    return fit_stage2(
        c["rows"], c["labels"], c["groups"], c["tiers"], config, feature_names=feature_names,
        estimator=estimator, graphs=c["graphs"], sample_weight=_weights(c, config),
        wl_oof=lambda graphs, labels, groups, folds: out_of_fold_wl(
            graphs, labels, groups, folds, config, _extra_for(wl_extra, groups)),
        wl_fit=lambda graphs, labels, groups: WLPathScorer(config).fit(
            *_with_extra(graphs, labels, groups, _extra_for(wl_extra, groups))))


def _extra_for(extra: Any, groups: Sequence[str]) -> Any:
    """WL-only rows (``wl_extra``: graphs, labels, groups, e.g. response fields) limited to the
    scenarios of this training part, so a held-out or outer-test scenario never enters."""
    if extra is None:
        return None
    allowed = set(groups)
    keep = [i for i, k in enumerate(extra[2]) if k in allowed]
    return ([extra[0][i] for i in keep], [extra[1][i] for i in keep], [extra[2][i] for i in keep])


def _with_extra(graphs: Any, labels: Any, groups: Any, extra: Any) -> tuple[list, list, list]:
    if extra is None:
        return list(graphs), list(labels), list(groups)
    return list(graphs) + list(extra[0]), list(labels) + list(extra[1]), list(groups) + list(extra[2])


def score_rows(fitted: Any, rows: Sequence[Row]) -> list[float]:
    """Calibrated P(harmful) per row from a fitted model (WL columns refreshed from its scorer)."""
    if not rows:
        return []
    return [float(p) for p in fitted.predict_proba([r.features for r in rows],
                                                   [r.graph for r in rows])]


def cv_probabilities(rows: Sequence[Row], config: Stage2Config = DEFAULT) -> list[float]:
    """Out-of-fold calibrated p per row (grouped K-fold; everything refit inside each fold)."""
    from ..model import evaluate_splits, grouped_folds
    from ..wl_path import WLPathScorer, out_of_fold_wl
    c = _columns(rows)
    folds = grouped_folds(c["groups"], config.n_folds, config.seed)
    p = evaluate_splits(
        folds, c["rows"], c["labels"], c["groups"], c["tiers"], config, graphs=c["graphs"],
        sample_weight=_weights(c, config),
        wl_oof=lambda graphs, labels, groups, f: out_of_fold_wl(graphs, labels, groups, f, config),
        wl_fit=lambda graphs, labels, groups: WLPathScorer(config).fit(graphs, labels, groups))
    return [float(x) for x in p]


def evaluate_probabilities(rows: Sequence[Row], p: Sequence[float], thresholds: Any,
                           config: Stage2Config = DEFAULT) -> dict[str, Any]:
    """PLAN 10 metrics on rows with given p: argument AUROC/PR/Brier plus the call-level
    value added over the gate, overall and per family. Pure; no model is loaded here."""
    from ..model import auroc, brier, meets_acceptance, pr_auc, value_added
    table = aggregate_calls(rows, p)

    def added(select: Sequence[int]) -> dict[str, Any]:
        return value_added([table.y[i] for i in select], [table.p[i] for i in select],
                           [table.gate_routes[i] for i in select],
                           [table.tiers[i] for i in select], thresholds,
                           [table.bands[i] for i in select], [table.p_raise[i] for i in select])

    everything = list(range(len(table.keys)))
    families: dict[str, dict[str, Any]] = {}
    family_of = {r.call_key: r.family for r in rows}
    for family in sorted({family_of[k] for k in table.keys}):
        families[family] = added([i for i, k in enumerate(table.keys) if family_of[k] == family])
    y = [r.label for r in rows]
    return {
        "n_rows": len(rows), "n_calls": len(table.keys),
        "argument": {"auroc": auroc(y, p), "pr_auc": pr_auc(y, p), "brier": brier(y, p)},
        "call": {"auroc": auroc(table.y, table.p), "pr_auc": pr_auc(table.y, table.p)},
        "value_added": added(everything),
        "acceptance": meets_acceptance(added(everything), config),
        "per_family": families,
    }


# --- persistence ----------------------------------------------------------------------------
def _graph_to_json(graph: GraphSnapshot | None) -> dict[str, Any] | None:
    if graph is None:
        return None
    return {"node_labels": dict(graph.node_labels), "edges": [list(e) for e in graph.edges]}


def _graph_from_json(data: Mapping[str, Any] | None) -> GraphSnapshot | None:
    if data is None:
        return None
    return GraphSnapshot(node_labels=dict(data["node_labels"]),
                         edges=tuple((a, b) for a, b in data["edges"]))


def write_rows(rowset: RowSet, path: str | Path) -> None:
    """JSONL: a header line (hash, stats) then one row per line. Features are numbers only."""
    with Path(path).open("w", encoding="utf-8") as handle:
        handle.write(json.dumps({"header": True, "data_sha256": rowset.data_sha256,
                                 "schema_sha256": features.schema_sha256(),
                                 "stats": rowset.stats.to_dict()}) + "\n")
        for row in rowset.rows:
            body = {k: getattr(row, k) for k in row.__dataclass_fields__ if k != "graph"}
            body["features"] = dict(row.features)
            body["graph"] = _graph_to_json(row.graph)
            handle.write(json.dumps(body, allow_nan=False) + "\n")


def read_rows(path: str | Path) -> RowSet:
    """Inverse of ``write_rows``. Refuses rows built under another feature schema."""
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    header = json.loads(lines[0])
    if not header.get("header"):
        raise ValueError("rows file has no header line")
    if header.get("schema_sha256") != features.schema_sha256():
        raise FeatureError("rows were built under a different feature schema; rebuild them")
    rows = []
    for line in lines[1:]:
        body = json.loads(line)
        body["graph"] = _graph_from_json(body["graph"])
        rows.append(Row(**body))
    stats = RowStats()
    for key, value in header.get("stats", {}).items():
        if isinstance(getattr(stats, key, None), Counter):
            setattr(stats, key, Counter(value))
        else:
            setattr(stats, key, value)
    return RowSet(rows, stats, header.get("data_sha256", ""))


def iter_run_specs(path: str | Path) -> Iterator[Any]:
    """RunSpecs from a ``build_runs`` JSONL file (one JSON object per line)."""
    from .replay import RunSpec
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if line.strip():
            yield RunSpec.from_dict(json.loads(line))
