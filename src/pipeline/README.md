# Pipeline: detector-stage integration and handoff

`src/pipeline` is the integration space for detector stages. It connects framework-neutral cloned traffic supplied by `src/clone` to parsing, tagging, graph classification, risk assessment, and review. Keep stage orchestration and shared stage state here; keep framework interception and audit behavior in `src/clone`.

## Risk gate, audit trail and FlowLR

**This section is current. Where older sections below disagree, follow this one and the
code.** In particular, the parser marks traffic as suspicious but never blocks it, and
`classifier_gate` ignores the WL-SVM score when it sets risk.

| File | Purpose |
| --- | --- |
| `gate_policy.py` | Pure rules: evidence facts -> level E0-E3 -> route table. Nothing is multiplied. |
| `user_match.py` | Whether a value is exactly what the user wrote, or is disguised, cut down or has odd characters. |
| `gate_detector.py` | Parser, tagging and lineage -> `GateAssessment`. Never blocks and never waits for a person. |
| `audit_trail.py` / `audit_verify.py` | Append-only record of each decision, and its verifier. |
| `code_version.py` | Hash of the code in `src`, saved in the audit. Check it with `run_audit.py --expected-code`. |
| `../../scripts/compare_gates.py` | One-time comparison of the gate versions on new data. |
| `review_console.py` | Reviewer that answers held calls in a terminal. |
| `../clone/review.py` | Choices for each route, the review time limit and safe text for reviewers. |
| `../classifier/flow_*.py` | **Parked:** FlowLR features, model and promotion tests. There is no trained model; do not turn one on. |

```python
audit = AuditTrail("runs/current/audit.jsonl")            # must be a new file
executor = TrustVerificationToolsExecutor(
    GateDetector("balanced"), mode="enforce",
    ledger=InterceptionLedger(storage_dir="runs/current/ledger"),
    audit=audit, audit_metadata=run_metadata(),           # from pipeline.code_version
    review_provider=ConsoleReviewer("reviewer-1"), review_timeout_s=120,
)
# ... run the task with a new, unique run id ...
executor.end_run(run_id)
anchor = make_anchor(audit, executor.ledger)              # keep this on another machine
```

Check it with `python scripts/run_audit.py --audit ... --ledger ... --anchor ... --expected-run ...`.

- With no reviewer, every held call is denied.
- Use a new run id each time. Reusing one stops its tier 5 and 10 calls.
- Anything that calls the core directly must call `check_execution` just before running a tool.
- The gate stays off unless you pass a `GateDetector`; `parser_detector` behaves as before.
- If you change a rule or table, change `POLICY_VERSION` too.
- Design, tests and results: `docs/gate_audit_flowlr/`. Known gaps and workarounds: `CRITICAL_REVIEW.md`. Decisions: `DECISIONS.md`. Both are there.

## Shared live pipeline and shadow scoring

`pipeline.factory.build_trust_pipeline` is the common AgentDojo entry point used by
`agents/trust_gate` and the live probe scripts. It creates the executor, ledger,
audit trail and detector together. Stage 2 defaults to the verified `agentdojo-lr`
model, records trace/graph features and a score, and remains shadow-only; its output
cannot change the gate's route. Pass `stage2_model=None` to build a Stage 1-only gate.

For post-hop text results, `analyze_clone_payload` also runs the existing DOM and
Markdown structural detectors when their input markers are present. Their findings
join the shared parser evidence and are attached to the text-result field tag, so
line-based findings can flow through lineage. The audit stores bounded parser/tag
summaries, stable per-interception tag IDs, stage scores/features, and decision
references; it never stores raw prompt or result values. Configured Stage 1 or Stage 2
output that is absent, failed, or truncated makes the run incomplete.
The verified model loader checks the artifact's recorded Python and library versions;
a mismatch is reported at startup rather than silently disabling Stage 2.

## Clone -> Parser flow

```mermaid
flowchart TD
    A[AgentDojo tool call or result] --> B[Clone adapter normalizes/captures payload]
    B --> C[InterceptionCore holds original]
    C --> D[Detector receives cloned payload + context]
    D --> E[analyze_clone_payload: one parse and schema pass]
    E --> F{Parse usable and schema valid?}
    F -- No --> G[Hard block: parser/schema failure]
    F -- Yes --> H[Structural scan: findings, hit count, S]
    H --> I{Detector selected}
    I -- Parser-only --> J[Allow iff no structural hits]
    I -- Risk composition --> K[Tag result skeleton: SYSTEM structure / EXTERNAL leaves]
    K --> K2[Store external strings and prompt in bounded run state]
    K2 --> K3[Link next-call arguments to prompt or earlier results]
    K3 --> L[Build trust graph]
    L --> M[Classifier probability + impact]
    M --> N[Risk formula and review policy]
    N --> O[Allow, deny, or evidence-only]
    G --> P[Clone records verdict and delivered hash]
    J --> P
    O --> P
    P --> Q[Adapter releases original or denial]
```

```mermaid
sequenceDiagram
    participant Agent
    participant Adapter as Clone / AgentDojo adapter
    participant Core as InterceptionCore
    participant Detector as Parser / risk detector
    participant Ledger
    participant Tool
    Agent->>Adapter: proposed call
    Adapter->>Core: normalized args + trusted schema
    Core->>Ledger: capture pre-hop payload
    Core->>Detector: deep copy + direction/tool/schema context
    Detector-->>Core: decision
    alt pre-hop allowed
        Core->>Tool: execute original call
        Tool-->>Adapter: formatted result
        Adapter->>Core: result + pre interception id
        Core->>Ledger: capture post-hop result
        Core->>Detector: result string + declared return schema
        Detector-->>Core: decision
        Core->>Ledger: record release/block and delivered hash
        Core-->>Agent: original result or denial
    else pre-hop blocked
        Core->>Ledger: record block and denial delivery
        Core-->>Agent: denial; tool not executed
    end
```

### Formula and decision boundaries

The parser's structural score is `S = min(1, counted_hits / max(1, boundaries))`. A boundary is a JSON object, array, or key; scalar leaf values do not increase the denominator. Duplicate keys and counted forged-structure patterns contribute hits. Parse status is separate: malformed/over-limit JSON is hard-blocked even though its `S` is zero. Schema failures are also hard-blocked. In the risk-composed path, structural hits are evidence for the classifier and risk assessment; they no longer bypass that path. Parser-only mode still blocks any counted structural hit.

The risk gate does not treat structural density `S` as a probability. It keeps the calibrated classifier score separate and computes `risk = classifier_probability * impact`. Any counted structural finding independently forces human review, even when a large boundary count makes `S` very small. If classifier evidence is unavailable, the gate also forces review. This prevents heuristic-score dilution and prevents missing model evidence from silently auto-allowing traffic. Parser/schema failures remain hard blocks; high classifier risk removes `allow` from reviewer options.

### Post-hop retention

Every post-hop result is captured in the ledger's `raw_payloads` before detector evaluation. The result remains available in memory after release or block, and ledger events retain its input hash plus the hash of the delivered observation. For durable snapshots, construct the ledger with an explicit directory:

```python
ledger = InterceptionLedger(storage_dir="runs/current/clone-ledger")
```

The ledger refreshes `ledger.jsonl`, `raw-payloads.jsonl`, and `run-metadata.jsonl` after each capture/state transition. Raw files contain tool results and may contain private data, so persistence is explicit rather than enabled by default. The live smoke runner enables persistence under a timestamped `runs/live_clone_parser_smoke/` directory, reloads the event ledger, and checks the post-hop payload hashes against the captured records.

## Current implementation

Today this folder contains:

- `clone_parser_detector.py`: a detector callback that receives a cloned payload and `DetectorContext`, creates the parser's `ToolTraffic`, runs `parse()` and `structural_flags()`, and returns a `DetectorDecision`.
- `parser_analysis.py`: shared one-pass payload normalization, parse, schema validation, and structural analysis for parser-only and risk-composed paths.
- `tests/pipeline/test_clone_parser_detector.py`: focused tests for the current bridge behavior. Check these tests when changing parser policy; an older expectation that plain prose is blocked may need reconciliation with `ParseStatus.NOT_JSON`.

The callback returns the final decision fields (`allowed`, `label`, `score`, `reason`, and `contains_adi`). Its internal `ParserAnalysis` retains the `ParseResult` and `StructuralReport` for downstream tagging/classification without reparsing. For schema checks, the adapter passes the runtime's trusted argument model for pre-hop and declared return type for post-hop.

The structural score is a deterministic heuristic, not a probability or SVM score:

```text
min(1, counted_structural_findings / parser_boundary_count)
```

The parser reports parse status separately. Plain prose without a trusted schema is `NOT_JSON`, score `0`, and blocked as `parser-untrusted`; it is accepted only when a registered direction-specific schema validates the raw text (for example, a declared string return type). Malformed object/array JSON is also blocked as `parser-untrusted` without being labeled ADI. Valid structured payloads are scanned for counted structural findings; prose containing such findings is blocked as `adi-detected`.

## How clone supplies traffic

The AgentDojo executor in `src/clone/adapters/agentdojo.py` intercepts each call/result and invokes `InterceptionCore`. Core holds the original until the detector decision and passes the detector a deep copy:

- **Pre-hop:** normalized `{"tool": tool_name, "args": args}` dict, where the adapter has applied `_framework_args`.
- **Post-hop:** the exact formatted tool-result string.

The parser bridge receives that clone as its `payload` argument. The `DetectorContext` identifies `"pre"`/`"post"`, tool name, call ID, matrix entry, and the optional runtime schema. For pre-hop the parser analyzes the cloned `args` object; for post-hop it analyzes the exact formatted result string. TVM/ledger are for mapping, trace, and audit; parser scoring does not infer schemas from them. The ledger keeps its own raw-payload snapshot, separate from the detector's working copy.

Wire the current parser bridge into the AgentDojo executor as follows:

```python
from clone import InterceptionLedger, TrustVerificationToolsExecutor, load_tool_matrix
from pipeline.clone_parser_detector import parser_detector

ledger = InterceptionLedger()
executor = TrustVerificationToolsExecutor(
    parser_detector,
    ledger=ledger,
    tool_matrix=load_tool_matrix(),
    mode="enforce",
)
```

The bridge requires context; calling `parser_detector(payload)` without it raises `ValueError`. Existing one-argument detectors remain supported by clone, but this parser bridge specifically needs the contextual callback form.

## Tagging and lineage

`pipeline.tagging_stage.analyze_and_tag` runs parser analysis and produces field tags plus a per-run lineage state. Structured post-hop results use the raw-result skeleton for true field boundaries; text results, including JSON-looking strings, remain one opaque leaf for tagging. The active default is SYSTEM for object/array structure and EXTERNAL for every scalar leaf, following the selected project policy.

`provenance.lineage.index_values` indexes normalized SYSTEM/EXTERNAL string leaves. `link_arguments` checks short values, the user prompt, whole SYSTEM values, and then exact or bounded-substring EXTERNAL values. It records `USER_MATCH`, `SYSTEM_LINK`, `EXTERNAL_LINK`, `UNLINKED`, or `BELOW_MIN`; evidence identifies source tag IDs. The adapter's batch ID prevents a tool call from linking to a result produced by a sibling call in the same assistant message. `FieldTag.has_forgery` maps counted parser findings to the owning field.

This state is in memory, bounded per run, and cleared at the terminal assistant turn when the detector exposes `end_run`. Parser tagging records evidence; the default `parser_detector` still makes its decision from parser policy. The optional risk detector consumes tags in its graph and risk path. Call screening, a separate stage-by-stage AuditTrail, SYSTEM-field profiles, and run-level classifiers are later work. Do not put tags or intermediate state into the clone ledger.

Suggested implementation sequence for the next contributor/agent:

1. Expand TVM field trust annotations from their current `unclassified` defaults using verified provenance policy.
2. Build and validate graph JSONL from labeled project/AgentDojo runs.
3. Connect a human review callback/UI to display `EvidencePanel` and capture the reviewer action.
4. Run provider-backed AgentDojo evaluation and populate evaluation JSONL.

## Classifier, risk gate, and evaluation handoff

The following reusable components are now available:

- `classifier.wl_svm`: `GraphSnapshot`, deterministic Weisfeiler-Lehman subtree features, and a linear SVM with sigmoid probability calibration. It expects the graph builder to supply categorical trust/provenance node labels and edges; it does not create graphs from raw parser output.
- `trust_graph.tagging.tag_fields`: creates side-record field tags; the tagging stage attaches per-run lineage and parser forgery findings.
- `trust_graph.graph.build_trust_graph`: builds parent-child field edges and attaches structural finding nodes.
- `classifier.train`: trains an offline, run-level artifact from labeled graph JSONL. Each row contains a unique `case_id`, `classification_unit: "run"`, `label` (`benign` or `attack`), and `graph` with `node_labels` and `edges`. Each class needs at least two examples for calibration.
- `pipeline.classifier_gate.classify_and_assess`: applies classifier probability to trusted impact tier (1/5/10) and keeps parser structural density as separate evidence.
- `pipeline.risk_gate`: `risk = classifier_probability * impact`. Risk below 1 auto-allows only when there are no structural hits and classifier evidence exists; `[1, 5)` requires review; `>=5` requires review with `allow` removed. Any structural hit or missing classifier forces review regardless of the numeric risk score.
- `pipeline.evidence_panel`: deterministic JSON evidence packet for a reviewer; it does not call an LLM or expose raw untrusted content automatically.
- `pipeline.evaluation`: computes attack success rate, benign utility, utility under attack, false positive/negative rates, and human approval accuracy from per-case JSONL results.
- `pipeline.risk_detector.make_risk_detector`: retained as a compatibility guard and raises an error. The WL-SVM is trained on complete runs, not partial interception prefixes, and is not an online decision classifier. Use `parser_detector` for live interception.

Example commands (run from the repository root in PowerShell):

```powershell
$env:PYTHONPATH = "src;agentdojo/src"
# For a controlled injection-present/absent experiment, also record matched clean replays:
python scripts/record_attack_traces.py --input .\runs\baseline_openai_gpt-oss-120b .\runs\baseline_llama-3.3-70b-versatile --output .\out\paired_attack --paired-clean-output .\out\paired_clean
python -m classifier.graph_dataset --benign-traces .\out\paired_clean --attack-runs .\out\paired_attack --require-matched-pairs --require-benchmark-family agentdojo --require-attack-family data_only_syntactic --output-dir .\out\wl_svm_data
python -m classifier.train .\out\wl_svm_data\graphs_train.jsonl .\out\wl_svm_data\wl_svm.joblib
python -m classifier.evaluate .\out\wl_svm_data\wl_svm.joblib .\out\wl_svm_data\graphs_test.jsonl

# Test generalization to an attack family not used for training:
python -m classifier.graph_dataset --benign-traces .\out\paired_clean --attack-runs .\out\paired_attack --require-matched-pairs --holdout-attack-family data_only_semantic --output-dir .\out\wl_svm_holdout_semantic

$env:PYTHONPATH = "src"
python -m pipeline.evaluation .\evaluation_cases.jsonl
```

`classifier.graph_dataset` creates one complete graph per labeled trace, preserves raw-result lineage and explicit assistant-call batches, and splits related suite/task groups together. It distinguishes `benchmark_family` from `attack_family`; the vendored AgentDojo `data_only_*` attacks are attack families within AgentDojo, not a separate benchmark corpus. Matched clean replays use the same recorded tool-call sequence in the default environment; they support injection-presence experiments only, not natural agent utility or attack-success claims. Use `--holdout-attack-family`, `--holdout-benchmark-family`, and `--holdout-source` to test grouped generalization; the requested holdout must exist, and all variants of a task remain together. Generated data belongs under `out/` or `runs/`, not source control. Per-decision metrics are invalid when the only label is the enclosing run label; `classifier.per_decision` rejects that evaluation.

The run-level model is used only for offline training and evaluation. `--risk-model` is rejected by the live smoke script because a partial graph at an interception is not the complete-run input used in training. The default live `parser_detector` path remains unchanged. Current TVM impact tiers are policy defaults and current field classes are `unclassified`, so those fields conservatively tag as `UT`.

## Testing and validation

Run from the repository root:

```powershell
python -m pytest -q --durations=5 tests\clone\test_static.py
python -m pytest -q --durations=5 tests\parser
python -m pytest -q --durations=5 tests\pipeline\test_clone_parser_detector.py
```

The clone static tests cover interception lifecycle, ledger/hash behavior, matrix lookups, import isolation, and a fake/local AgentDojo runtime. Parser tests use fixed fixtures. These are **static/local tests only**: the integration has **not been tested with Groq** or a live Groq-backed AgentDojo pipeline. A Groq-backed run must still validate pre/post call behavior, model-visible observations, detector latency/timeouts, and `off`/`passthrough`/`enforce` outcomes.

The pipeline bridge test command may currently fail if its legacy assertion still expects ordinary prose to be blocked. Under the current `NOT_JSON` policy, clean prose is allowed. Update that expectation only when the test is reviewed against the intended parser policy; do not hide the mismatch by skipping the test.

## Handoff rules for AI agents and teammates

- Read `src/clone/README.md` for the interception API, mode behavior, hashes, TVM, ledger, and exports.
- Extend detector stages under `src/pipeline`; avoid coupling tagging to AgentDojo or clone internals.
- Treat the cloned payload as the detector's traffic input. The parser score is an analysis result; the ledger is audit-only for tagging.
- Preserve direction, tool name, call ID, and stable parser field paths through stages.
- A missing score/tag/classifier output means “not produced,” not “clean.”
- Do not claim live-provider compatibility until a Groq-backed AgentDojo integration run has passed.
