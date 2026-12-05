# Dashboard notes (for the agent updating the dashboard)

The dashboard (`dashboard/app.py`, loaders in `dashboard/data_loader.py`, tests in
`tests/dashboard/`) is a Streamlit viewer. Start it as described in `dashboard/README.md`. It is a
consumer of files written by the pipeline; it never produces or changes them.

## What it reads today

- **Benchmark results**: AgentDojo JSON files, `<logdir>/<pipeline>/<suite>/<user_task>/<attack>/<injection_task>.json`
  (`load_results`, `summarise`). Default folder `runs/`.
- **Audit trails**: JSONL, one event per line (`load_audit_files`, `load_audit`, `describe_event`,
  `audit_counts`, `stage2_rows`, `stage2_summary`, `stage2_model`, `proof_verification`).
  Default folder `runs/audit/`.
- **Saved session graphs**: HTML files in `out/session_graphs/`.
- The e2e proof folder (`scripts/xgb_stage2/e2e_proof.py --out <folder>`): `audit/<adapter>-<case>.jsonl`
  plus `summary.json` with the auditor result.

The dashboard does not read the ledger itself (the auditor needs the live ledger), and it does not
open reviewer evidence cards directly. If you add either, read the files only.

## Audit event types (contract)

Writer: `src/pipeline/audit_trail.py` (`EVENT_TYPES`). Each event has `type` (the loader also
accepts `event_type`), `run_id`, `interception_id` (empty for run events), `time`, `hash`, `body`.

| Event | Notes |
|---|---|
| `run_started` | body may declare `stage2_model` (`{name, sha256}`) and the WL model; first event of a run |
| `evidence_recorded` | parser/tagging/lineage findings; `body.assessment.facts.call_findings` is read for the title |
| `assessment_recorded` | `body.assessment` holds the decision record: `route`, `tool_name`, `facts`; WL block under `assessment["wl"]`; XGBoost Stage 2 block under `assessment["stage2"]` |
| `review_requested` | a call or response was held for a reviewer |
| `review_resolved` | `body.action`, `body.cause` (for example `no_reviewer`); `phase` is `"post"` for responses |
| `outcome_recorded` | what actually happened to the call (executed or not) |
| `run_closed` | last event; a run without it is incomplete |
| `answer_checked`, `answer_assessment_recorded`, `answer_review_requested`, `answer_review_resolved` | final-answer check (labels in `EVENT_LABELS`) |

**Responses now also have routes and review events.** Before, only tool calls were assessed. Now a
tool response gets its own `assessment_recorded`, and may get `review_requested` and
`review_resolved` (with `phase: "post"`). Responses are judged by the same gate rules, except the
grounding rules R9/R10 and `chain_open`, routed by the tier of the producing tool. Routes:
`pass`, `alert`, `review` (held for reviewer), `restricted` (withheld; the agent is told to make
the call again). The loader labels every `assessment_recorded` as "Tool call decision": update the
wording to distinguish call and response, using the fields that the event carries (check a real
trail for the discriminating field before relying on a name; do not guess).

### Fields that are contracts (do not rename, do not assume extra ones)

- `type`, `run_id`, `interception_id`, `time`, `hash`, `body`.
- `body.assessment.route`, `.tool_name`, `.facts.call_findings`.
- `body.assessment.wl` (WL-SVM block: records only, labels `wl-p7-4`; it never changes a route).
- `body.assessment.stage2` (Stage 2 block). Only blocks whose `version` starts with `xgb-` are read.
  Fields used: `status` (`decided` / `error`), `band`, `gate_route`, `final_route`, `reason.code`,
  `thresholds` (`tier`, `low`, `high`), `p_call`, `arguments[].path/p/top_contributions`,
  `latency_ms`, `model_sha256`.
- Reason codes: `stage2_risk`, `stage2_clear`, `stage2_lower`, `stage2_keep`, `stage2_unavailable`,
  `stage2_error`, `stage2_policy_mismatch` (`STAGE2_REASONS`; a test checks each has a description).
- `body.action`, `body.cause`, `body.status`, `body.mode` of review and run events.

Read missing fields with `.get`; older trails lack the `wl` and `stage2` blocks, and older shadow-mode
Stage 2 blocks (no `xgb-` prefix) must stay ignored. Stage 2 never sets `restricted`.

## Rules

- Read-only consumer: never write to, rename or "repair" audit or ledger files. Do not add buttons that do.
- Do not import detector internals (gate, parser, Stage 2, WL code) into the dashboard beyond the
  loaders already used. Copy descriptions of codes into `data_loader.py`, as is done for the Stage 2 reasons.
- Keep `tests/dashboard` passing: `python -m pytest -q tests/dashboard` (the app-render test is
  skipped unless `dashboard/requirements.txt` packages are installed; install them and run it).
- Add a loader test for each new field you read (`tests/dashboard/test_data_loader.py`).
- Any audit file the dashboard displays must still pass the audit verifier:
  `python scripts/run_audit.py --audit <file> --ledger <ledger>` (exit 0). Do not edit a file to make
  the dashboard show it.
- Audit data can contain tool outputs; keep the dashboard on a trusted local machine and do not
  publish screenshots of real data.

## Suggested updates

1. Show response assessments next to call assessments (column: call or response, producing tool tier).
2. Show review events for responses (`review_requested`, `review_resolved`, phase `post`).
3. Show the WL block per assessment (score and novelty, read-only).
4. Keep the Stage 2 view; extend it to response rows if the Stage 2 block is present there.
5. Update the overview text of `dashboard/README.md` and the supervisor guide tab to match.
