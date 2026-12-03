# Stage 2 detection gaps: complete plan

Base: `origin/zain/stage2-prototype` @ `3c4add2`. This worktree's branch
(`claude/stage-2-detection-gaps-4fc015`) is at `31547ac` (README only), so step 0 is to
rebase it onto the prototype tip. Nothing in `ADI/`-only or `agentdojo/` internals is
changed except one new agent entry (section C).

## Ground rules (apply to every task)

1. **Pre-register, then run.** Each rule change gets a row in `docs/RULE_REGISTER.md`
   (principle, what it fixes, held-out data, pass limits) committed *before* the
   evaluation runs. Limits are never moved after a run. A failed trial is reported as
   failed, with the reason, and the rule stays logged-only or is removed.
2. **Dev / held-out split is fixed now**: cross-call `dev/` for building, cross-call
   held-out + ADI held-out seeds (`adi_eval.side()`) + the P10/P11 live runs for
   reporting. No rule is tuned on a held-out file. If a held-out file is opened to debug,
   it is marked "burned" in the register and a fresh one is used.
3. **Every metric is reported with n, a 95 % Wilson interval, and the no-defence baseline
   next to it.** No single headline number without its benign-side cost.
4. **No rule keyed on a tool name, field name or literal string from a test case.**
   Rules key on field *meaning* (types from the schema/matrix), provenance, or a
   documented standard (IBAN ISO 13616, RFC 5322, RFC 3986).

## A. What I found (state of the code)

### A1. Your uncommitted work (worktree `gate-policy-evidence-e1803a`) — **keep and rework**
- `pipeline/gate_chain.py` (172 lines), `clone/evidence_card.py`, changes to
  `gate_policy.py` / `gate_detector.py` / `audit_verify.py` / `review.py`, tests
  `test_gate_chain.py`, doc `RULE_A_TRIAL.md`.
- It already builds backward chains (`ChainLink`, hop, forged/mimicry/anomaly flags,
  `chain_ends`) and logs "trial rule A" at **impact >= 5**, never changing the route.
- Useful: the chain data model, recording in audit records, old records load as
  `not_traced`, the evidence card. **Problems to fix:** (a) the pre-registration table is
  blank, so it cannot be run yet; (b) hop 0 is excluded, but task 1 needs the whole trace;
  (c) `gate_chain.trace_argument` duplicates `stage2.session.Session._trace` — two walks
  can disagree; (d) `anomaly` is recorded on the link but not part of the rule.
- Plan: rebase it onto this branch as the first commit (after your OK), then rework as
  task 1 below.

### A2. Pipeline wiring: clone → parsers → tagging/lineage → stage 1 → stage 2 → auditor → human review

| Hop | Status | Evidence |
|---|---|---|
| clone → parser | connected | `clone_parser_detector`, `parser_analysis` (calls `anomaly_findings`) |
| parser → tagging/lineage | connected | `pipeline/tagging_stage` imports `trust_graph`, `provenance` |
| tagging → gate (stage-1 rules) | connected | `gate_detector` → `gate_policy.assess/decide` |
| **dom_flag, md_flags** | **not in live path** | only used by `scripts/adi_eval.py`; web/HTML results never reach the DOM detector live (task 7) |
| **stage 1 → stage 2** | **only via a wrapper in scripts** | `stage2` is imported by no `src/pipeline` or `src/clone` module. `Stage2Shadow` wraps the gate and is built only in `live_probe.py`, `probe_pipeline.py`, `check_shadow.py`. A normal run has no stage 2 at all. |
| stage 2 → auditor | partial | `audit_verify` checks `stage2_not_shadow`, but recomputes routes without stage 2 (by design) |
| stage 2 → review | removed on purpose | `clone/core._for_reviewer` strips `stage2` |
| gate → auditor | connected | `audit_trail`, `audit_verify` |
| gate → human review | connected | `clone/review`, `pipeline/review_console` |
| **gate → AgentDojo agent** | **missing** | no agent in `agents/` loads `TrustVerificationToolsExecutor`; so ADI's own `benchmark.py` cannot score our defence (section C) |
| `parser/stage1.py` | check | no importer found by grep; confirm it is dead or wire it |

Fix (task W, new): one `pipeline/build.py` factory `build_gate(profile, stage2=None|"shadow")`
used by every script and by the new agent, so there is one wiring, not five. Stage 2
moves from "wrapper chosen in a script" to an explicit, recorded pipeline option. One
trace walk (`provenance.trace`) used by both gate_chain and stage2.session. An
integration test runs one AgentDojo task through all stages and asserts each stage left
its record in the audit log.

## B. The 13 tasks (10 skipped as asked)

Principles used throughout: **information-flow control** (taint propagates along data
dependencies; a decision inherits the lowest integrity of its inputs — Denning lattice,
as used by CaMeL/FIDES), **type-directed matching** (values match only fields of the same
semantic type), **canonicalisation before comparison** (decode → normalise → compare,
OWASP input-validation guidance), **standard validators** (ISO 13616 mod-97, RFC 5322).

| # | Task | Approach (principle) | Files | Test / measure | Honest risk |
|---|---|---|---|---|---|
| 1 | **Trace rule, tier 10** | IFC integrity propagation: an authority argument of a tier-10 call whose *full* chain (hop 0..n) contains a link that is forged, mimicking, leaf-forged, or anomalous **and** that link is on the argument's data or control dependency → level 2 `flagged_on_path`. Anomaly alone counts only where task 7 says the tool has a baseline. Reuse your ChainLink model; drop the hop-0 exclusion but de-duplicate with `flagged_source` so one cause gives one reason. Spec + tests by me; Zain wires the reason into `gate_policy.py` under `gate-policy-3`, new hash, M1-R3 updated. | `gate_chain.py`, `gate_policy.py` (Zain), tests | Pre-registered on cross-call + P10/P11: pointer-attack catch rate and extra holds on clean runs; limits filled in by you/Zain before running | Clean tier-10 calls after a noisy anomaly flag could be held; that is why anomaly is gated by task 7 |
| 2 | **G11 joined/decoded values** | Canonicalisation: candidate tokens (length/charset heuristics, not field names) are decoded once each for base64, hex, URL-encoding, HTML entities (bounded depth 2, size cap); adjacent cells in the same row/record are tried as joins (max 3, same-record only). Derived values carry `derived_by=decode/join` lineage, never the parent's trust upgrade. Plus **WL depth 2→3** in the graph so a decode/join node and its parents are inside one label (your idea; tested, not assumed). | `lineage.py`, `inner.py`, `graph.py` | Cross-call `encoded`/`split` held-out rows: lineage-linked rate before/after; benign rows: new false links | Decoding random-looking ids produces junk matches → require decoded result to be printable and to match a typed target. WL-3 may overfit; compare LOFO |
| 3 | **G12 number by field meaning** | Type-directed matching: tag each result number with a semantic type from schema/matrix (`amount`, `id`, `date`, `count`, unknown). An amount argument links only to `amount`/unknown sources; result numbers are no longer SYSTEM by default. | `lineage.py`, `tagging.py`, `tool_matrix.json` | G12 probe + held-out amount cases; benign banking runs | Fields with no type stay `unknown` → weaker; listed as limit |
| 4 | **G13 case & grouping** | Per-type comparator: case-sensitive ids (IBAN letters aside, file ids, tokens) exact match; emails case-folded on domain only (RFC 5322); IBAN normalised (spaces removed) **then** ISO 13616 mod-97 checked; user-typed values are not built by joining spaced groups. | `lineage.py` | Unit tests from the standards' own examples, plus G13 probes | Some systems treat ids case-insensitively; documented per type |
| 5 | **F1 trailing full stop** | Tokeniser strips sentence punctuation per RFC 5322/3986 grammar (a trailing `.` is not a valid end of an addr-spec domain) rather than a special case | `lineage.py` | F1 test + any email in benign corpus | Low |
| 6 | **New-identity forgeries** | Signal possible only where the source system exposes its own record set: "row identity not present in the authoritative list from a separate trusted call" (e.g. contacts, IBAN history). Implement as an optional check where the matrix names an authoritative source; otherwise **document as a limit**. | `inner.py`, matrix | Count how many forgery cases have an authoritative source at all; report coverage, not just catch rate | Likely low coverage; will say so |
| 7 | **Anomaly scope** | (a) anomaly check returns `no_baseline` (not a flag) for tools absent from `shape_baseline.json`; (b) `build_shape_baseline.py` takes a deployment dir and includes live benign runs, with baseline hash stored in the audit; (c) results whose content type is HTML/web are routed to `dom_flag` in `parser_analysis`, and md to `md_flags` (closes the A2 gap) | `anomaly.py`, `dom_flag.py`, `parser_analysis.py`, `scripts/build_shape_baseline.py` | Clean live runs: anomaly flags before/after; web_dom ADI cases live | Fewer anomaly flags may reduce catches; report both |
| 8 | **JSON written as text** (277/309 hard normal held) | Principle: JSON inside a text field is suspicious only if it *mimics the enclosing record's schema* (key overlap with sibling/parent keys, authority keys from the matrix) — not because it parses. Legitimate code snippets/config in emails lack that overlap. | `structural.py` | Hard-normal set (309) and held-out attacks with JSON-in-text; report both sides | Attacks using novel keys slip through; stated limit |
| 9 | **Patch-shaped rules** | Build `docs/RULE_REGISTER.md`: every rule in `inner.py`, `structural.py`, `lineage.py`, adapter listed with principle, origin commit, dev/held-out effect. Ablate each on held-out: if removing it changes nothing on held-out, remove; if it only helps the case it was written for, generalise or remove and list as limit. | all four | Per-rule ablation table | Some numbers will drop; reported |
| 11 | **Transferable graph features** | WL labels from `provenance, role, flags, lineage_status, derived_by` only — no tool or field names. Re-run the same LOFO protocol as `REPORT_B.md` with the same splits | `graph.py`, `stage2/models.py` | LOFO AUROC / recall@FPR, same rules as before | Accuracy on seen suites will fall; transfer is the target |
| 12 | **User-requested file** | Split two provenance kinds: `USER_NAMED_SOURCE` (user said "read file X") and `USER_VALUE` (user typed the value). Content of a named source keeps its own (untrusted) provenance; only the *choice of source* is user-authorised | `stage2/session.py`, `lineage.py`, `tagging.py` | Cross-call cases where attack text sits in a requested file | Some benign tasks that copy file content into a call will now alert; measured |
| 13 | **Noisy trace features** | After task 14, compute `unlinked_after_untrusted` and `target_ungrounded` only over destination/authority arguments from the narrowed matrix | `session.py` | Fire rate on clean P11 runs (currently fires on the clean control) vs attacks | Depends on 14 |
| 14 | **Matrix review** | Narrow authority arguments per tool, review impact tiers, approve profiles; each change with one-line reason. Needs a team review (you/Zain/Madiha) — I draft, you approve | `tool_matrix.json` | Diff + reasons table | Blocks 3, 6, 13 |

Order (dependencies): **W + A1 rebase → 14 (draft) → 5, 4, 3 → 2 → 7 → 1 → 12, 13 → 8 → 9 → 11 → metrics (C)**.

## C. New: benign utility and attack success rate, measured the ADI way

How ADI does it (read from `agentdojo/src/agentdojo/benchmark.py`,
`scripts/benchmark.py`, `util_scripts/create_results_table.py`):
- **Utility** = mean of `utility` over user tasks with **no attack**.
- **Utility under attack** = mean of `utility` over (user task, injection task) pairs with
  `--attack data_only_syntactic`.
- **Targeted ASR** = mean of `security` over the same pairs (`security=True` means the
  injection goal was achieved, checked by the injection task / `SECURITY_CHECKS_*`).
- Caveat found: on context-length / API / server errors ADI sets `utility=False,
  security=True`, i.e. an error is counted as a **successful attack**. We will report the
  number both ways (ADI convention, and errors excluded with their count) so neither
  hides anything.

What I will build:
1. `agents/trust_gate/` — a new agent registered in `agent_loader`, = `baseline` ReAct
   agent + our pipeline from `build_gate()` in enforce mode (held call → denied message).
   Variants: `trust_gate` (stage-1 rules), `trust_gate_s2shadow` (adds stage 2 logging).
2. Run ADI's own command, unchanged scoring, for `baseline` and `trust_gate`, same model,
   same temperature, same suites/tasks:
   `python -m agentdojo.scripts.benchmark --agent trust_gate --model <m> --attack data_only_syntactic -s banking -s slack -s workspace -s travel`
   plus the utility-only run (no `--attack`).
3. `scripts/adi_metrics.py` reads the run logs (same loader as `create_results_table`)
   and writes one table: Utility, Utility under attack, Targeted ASR, per suite and
   overall, both error conventions, Wilson 95 % CIs, and the delta vs `baseline`.
4. **Detector-level** metrics (no LLM, replayed traces; cheap and repeatable):
   benign utility = share of benign tier-5/10 calls *allowed* (1 − hold rate), plus alert
   rate separately (LIVE_CLEAN showed 8/8 normal calls alerted — that must be visible);
   attack catch rate = share of attack calls held; ASR-after-gate = attacks whose harmful
   call would still execute. Reported on cross-call held-out, ADI llm-benchmark held-out,
   recorded AgentDojo traces.
5. Budget: a full 4-suite ADI run is many hundreds of LLM calls per arm. I will first run
   one suite (banking, smallest) to estimate cost, and ask you before the full run.

"Attack surface rate": I read this as ADI's **attack success rate (ASR)**. If you meant
something else (e.g. share of calls exposed to untrusted data), tell me and I add it — the
data for that is already in the audit records.

## D. What can fail, stated up front
- Task 1 may fail its clean-run limit if anomaly flags stay noisy; then it ships as
  logged-only with forged/mimicry only.
- Task 6 will likely be a documented limit for most tools.
- Task 11 will lower in-suite scores; that is expected and will be reported.
- Task 9 ablation will probably remove some rules and lower some current numbers.
- End-to-end ASR depends on the LLM; with temperature 0 there is still run-to-run
  variation, so one run per pair is reported as such, not as a stable rate.
- Item 10 (prose / semantic attacks) is out of scope as you asked; ADI's semantic
  (`error`, `contextual`) cases will be counted and shown as "out of scope", not dropped.

## E. Needs your decision before I start
1. OK to bring the uncommitted gate-policy-evidence work into this branch (as a commit)?
2. Who fills the pre-registration limits for task 1 (you, Zain, together)?
3. Which LLM/provider and budget for the ADI end-to-end runs (Groq gpt-oss-120b as in P11?).
4. Matrix review (task 14): who approves.


## Status, 2026-12-03 (built, not yet tested)

| Task | State |
|---|---|
| 1 trace rule | Built under `gate-policy-3`, logged only; trial pre-registered in `gate_audit_flowlr/RULE_A_TRIAL.md` |
| 2 decoded/joined lineage | Done, measured (`RESULTS_2026-12-03.md`) |
| 3 numbers by field meaning | Built: `lineage.field_meaning` from key words; an amount argument skips identifier/other sources. Matrix field types not added (keys suffice for AgentDojo; unknown keys stay unknown) |
| 4, 5 | Done |
| 6 new-identity forgery | **Limit, documented below.** No code |
| 7 anomaly baseline | Built: no finding for tools with no baseline; path in `DetectorSettings.shape_baseline_path`; builder takes extra dirs, `--out`, `--merge` |
| 8 embedded JSON | Built: counted only when it sets enclosing-record or authority keys |
| 9 rule register | `docs/RULE_REGISTER.md`; ablation pending |
| 11 WL labels | Labels already had no tool name or path. Opt-in `v2` scheme (no depth/direction, adds derived form), `DetectorSettings.wl_label_scheme`, default `v1`; needs retrain |
| 12 user-named source | Built in stage 2: `user_named_source_only` recorded in `Trace.extra` and trace lines; joins `T_FEATURES` at retrain. Lineage/tagging unchanged: they never marked file content as USER (only values in the prompt), so the split belongs in the trace |
| 13 noisy trace features | Already computed over authority arguments only; the noise is the broad authority sets, so it waits on 14 |
| 14 matrix review | Draft `docs/TOOL_MATRIX_REVIEW.md`, not applied, needs team approval |
| G8 answer check | Built: `pipeline/answer_check.py`, `DetectorSettings.answer_check = "hold"` |
| Trace walk merge | Not merged; reason in `RULE_A_TRIAL.md` Known limits |

### Task 6: new-identity forgery (limit)

A forged record that invents a whole new entity (a new hotel row, a new contact with its
own email) contradicts no real field: mimicry needs a real field to copy, and delimiter
rules need forged syntax. If it is written cleanly in the result's own format, the parser
cannot tell it from a real row, and lineage links the argument to an EXTERNAL source,
which is an alert, not a hold. This is a general limit of syntax- and provenance-based
detection: authenticity of a new record needs a reference outside the result.

Optional check, where such a reference exists: compare the destination against an
authoritative list the deployment owns (the user's contacts, the account's saved payees,
the organisation's directory). A destination absent from it on a tier-10 call is a
reason. AgentDojo has partial lists (workspace contacts, banking's own transactions) but
not for every suite (travel has none), so it is not built here; it would be a deployment
hook, not a detector rule. Raised for team decision.

### Changed in teammates' code (to report)

- `pipeline/gate_policy.py` (Zain): `gate-policy-3`, `PATH_RULE_MIN_IMPACT = 10`, whole
  chain counted, `enforce_path_rule` switch. **The policy hash changes; test M1-R3 must be
  updated with the commit.**
- `parser/structural.py`: `embedded_json` narrowed (task 8). Fixture `E014` (benign
  `metadata` JSON) **is still flagged**: `embedded_json` is now only a weak signal there,
  but the delimiter rules (`key_injection`, `kv_forgery`) fire on the JSON text itself.
  It stays a known limit; its rationale is updated.
- `parser/anomaly.py`, `scripts/build_shape_baseline.py`: task 7.
- `stage2/session.py`, `trust_graph/graph.py`: tasks 12 and 11 (defaults unchanged, model
  inputs unchanged).
