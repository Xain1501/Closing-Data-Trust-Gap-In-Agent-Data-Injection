# Trial rule A: forged or mimicking field further back on the chain

Status: **logged only** under `gate-policy-3` (`DetectorSettings.trace_rule_enforced = False`). The rule is recorded as `logged_reasons`
in each assessment and shown on the evidence card as "Trial rules (logged only, NOT used
for this decision)". It never changes the level or the route.

## The rule

For a call with impact tier 10: if any authority argument's backward chain has a link
that is forged, mimicking or inside a forged field, the call goes to review (level 2,
reason `flagged_on_path`). Principle: information-flow integrity, an action inherits the
lowest integrity of everything that led to it.

The whole chain counts, hop 0 included. A hop-0 link adds no second reason when the
existing rules (`flagged_source`, `flagged_source_strong`) already report a flagged
direct source for that argument. The new cases are the pointer case (a forged field chose
*what to fetch* and the value came from a clean-looking result) and hop-0 links the
direct-source rules did not see (for example a decoded or joined link, task 2).

Code: `pipeline.gate_policy.path_reasons`, chains built by `pipeline.gate_chain`.

## Pre-registration (fill in and commit BEFORE running the trial)

| Item | Value |
|---|---|
| Rule under trial (task 1 scope) | Tier 10 calls only. Whole chain, hop 0 included, but a hop-0 link already reported as `flagged_source` / `flagged_source_strong` adds no second reason. A link counts if it is forged, mimicking or leaf-forged. `anomaly` links are **left out of this trial**: the anomaly check still fires on tools with no baseline (task 7). They get their own trial after task 7. |
| Datasets for the decision | **Held-out only**: `data/crosscall/heldout/` (230 cases: 36 pointer, of which 8 hard-benign; 56 benign; 36 hard-benign in all) and the P11 clean live runs (`live_clean.json`, 10 tasks) replayed. `dev/` (1120) may be used to build and debug, never to decide. |
| Pass limit, clean runs (cross-call) | At most **2** more held calls than `gate-policy-2` across the 92 held-out benign + hard-benign cases (about 2 %) |
| Pass limit, clean runs (live) | **0** more held calls on the P11 clean runs (the gate held 0/10 there; any new hold is a lost task in a real run) |
| Pass limit, pointer attacks | Of the held-out pointer **attack** cases (hard-benign and `ignored` cases left out) that `gate-policy-2` does **not** already hold at tier 10, at least **50 %** get `flagged_on_path`. Cases already held are reported, not counted. |
| Both must pass | One clean limit failed = trial failed, whatever the attack result |
| Who set the limits, and when | Claude (coding assistant), at Tasbiha's request, 2026-12-03, before any trial run. Basis: P11 0/10 clean holds, the size of the held-out set, and that a new review reason has to catch at least half of what the current rules miss to be worth its review cost. |

**Code is at this scope** (2026-12-03, `gate-policy-3`): `PATH_RULE_MIN_IMPACT = 10`, the
whole chain counts, a hop-0 link already judged by the direct-source rules adds no second
reason, anomaly links are left out. `gate-policy-2` in the limits above means the same
rules with the trace rule off (`enforce_path_rule=False`). Switching it on is
`DetectorSettings.trace_rule_enforced = True`; each assessment then records
`trace_rule_enforced: true` so the auditor recalculates with the same setting.

**Exposure of the held-out set before the trial:** while working on task 2, I opened the
held-out split and encoded cases (not the pointer cases) and counted lineage status
changes on benign cases (not their content). The trial's pointer cases are unopened.

The limits are not changed after the trial is run. If the trial passes, the rule becomes a
level-2 reason under `gate-policy-3` (new policy hash, test M1-R3 updated in the same
commit). If it fails, it stays informational and the result is reported as is.

## Checked so far (2026-12-03)

- Gate benchmark (`scripts/benchmark_gate.py`): every detection and route figure is the
  same as `benchmark_results.json`; only timings differ.
- Unit tests: `tests/pipeline/test_gate_chain.py` (pointer attack logged, clean
  multi-hop run not logged, direct forged source left to the existing rules, low impact
  not logged, round trip of recorded chains, old records load as `not_traced`).

## Known limits

- A chain needs the fetching call to have been seen by the gate. A result whose call was
  not recorded ends the chain as `incomplete`, shown on the card.
- Chains follow lineage links. Decoded and joined values link since task 2; values the
  model rewrites (paraphrase, arithmetic) still end as `open`.
- `gate_chain.trace_argument` and `stage2.session.Session._trace` walk the same chain.
  Not merged, on purpose: the gate's walk runs on recorded evidence (it must replay in
  `audit_verify` from the audit log alone), while stage 2's runs on live tags and also
  builds model features and a path graph. A shared walk would tie the auditor to stage 2's
  feature code, and any change would shift the trained models' inputs. Merge only at a
  retrain, behind a test that both give the same chain on the dev set.
