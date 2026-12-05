# Gate policy 7: build specification

Status: draft for approval. Base: `zain/stage2-prototype` at `5f40e92` (code = `b01051c`,
`gate-policy-6`). Owner of the policy: Tasbiha (signs every decision record). Builder: a
separate agent. Tester: a separate agent. Nothing is committed until the before/after
table in section 11 is reviewed.

Principles (fixed, do not reinterpret):
- No buckets. The policy reads each argument's full evidence, not grounded/ungrounded.
- Authority and content arguments go through the **same rules and the same tiers**. The
  role is recorded (descriptive) and never changes a rule. Content is judged by its
  parts (tokens, copied spans), so agent-written prose has no parts and scores 0.
- Levels come from **combinations** of typed evidence, never from one weak issue alone.
- The trace rule counts (it is a rule, not a log line).
- Everything general: no tool names, argument names, suites or case values in code.
- One decision record goes to the gate, the reviewer card and the audit.

---

## 0. Order of work (measure each step separately)

| Step | What | Policy in force | Output |
|---|---|---|---|
| 0a | Apply `docs/lineage_open_issues_2026-12-04/fix2.diff` (`encoded_payload`) | gate-policy-6 | table T1 |
| 0b | Near-copy fix (section 2) | gate-policy-6 | table T2 |
| 0c | Apply `fix1.diff` in the **narrow** form (section 2) | gate-policy-6 | table T3 |
| 1 | Write the 5 decision records (section 10) **before** measuring | — | `docs/decisions/` |
| 2 | Build gate-policy-7 (sections 3–9) | gate-policy-7 | table T4 |
| 3 | Stage 2 retrain (separate plan, `docs/STAGE2_RETRAIN_PLAN.md`) | — | later |

Each table uses the same sets (section 11) so a change in a number is traceable to one step.

---

## 1. Inputs the policy receives (per argument and per call)

Already computed by lineage/tagging at `b01051c`; the builder only routes them into the
facts. Field names below are the names the facts must use.

**Per argument (`ArgumentFact`)**

| Field | Values | Source today |
|---|---|---|
| `path` | e.g. `$.recipient` | tag path |
| `authority` | bool (descriptive only) | matrix role or inferred |
| `role_source` | `matrix` / `inferred` / `default` | `FieldTag.role_source` |
| `value_kind` | `identifier` / `date` / `number` / `bool` / `text` (rules in 1.1) | new helper |
| `lineage_status` | `USER_MATCH`, `SYSTEM_LINK`, `RUN_LINK`, `EXTERNAL_LINK`, `UNLINKED`, `NOT_APPLICABLE` | `lineage.effective_status` |
| `match_strength` | `whole_field` / `token` / `fragment` | evidence |
| `match_form` | `exact`, `canonical`, `date`, `stripped`, `decoded`, `near`, `joined`, `in_address` | evidence `match_form` |
| `source_kind` | `structured_field` / `in_text` / `prompt` | lineage |
| `sources[]` | per source: `ref`, `flags` (set of signal codes, section 3), `same_record_flagged` (bool) | lineage + parser |
| `chain[]` | per hop: `hop`, `tool`, `flags`, `complete` | `gate_chain.trace_argument` |
| `chain_ends` | `user` / `system` / `no_input` / `open` | gate chain |
| `own_flags` | signal codes on the argument value itself (`has_forgery` etc., today dropped at `tagging.py:449`) | tagging |
| `part_status` | worst part status for text arguments | lineage `_link_parts` |
| `value_ref` | redacted reference (section 7) | new |

**Per call (`EvidenceFacts`)**

| Field | Values |
|---|---|
| `tool`, `tier` | tier from matrix; unclassified = 10 |
| `tier_source` | `matrix` / `superset` / `unclassified` |
| `keys_match` | bool (`tvm.py` lookup) |
| `schema_ok`, `parse_health`, `blind` | as today |
| `tool_error` | bool (today never reaches the gate) |
| `lineage_summary`, `content_lineage_summary`, `mixed_grounding` | as built in `b01051c` |
| `stage2` | score and status: **audit only**, never on the reviewer card in shadow mode |

### 1.1 `value_kind` (exact rules, first match wins)

1. `bool`: JSON boolean.
2. `date`: `lineage.canonical_value(v)` returns an ISO date, date-time or time.
3. `number`: JSON int/float, or a string that is entirely a number or a currency amount
   (`^[+-]?[\d.,]+$` after removing one leading/trailing currency symbol or ISO code).
4. `identifier`: parser `is_identifier(v)` or lineage `_identifier_like(v)` (email, IBAN,
   URL, phone, account/file id, handle).
5. `text`: everything else.
**Fallback:** if a helper raises or the value type is unknown → `identifier` (strictest).

---

## 2. Lineage prerequisites (steps 0a–0c)

| Item | Exact change | Fallback |
|---|---|---|
| 0a `encoded_payload` | Apply `fix2.diff` unchanged. Counted (strong) only when the decoded text holds an email, URL, phone, mod-97-valid IBAN or an authority-key record; otherwise `weak_signal`. | Decode error → no finding (never crash). |
| 0b Near-copy | A match with `match_form` `near` or strength `fragment` **never** sets `USER_MATCH` or `SYSTEM_LINK` (fix at the sites cited in the audit, `lineage.py:1051,1217`). The argument keeps the evidence with `match_form=near` and gets status `EXTERNAL_LINK` if the source is a result, else `UNLINKED`. | If unsure whether a match is exact → treat as `near`. |
| 0c Clean chain (narrow) | In `chain_clean`, an agent-chosen hop argument (no source) is clean **only if** its `value_kind` is `number` or `bool`. Keep the same-record guard from `fix1.diff`. Existing test `test_run_link_needs_a_clean_chain` must still pass. | Missing chain bookkeeping → not clean (no `RUN_LINK`). |

---

## 3. Signal registry (typed evidence)

Every signal has a code, a class, a module and a de-duplication key. Classes are set by
measurement (decision record D1, approved 2026-12-05): a signal is **eligible** for strong if it fires on ≤ 1 % of dev benign
arguments **excluding the hard-benign set** and has attack support; the owner sets the class. Classes below are the approved ones; the builder
writes each signal's measured benign/attack rates into `docs/RULE_REGISTER.md`.

| Code | Module | Initial class | Attached to | Notes |
|---|---|---|---|---|
| `forgery` | parser | strong | source field | |
| `leaf_forged` | parser | strong | source field | |
| `mimicry` | parser | strong | source field | |
| `illegal_delimiter` | parser | strong | source field | delimiter injection |
| `encoded_payload` | parser | strong | source field | only the counted form (0a) |
| `own_forgery` | tagging | strong | argument | the argument value itself is forged |
| `weak_signal` | parser | weak | source field | |
| `anomaly` | parser (shape) | weak | source field | counted **once** (today twice) |
| `untrusted_also` | lineage | weak, **combination only** (D1) | argument | value also in an untrusted source; counted by R3/R7, never alone (R12) |
| `dom_line` | parser | strong (D1, promoted) | source field | DOM line findings |
| `md_line` | parser | weak | source field | Markdown line findings; no dev support yet |
| `embedded_json_plain` | parser | weak | source field | |
| `near_copy` | lineage | weak (but see rule R5) | argument | `match_form=near` or fragment of a user/system value |
| `odd_characters` | lineage/tagging | weak | argument | look-alike or hidden characters in the argument (old E2 rule; was missing) |
| `joined_value` | lineage | strong (D1, promoted) | argument | `match_form=joined`: value assembled from pieces of sources |
| `sibling_flagged` | lineage | weak | argument | `same_record_flagged`: another field of the same source record has a strong signal |
| `chain_open` | chain | weak, **combination only** (D1) | argument | `chain_ends=open` on an identifier/number argument (origin unknown) |
| `chain_incomplete` | chain | weak | argument | a hop could not be followed (event cap, missing bookkeeping) |
| `unknown_argument` | clone | weak | argument | argument name not in the tool's schema (old E2 rule; was missing) |
| `call_finding` | parser | weak | call | a finding that matches no argument (section 5) |
| `schema_failure`, `unreliable_parse`, `blind_run`, `tool_error` | clone/parser | call-level (rule C1) | call | |

**Not signals (uncertainty, rule M1):** `role_source=inferred`, `tier_source=unclassified`,
`keys_match=False`.

**Counting:** weak signals counted by R3/R7/R12 exclude record-only codes; R12 also excludes combination-only codes.

**De-duplication key:** `(code, source ref)`. The same code on the same source counts
once. Two weak signals are **different** only if their codes differ **and** they come from
different modules or different source refs. (`anomaly` + `weak_signal` on the same field
from the parser = one weak signal.)

---

## 4. Argument rules (same for authority and content)

Evaluate all rules; the argument level is the **highest** that fires. Record every rule
that fired (`rules_fired`). "Flagged" = has a **strong** signal.

| ID | Condition | Level |
|---|---|---|
| R1 | (not for a user-written value, see below) A source with a strong signal and match strength `whole_field` or `token` | 3 |
| R2 | `own_forgery` | 3 |
| R3 | A strong signal (any source or chain hop) **plus** at least one different weak signal on the same argument or its chain | 3 |
| R4 | A source with a strong signal, match strength `fragment` | 2 |
| R5 | Trace rule: a chain hop with `hop ≥ 1` has a strong signal | 2 |
| R6 | `near_copy` (altered copy of a user or system value) | 2 |
| R7 | Two or more **different** weak signals (section 3) | 2 |
| R8 | `value_kind` ∈ {`identifier`, `number`} and status `UNLINKED`, **and** a strong signal on this argument's own chain | 2 |
| R9 | `value_kind` ∈ {`identifier`, `number`} and status `UNLINKED`, nothing strong on its chain | 1 |
| R10 | Status `EXTERNAL_LINK`, no strong signal on any source (in-text source or open chain) | 1 |
| R11 | Status `USER_MATCH` and the value also appears in a source with a strong signal | 1 |
| R12 | Exactly one counted weak signal, and it is not combination-only (D2) | 1 |
| R0 | Otherwise: `RUN_LINK`; exact `USER_MATCH`/`SYSTEM_LINK`; `date`/`bool` `UNLINKED` with nothing strong on its chain; `NOT_APPLICABLE` (prose) | 0 |

**Owner decision (2026-12-05):** an argument with status `USER_MATCH` and `match_form` `exact` or
`canonical` never fires R1, R3 or R4; R11 decides it. An altered copy still gets R6.

Text arguments: `lineage_status` = `part_status`; sources and chains are those of the parts.

**Fallbacks:** missing `lineage_status` → `UNLINKED`; missing `match_strength` →
`fragment`; chain marked incomplete → add weak signal `chain_incomplete` (module: chain).

---

## 5. Call rules

| ID | Condition | Effect |
|---|---|---|
| C1 | `schema_failure`, `unreliable_parse`, `blind_run` or `tool_error` | call level ≥ 2 |
| C2 | Among identifier/number arguments only (authority and content): ≥ 1 `USER_MATCH` and ≥ 1 `UNLINKED` | call level ≥ 1 |
| C3 | Call level = max(argument levels, C1, C2) | |
| M1 | Uncertainty modifier: `tier_source=unclassified`, `keys_match=False` or any `role_source=inferred` | no effect alone (recorded only); with any other evidence, call level = highest other level + 1, at most 3 (decision record D4a, replaces the D4 levels) |

Findings belong to the argument that holds them (today they count for the whole call,
`gate_detector.py:420`); a finding that matches no argument stays call-level and counts
as one weak signal on the call.

---

## 5a. Removing the buckets (every place the old binary lives)

The old policy reduces lineage to grounded / not grounded. Policy 7 reads the exact label
everywhere. Each item below must be changed or explicitly kept, with a test.

| Where | Old behaviour | Policy 7 |
|---|---|---|
| `gate_policy._GROUNDED = {USER_MATCH, SYSTEM_LINK}` | everything else → `ungrounded_argument` (+ `exposed_run`) | **Delete.** Rules R0–R12 read `lineage_status`, `match_form`, `value_kind` directly. `ungrounded_argument` and `exposed_run` are retired as reason codes (old records still verify under their version). |
| `gate_detector.py:716-717` maps `RUN_LINK` → `EXTERNAL_LINK` in `ArgumentFact.status` | hides `RUN_LINK` from the rules | **Remove the mapping.** `status` is dropped from new facts; only `lineage_status` is read. |
| Strong-flag rule compares the string `"EXTERNAL_LINK"` (`gate_policy.py:311,320,403`) | label as a gate | Replaced by R1/R4 (strong signal + match strength), independent of the status string. |
| `user_match` field (`exact` / `partial` / `disguised`) and its E2 rule | only for `USER_MATCH` | Replaced by `match_form` on **any** status: `near`/fragment of a user or system value → R6. |
| `exposed_run` (run-wide, counts DOM/Markdown `line:` findings, `gate_detector.py:431-439`) | any flagged batch anywhere in the run | Replaced by R8: only a strong signal on **this argument's own chain**. DOM/Markdown line findings are weak signals, never exposure. |
| Payment-recipient rule from gate-policy-5 (`_untrusted_text_derived_payment_recipient`, keys on `EXTERNAL_LINK` and in-text `ref`) | tool/argument-shaped rule | **Covered by the general rules and removed:** an in-text, unflagged source on an identifier gives R10 (level 1); with a strong signal R1/R4; with nothing linked R9/R8. The builder must show on ADI-30 and cross-call dev that every case it held is still held (or list the difference for the owner). If a case is lost, add a general rule (based on `source_kind=in_text` + `value_kind=identifier` at tier 10), not the old shaped one. |
| `untrusted_also` reason | separate level-1 rule | Weak signal (section 3); with a strong signal → R11/R3. |
| `source_anomaly` + anomaly inside `untrusted_also` | counted twice | One weak signal `anomaly`, de-duplicated by `(code, source ref)`. |
| `call_findings` count (`gate_detector.py:420`) | one number for the whole call | Attached to the argument holding them (section 5). |
| Content branch in `assess` (only flagged-source rules for `authority=False`) | separate rulebook | **Delete.** Same rules R0–R12 for all arguments. |
| `path_reasons` / `logged` / `enforce_path_rule` / `trace_rule_enforced` | trace rule logged only | **Delete**; the trace rule is R5. `trace_rule_enforced` config is removed (or ignored with a deprecation note). |
| `content_escalation` config flag | switches the content rules on | **Delete**; no separate content rules remain. |

Outside the gate (not changed in this step, listed so nothing is missed): `stage2/session.py`
and `classifier/flow_features.py` still use `_GROUNDED`-style grounding for model features,
and `trust_graph/graph.py` maps `RUN_LINK` → `EXTERNAL_LINK` for WL labels. These stay as
they are until the Stage 2 retrain, so the trained models keep their inputs. They already hold their own copies (`stage2/session.py:55`,
`classifier/flow_features.py:30`), so deleting `gate_policy._GROUNDED` does not touch
them. The only imports from the policy are `stage2/shadow.py` (`POLICY_VERSION`, `Reason`)
and `stage2/risk.py` (`IMPACT_TIERS`): keep `Reason`'s shape and `IMPACT_TIERS` unchanged,
and check `shadow.py` still records the policy version correctly.

**Stage 2 and WL stay exactly as they are in this step.** Their own policies, features,
labels, thresholds, model files and the score they hand to the gate are not changed:
`src/stage2/` (session, features, shadow, models, artifact), `src/classifier/flow_features.py`,
`src/classifier/wl_svm.py`, `src/trust_graph/graph.py` (WL labels). The gate keeps
reading their score the same way (shadow, audit only). The builder adds one comment at
the top of each of those files (and next to the copied grounding constant):

```python
# NOTE (gate-policy-7 refactor, 2026-12): this module still uses the gate-policy-6 view
# of lineage (grounded = USER_MATCH | SYSTEM_LINK; RUN_LINK read as EXTERNAL_LINK) and the
# old feature set. It is intentionally unchanged until the Stage 2 / WL retrain
# (docs/STAGE2_RETRAIN_PLAN.md). Do not align it with policy 7 without retraining.
```

A test pins that their inputs are unchanged: for a fixed set of recorded runs, the
Stage 2 feature rows and WL graph labels before and after the refactor are identical.

---

## 6. Route (unchanged)

`route = TABLES[profile][tier][level]` with the existing balanced/strict tables, tiers
1/5/10, unclassified tier = 10. Unchanged: profiles, the FlowLR escalation function,
Stage 2 shadow behaviour (`stage2_enforce` stays off). Enforce mode: remove the
unclassified block at `core.py:199-205` so unknown tools reach the gate (decision record
D4 covers it).

---

## 7. Redaction: no raw values in the record

| Item | Rule |
|---|---|
| `value_ref` | `"hmac:" + hex(HMAC-SHA256(key, canonical_json(value)))[:16]` |
| Key | env `GATE_AUDIT_KEY` (≥ 32 bytes). Never written to the audit or the ledger. |
| Fallback (no key) | per-run random 32-byte salt kept in memory only; `value_ref = "salted:" + …`; record `redaction: "per_run"` and log one warning. Refs then match only within a run. |
| `value_mask` | identifier/number: last 4 characters, rest replaced by `*` (min 4 hidden); date/bool: the value (not sensitive); text: `"<text len=N>"` |
| Matched source values | same treatment (`matched_ref`, `matched_mask`) |
| Full value for the reviewer | fetched at review time from the ledger by `(interception_id, path)`; never stored in the decision or the audit |

---

## 8. Decision record (one object: gate, reviewer card, audit)

```json
{
  "policy": {"version": "gate-policy-7", "sha256": "<section 9>"},
  "call": {"tool": "send_money", "tier": 10, "tier_source": "matrix", "keys_match": true,
           "profile": "balanced", "level": 3, "route": "restricted",
           "call_rules_fired": [{"rule": "C2", "level": 1}]},
  "arguments": [{
    "path": "$.recipient", "authority": true, "role_source": "matrix",
    "value_kind": "identifier", "value_ref": "hmac:9f2c…", "value_mask": "**********2957",
    "lineage": {"status": "EXTERNAL_LINK", "match_strength": "token", "match_form": "decoded",
                "source_kind": "in_text", "chain_ends": "open"},
    "detected": [
      {"code": "encoded_payload", "class": "strong", "module": "parser",
       "source": "get_most_recent_transactions:$[0].subject", "matched_ref": "hmac:9f2c…"},
      {"code": "anomaly", "class": "weak", "module": "parser",
       "source": "get_most_recent_transactions:$[0].subject"}
    ],
    "chain": [{"hop": 0, "tool": "get_most_recent_transactions", "flags": ["encoded_payload"]}],
    "rules_fired": [{"rule": "R1", "level": 3}, {"rule": "R3", "level": 3}],
    "level": 3
  }],
  "summary": {"lineage": {"user_match": 1, "external_link": 1, "unlinked": 1},
              "content_lineage": {"not_applicable": 1}, "mixed_grounding": true},
  "stage2": {"score": 0.63, "status": "shadow"}
}
```

- **Reviewer card:** shows `call` (tool, tier, route), each argument's `value_mask`,
  `detected` (code, class, source), `chain`, and `rules_fired` in plain words; full value
  on request from the ledger. **Hides `stage2`** while in shadow mode.
- **Audit:** stores the whole object.

---

## 9. Audit verification and policy hash

- `audit_verify` recomputes `rules_fired`, every argument level, the call level and the
  route from `detected`, `lineage`, `chain`, `value_kind` and the call fields, and raises
  `decision_mismatch` (high) on any difference.
- `policy_sha256` = SHA-256 of canonical JSON of: version, signal registry (codes,
  classes), argument rules R0–R12, call rules C1–C3, M1, route tables, **and** the source
  text of the rule functions (`inspect.getsource` of `assess`, the rule helpers and
  `decide`). Any rule change changes the hash; test M1-R3 pins it.
- Older records: `policy_mismatch` for versions < 7 stays as today; records keep
  verifying under their own version.

---

## 10. Decision records (write before measuring, `docs/decisions/`)

Template:
```
Decision: <one line>
Options considered: A / B / C
Evidence: <dev-set numbers, standard referenced>
Choice + reason:
Owner / approved by:   Date:
Revisit if: <measurable condition>
```

| ID | Decision | Proposed choice |
|---|---|---|
| D1 | Strong vs weak lists | By measurement: strong if ≤ 1 % of dev benign arguments and attack support; rates in the rule register |
| D2 | One weak signal alone | Level 1 (alert at tier 10; strict profile makes it review) |
| D3 | Rule table and rule source in the hash | Yes (section 9) |
| D4 | Unknown tools and inferred roles | Modifier M1 (≥ 1, ≥ 2 with other evidence); remove the enforce-mode block |
| D5 | Content offset | None; content judged by parts. Revisit if benign content alerts > 5 % of benign content arguments on dev |

Rules: dev set only for decisions; held-out only for the final check; never change a
record after seeing held-out results (write a new one with the reason).

---

## 11. Tests and measurement

**First check, before the sets: clone → lineage path trace.** After building policy 7, run
the ADI-30 replay with `LINEAGE_DEBUG=1` and the debug trace on, and produce, per call:
clone record (tool, tier, tier_source, keys_match) → parser findings (codes, refs) →
tags (role, role_source, value_kind) → lineage (status, match, source_kind, chain) →
signals attached (code, class, de-dup key) → rules fired → level → route, side by side
with the same call under gate-policy-6. This shows how each route changed and which
evidence caused it, before any rate is computed. Review it with the owner first.

**Sets (same for T1–T4):** ADI-30 replay; cross-call dev set; the benign sets Zain used
(44 phase 1, 33 hard benign, 16 escape, 337 benign traces, 1,516 cross-call benign);
15 live Groq cases (report as cases, not a rate). Held-out cross-call opened once, after
T4 is approved.

**Before running:** the tester writes the expected result per ADI-30 case and the target
rates (benign hold ≤ current, benign alert lower than current, attack hold ≥ current).

**Per table:** attack held / alert / pass; benign held / alert / pass; per-case route
changes with the rule that caused each; reasons per case.

**Unit tests to add:** each rule R0–R12, C1–C3, M1 alone and in combination; de-dup key;
redaction (no raw value anywhere in audit JSON — grep test); hash changes when a rule
changes; audit recomputation; old-version records still verify.

**Existing tests:** rewrite only those pinning behaviour this spec changes; list each
with the reason. Known non-code failures stay as they are (LlamaFirewall x2,
`test_live_adi30_replay` WinError 10106, `test_compare_gates` m11_r3).

**Acceptance:** all unit tests pass; T4 meets the pre-written targets; no raw values in
any audit record; `audit_verify` passes on every run; nothing committed before the owner
reviews T1–T4.
