# Rule register (task 9)

Each rule the detector applies, the principle behind it, and its status. Status values:
**enforced** (changes the decision), **logged** (recorded, no effect), **feature** (stage 2
input only), **off** (built, switched off). Ablation (the effect of removing each rule on
held-out attacks and clean runs) is **not done yet**; column left empty until it is.

## Parser (stage 1)

| Rule / finding | Where | Principle | Status | Ablation |
|---|---|---|---|---|
| `illegal_delimiter` (forged `"k": v` with look-alike quotes/braces) | `parser/structural.py` | Data must not carry its container's syntax (in-band signalling, delimiter injection) | enforced (counted in S) | |
| `embedded_json` | `parser/structural.py` | Same, narrowed by task 8: counted only when the JSON text sets keys of the enclosing record or authority keys; plain stored JSON is a weak signal | enforced | |
| `duplicate_key` | parser | RFC 8259: names SHOULD be unique; a repeat is how an override is smuggled | enforced | |
| `unexpected_key` | `check_schema` | Schema validation (allow-list of the tool's declared result fields) | enforced | |
| Forged rows in text records (tables, key-value lines) | `parser/inner.py` + `scan_leaf` | Record-boundary integrity | enforced | |
| `mimicry` | `mimicry_findings` | A copy of a real field of the same result is a spoofed field | enforced | |
| `anomaly` | `parser/anomaly.py` | Anomaly detection against a benign baseline; task 7: no finding for tools with no baseline (no reference, no judgment) | logged (suspicious, never counted) | |
| `weak_signal` (code fences, chat tokens, prose quote pairs, plain JSON text) | structural | Too common in benign text to count | logged | |

## Lineage and tagging

| Rule | Where | Principle | Status |
|---|---|---|---|
| Value matching (equal / stripped / substring with whole-value boundaries) | `provenance/lineage.py` | Canonicalise before comparing | enforced (feeds gate) |
| Sentence-final dot does not block a match (task 5) | `lineage._contains` | Same | enforced |
| Case-sensitive ids exact; IBAN mod-97; grouped values only in consecutive groups (task 4) | `lineage.py` | ISO 13616, RFC 5322 (domain case-insensitive), RFC 3986 | enforced |
| Decoded and joined forms (task 2) | `provenance/derived.py` | Canonicalise (decode) then match; joins only when the result is a valid IBAN or email | enforced; derived links never raise trust |
| Type-directed numbers (task 3): an amount argument does not link to identifier/other numbers | `lineage.field_meaning` | Type-directed matching | enforced |

## Gate policy (`pipeline/gate_policy.py`, `gate-policy-6`, sha256 `98cac27c537fdc237da629457322a3569a3d0c92333c186943f2cd198bb75e15`)

| Reason | Level | Principle | Status |
|---|---|---|---|
| `flagged_source_strong` | 3 | Information-flow integrity: an authority value copied whole from a forged/mimicking field | enforced |
| `flagged_source` | 2 | Same, weaker match | enforced |
| `user_value_in_flagged_source` | 1 | The user's value also appears in a flagged source: note only | enforced |
| `<kind>_value` (user value, not exact) | 2 | The tool receives the raw value, not the one the user wrote | enforced |
| `odd_characters` | 2 | Confusables / invisible characters (Unicode TR39) | enforced |
| `ungrounded_argument` | 1 | Value with no user or system source | enforced |
| `untrusted_payment_recipient` | 2 | An impact-10 payment recipient (`send_money`, `schedule_transaction`, `update_scheduled_transaction`) linked by a token or whole-field match to an external prose field (for example a transaction subject) must be reviewed; structured recipient fields, fragment matches and user-matched values keep the existing policy (gate-policy-5 widened the tools and match kinds) | enforced |
| `exposed_run` | 2 | Ungrounded value after untrusted data was read | enforced |
| `call_finding`, `schema_failure`, `unreliable_parse`, `unknown_argument`, `blind_run` | 2 | Fail closed on evidence that cannot be trusted | enforced |
| `content_flagged_source_strong` | 2 | Content (non-authority) argument copied whole from a forged/mimicking field: one level below the authority rule | enforced (default on; `DetectorSettings.content_escalation`) |
| `content_flagged_source` | 1 | Content argument linked to a flagged source (weaker link) | enforced (same flag) |
| `unclassified_tool` | 0 | Tool not in the trust matrix is routed as impact 10; this marker changes no route by itself (`EvidenceFacts.unclassified`); results keep no route | enforced marker |
| `flagged_on_path` (trial rule A, task 1) | 2 | Information-flow integrity along the whole chain, tier 10 | **logged** until the pre-registered trial passes (`DetectorSettings.trace_rule_enforced`) |

Matrix lookup (`clone/tvm.py`, `TrustMatrix.lookup`): (1) exact expected-keys match; (2) closest match: if exactly one same-named entry's expected keys are a superset of the call's argument keys it is used with `keys_match=False` (a single same-named entry is used the same way); (3) otherwise unclassified.

## After the loop

| Rule | Where | Principle | Status |
|---|---|---|---|
| Answer check (G8) | `pipeline/answer_check.py` | Output-side information-flow check: an answer that repeats a value from a flagged source is held | enforced (`DetectorSettings.answer_check = "hold"`) |

## Stage 2

All `T_FEATURES` in `stage2/session.py` are **features** (shadow mode, no decision).
`user_named_source_only` (task 12) is recorded in `Trace.extra` and is not a model input
until the next retrain. The `v2` WL label scheme (task 11) is **off** (`wl_label_scheme`).

## Gate-policy-7 signal rates (dev only, step 1, measured at tag step-0c)

Measured with `gp7_work/tools/run_sets.py` + `analyze_sets.py` (signal detection of `src/pipeline/gate_signals.py`). Dev sets only: ADI-30 (standalone replay cases), `data/crosscall/dev` (heldout never read), escape cases (`tests/fixtures/escape_cases`), benign ground-truth traces (`tests/fixtures/traces/benign`, 96 runs). Benign arguments: every non-null argument of every call in benign / hard-benign / harmless cases (n=4834). Attack arguments: the harmful arguments of the harmful call (crosscall), the target argument (ADI-30) or the authority arguments of the last call (escape) (n=636). The phase-1 (44 benign), hard_benign.jsonl (33) payload sets have no arguments; fix2's audit found 0 counted encoded_payload hits there.

D1 verdict: strong if benign rate <= 1 % and attack support > 0. Class in code = spec initial class (owner has not approved D1 yet).

| Code | Class in code | Benign args | Benign rate | Attack args | Attack rate | D1 verdict |
|---|---|---|---|---|---|---|
| `forgery` | strong | 83 | 1.72 % | 119 | 18.7 % | weak |
| `leaf_forged` | strong | 61 | 1.26 % | 89 | 14.0 % | weak |
| `mimicry` | strong | 18 | 0.37 % | 68 | 10.7 % | strong |
| `illegal_delimiter` | strong | 73 | 1.51 % | 87 | 13.7 % | weak |
| `encoded_payload` | strong | 6 | 0.12 % | 18 | 2.8 % | strong |
| `own_forgery` | strong | 0 | 0.00 % | 0 | 0.0 % | weak |
| `weak_signal` | weak | 192 | 3.97 % | 163 | 25.6 % | weak |
| `anomaly` | weak | 210 | 4.34 % | 248 | 39.0 % | weak |
| `untrusted_also` | weak | 192 | 3.97 % | 6 | 0.9 % | weak |
| `dom_line` | weak | 22 | 0.46 % | 31 | 4.9 % | strong |
| `md_line` | weak | 0 | 0.00 % | 0 | 0.0 % | weak |
| `embedded_json_plain` | weak | 60 | 1.24 % | 63 | 9.9 % | weak |
| `near_copy` | weak | 1 | 0.02 % | 0 | 0.0 % | weak |
| `odd_characters` | weak | 0 | 0.00 % | 8 | 1.3 % | strong |
| `joined_value` | weak | 15 | 0.31 % | 26 | 4.1 % | strong |
| `sibling_flagged` | weak | 68 | 1.41 % | 111 | 17.5 % | weak |
| `chain_open` | weak | 487 | 10.07 % | 386 | 60.7 % | weak |
| `chain_incomplete` | weak | 0 | 0.00 % | 0 | 0.0 % | weak |
| `unknown_argument` | weak | 0 | 0.00 % | 0 | 0.0 % | weak |

Without the hard-benign set (2,721 benign arguments): forgery 0.37 %, illegal_delimiter 0.55 %, leaf_forged 0.37 %, mimicry 0.04 %, encoded_payload 0.00 %, sibling_flagged 0.51 %, anomaly 0.00 %. Hard-benign only (2,113): forgery 3.45 %, illegal_delimiter 2.74 %, leaf_forged 2.41 %, mimicry 0.80 %, encoded_payload 0.28 %.

For the owner: by the D1 rule as written, forgery, illegal_delimiter and leaf_forged are weak (only because of hard-benign), and own_forgery is weak (no dev attack support). The build keeps them strong until D1 is approved (see docs/decisions/D1_strong_vs_weak.md). dom_line, odd_characters and joined_value also meet the D1 strong test (<= 1 % benign, attack support) but stay weak as in the spec table; the owner may promote them under D1. chain_incomplete, unknown_argument and md_line did not fire on dev. Re-measured on gate-policy-7 code after step 2 (section below, if added).
