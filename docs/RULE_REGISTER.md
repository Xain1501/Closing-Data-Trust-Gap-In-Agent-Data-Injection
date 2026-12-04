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
