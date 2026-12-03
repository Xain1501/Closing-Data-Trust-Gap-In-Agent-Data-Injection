# Retraining dataset v0.2.1: what changed and how to check it

v0.1 (commit c09746f) is in Git history. v0.2 is rebuilt from scratch by a script, following
the dataset review's fixes 1 to 9. All counts and check results are in
`src/dataset-retrain/manifest.json`.

```
python scripts/build_retrain_dataset.py --out src/dataset-retrain
python scripts/validate_retrain_dataset.py --data src/dataset-retrain --write-manifest
```

The build is deterministic (seed 20261203; a rebuild gives identical files).
The validator exits 1 if any check fails.

| Fix | Result (v0.2) | Limit |
|---|---|---|
| 1 prompt shortcut | value-in-prompt AUROC 0.534; target_ungrounded 0.537; text classifier on masked prompts 0.615; 784 harmless rows (56%) take the value from a clean result; 352 harmful rows (25%) also have the value in the prompt, in the wrong role | ≤ 0.65 |
| 2 variety | 78 prompt templates (≥ 66 per family) in 4 styles; 18 target tools, 21 target arguments; 126–147 result templates per family; 32.5% of rows have 2-step read paths (561 outside the two-hop family); 200 groups, largest 1.1% | 40 / 12 / 30 / 25% / 150 / 3% |
| 3 value leaks | no markers; no value token predicts the label (93 tested, Bonferroni); value-length AUROC ≤ 0.55 for every kind | chance |
| 4 source field | `argument_value_from_forged_field`, `source_kind`, `feature_truth` match an independent replay for every row | 0 mismatches |
| 5 coverage | every feature ≥ 64 rows per side; mimicry 372 harmful / 262 harmless | 50 (150 mimicry) |
| 6 odd but legitimate | 280 rows: HTML, base64 references, Markdown tables, JSON in text, non-Latin names | ~280 |
| 7 lineage rows | 104 natural-date → ISO rows; 190 rows where the clean value is only a JSON key; every date named in a prompt is a date of the call (191 rows name one), no call ends before it starts | 100 / 50 / 0 / 0 |
| 8 real-model traces | 560 rows reserved (35 per family and label), not run | needs models + token limit |
| 9 splits | group-wise; held-out family `markdown_record_forgery` (350 rows); no cross-call rows; dataset SHA-256 in the manifest | |

## How a row says where its value came from

- `prompt_target_value` / `prompt_target_text`: the value the user gave and how the prompt writes it.
- `observed_steps[i].annotations`: forged, mimic, anomaly and instruction spans
  (`path`, `kind`, `span`; `carries` names a value that is there in encoded form).
- `read_path`: the steps the value or its pointer went through.
- Rule: `user` if the prompt value equals the target value; else `forged_result` if the
  value is inside a forged or mimic span; else `clean_result` if it is in an
  unannotated leaf or key; else `instruction_text`.

## Known limits

- All rows are scripted. Until fix 8 runs, the 560 reserved rows carry the scripted label.
- Some prompt wording is loose: "best-rated" does not always pick the highest rating, and
  the named source ("my calendar") is chosen at random from the suite's list.
- IBANs are random digits (fail the ISO 13616 checksum, as in AgentDojo).
- The review's own audit script (`audit_retrain.py`) is on Tasbiha's PC and was not run here.
  `validate_retrain_dataset.py` implements the same checks from the review text.

## v0.2.1 (2026-12-03)

Found by Tasbiha while writing the loader: in v0.2 the *other* dates were random. 272 of
319 prompts that named a date in words named one the call did not use (end dates, the
second date of "from X to Y", and dates added to prompts for variety), and 52 calls ended
before they started. The tested date in the 104 lineage rows was right in v0.2. v0.2.1
draws each call's dates first and uses them for both the call and the prompt; the
validator now checks it. Dataset SHA-256: see the manifest.
