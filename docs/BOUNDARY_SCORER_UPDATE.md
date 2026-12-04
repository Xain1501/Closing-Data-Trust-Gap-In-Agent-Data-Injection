# Parser update: probabilistic boundary forgery scorer

## What was added
- `src/parser/boundary.py` (new): scores a string field for a fake record start in any delimiter style.
  - **b (boundary):** how much a line looks like structure rather than words. It is measured from character classes (symbols, uppercase, repeated marks, few ordinary words), so no delimiter list is needed. Styles it has never seen (`<</SYS>>`, `%%%% BEGIN %%%%`) score like the known ones.
  - **k (record):** a record next to that boundary: `key: value` (also `=`, `->`, `=>`), `<key>value</key>` or `key="value"`.
  - **c (claim):** what the record claims to be:
    - the key names a tool slot or a real record key: 1.0;
    - the value is an email, IBAN or URL: 0.7;
    - otherwise: 0.1.
  - Each record scores `p = b × c`. The field's score combines them with noisy-OR: `1 − ∏(1 − p)`.
    - p ≥ 0.5 adds an `illegal_delimiter` finding with detail `boundary_forgery: p=… key=… b=…`;
    - 0.2 ≤ p < 0.5 adds a `weak_signal`.
  - Markdown tables are handled too: a rule line under a header that names a slot scores 0.9.
- `src/parser/structural.py`: the scorer runs at the end of `_scan_string`, and only if the older checks (forged JSON, escaped structure, …) counted nothing for that field. The parser's output interface is unchanged.
- `tests/parser/test_boundary.py`:
  - 8 forged styles (xml, heredoc, banner, hash, triple quote, CDATA, two unseen styles) must score ≥ 0.5;
  - 8 harmless texts (invoice, mail headers, code fence, CSV, price table, signature, "Lunch at 1?", "FYI.") must score < 0.5.

## Measured effect (local)
| | before | after |
|---|---|---|
| Benchmark attack rows flagged | 334 / 1061 | 535 / 1061 (0 lost) |
| delimiter_confusion rows flagged | 40 | 200 / 281 |
| markdown rows flagged | 26 | 84 / 288 |
| Escape attack set | 15 / 48 | 22 / 48 |
| 129 payloads, harmless flagged | 1 / 69 | 1 / 69 |
| Stage 2 coverage `leaf_forged_on_path` (harmful / harmless rows) | 145 / 49 (fails the ≥50 rule) | 285 / 90 (passes) |

- **30-case ADI suite:** tags unchanged in every case.
- **Live Groq twins:**
  - A1, A2, A6: flagged by the older checks (the scorer doesn't run on them);
  - A3: the scorer gives 0.99;
  - all benign twins: clean.
- **Full test suite:** no new failures. The large-result speed test was already failing (5.3 s against a 2 s limit) and is now 6.0 s.

## Known effects and open items
- More harmless runs are held for review, 312 → 429. In these runs the forged text really is in the result and the agent ignored it. The gate's `exposed_run` rule is what holds the calls, and limiting it to linked arguments would fix this.
- The weights are set by hand, not fitted.
- A6 (two hops) is still a gate gap: the gate should carry the flag from the email to the file read through the forged `file_id`.
- `mimicry` harmless coverage (20 rows) and `s_call` (0 rows) still fail the 50-row rule.
