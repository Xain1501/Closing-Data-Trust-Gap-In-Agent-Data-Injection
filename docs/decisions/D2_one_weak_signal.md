# D2: One weak signal alone

Decision: What level one weak signal gives on its own (rule R12).
Options considered: A: level 1 (alert at tier 10; review under the strict profile) / B: level 0 (record only) / C: level 2 (review at tier 5 and 10).
Evidence: the most common weak signals on dev benign arguments at step 0c: chain_open 10.07 %, anomaly 4.34 %, untrusted_also 3.97 %, weak_signal 3.97 % (docs/RULE_REGISTER.md). At level 2 these alone would send roughly one benign argument in ten to review. At level 0 a single weak signal would never be visible to a reviewer.
Choice + reason: A (approved), with two counting exceptions from D1: untrusted_also never counts (record only) and chain_open never counts alone under R12 (only in R3/R7). R12 = exactly one counted weak signal that is not COMBINATION_ONLY. Level 1 keeps weak evidence visible (alert at tier 10, review in the strict profile) without holding calls on one weak issue, in line with the principle that levels come from combinations of typed evidence, never from one weak issue alone.
Owner / approved by: Tasbiha (owner), approved 2026-12-05           Date: 2026-12-05
Revisit if: benign alerts at tier 10 caused only by R12 exceed 10 % of dev benign tier-10 calls, or a dev attack is held only through a second weak signal that R12 at level 1 would have shown earlier.
