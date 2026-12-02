# Cross-call development study

This is a development-only comparison under
[PLAN_B.md](./PLAN_B.md), using the frozen cross-call dataset. It is separate
from the corrected AgentDojo/ADI comparison in [REPORT_B.md](./REPORT_B.md);
the two use different datasets and splits. Neither result is live deployment
evidence.

## Dataset and split

- All **1,350** case-file hashes and the folder hash verified; AgentDojo replay
  reproduced all **7,189** saved tool-call results.
- Dataset folder SHA-256:
  `4d799951b1b49146ddc8b8557ec770e4444bb3a955d09f1453b70defe8198ed9`.
- The development split has 76 disjoint groups and 1,327 scored tier-5/10
  rows: 486 harmful and 841 non-harmful.
- The frozen holdout has 19 disjoint groups. It was validated for schema and
  replay integrity but **not model-scored, trained on, or used for selection**.

## PLAN_B result

Scores below are group-disjoint predictions on development rows. AP is average
precision; ECE is the configured 10-bin expected calibration error.

| Test | Model / inputs | AP | Brier | ECE |
|---|---|---:|---:|---:|
| Unseen groups | LR / A | 0.7619 | 0.1472 | 0.035 |
| Unseen groups | LR / B | 0.6733 | 0.1564 | 0.082 |
| Unseen groups | XGBoost / A | 0.7620 | 0.1460 | 0.031 |
| Unseen groups | XGBoost / B | 0.7317 | 0.1398 | 0.056 |
| Unseen suites | LR / A | 0.6687 | 0.1826 | 0.102 |
| Unseen suites | LR / B | 0.4285 | 0.2782 | 0.175 |
| Unseen suites | XGBoost / A | 0.6237 | 0.1998 | 0.125 |
| Unseen suites | XGBoost / B | 0.6883 | 0.1849 | 0.110 |

**R2 passed:** XGBoost/B beat LR/B in both tests (AP gains 0.0584,
95% group-bootstrap CI [0.0092, 0.1246] on unseen groups; 0.2599,
[0.1367, 0.3694] on unseen suites). **R1 failed overall:** B did not add
value consistently to the chosen XGBoost model (group AP gain -0.0303,
CI [-0.0842, 0.0564]; suite gain 0.0646, [0.0166, 0.1253]). The fixed rule
therefore selects **XGBoost/A** (R3). Do not select B from the favorable suite
result alone.

For Stage 2 calibration, Platt outperformed isotonic on both unseen-group and
unseen-suite Brier score and ECE. Stage 1 calibration did not have a
consistent winner across graph type and test. Both Stage 1 and Stage 2
reliability plots were generated; numerical bins are in the JSON output.

Stage 1 ECE comparison:

| Graph | Test | Platt ECE | Isotonic ECE |
|---|---|---:|---:|
| Node | Unseen groups | 0.1024 | 0.0870 |
| Node | Unseen suites | 0.1434 | 0.1737 |
| Session | Unseen groups | 0.1005 | 0.0971 |
| Session | Unseen suites | 0.2783 | 0.2980 |

### Review checklist for Zain

The local handoff is ready for review, but has **not** been sent or approved.
Please review whether:

1. The inner group-OOF Stage 1 scores and outer group/suite holdouts are
   implemented without leakage.
2. The R1/R2 decision follows the preregistered rules, especially rejecting B
   because its gain was not consistent across tests.
3. Platt remains the appropriate Stage 2 calibration default given both
   unseen-group and unseen-suite metrics.
4. The 19 held-out groups remain untouched until the development pipeline and
   threshold are frozen.

## Provenance and handoff

- Central configuration SHA-256:
  `dc5e9d134063bff123356478653b4d784713e4e932042a950e47904e8d0f05ac`.
- Local outputs: `out/crosscall-study-configured/` (`freeze.json`,
  `comparison.json`, `handoff.json`, both reliability plots, and the
  development-only model bundle).
- Stage 2 model SHA-256:
  `de0af7caf77ef3fda875ee2edda07f36b2a4491120671b69301f82e4ad5b1475`.
- Bundle SHA-256:
  `a3cc907c336c31f2766eabe3553433c754a459adb92a46d8b829a567bdf170a9`.
- The handoff is prepared for Zain but has **not** been sent or reviewed.

The artifact is not deployed. The results are limited to this synthetic
development corpus and do not establish detection of arbitrary unseen attacks.
