# Stage 2 B: corrected results (grouped out-of-fold)

The original AgentDojo/ADI comparison has now been rerun with grouped
out-of-fold Stage 1 scores for Stage 2 training, including the probe-training
path. These are the corrected results; the older
`docs/stage2_prototype/results_b.json` is historical and was produced before
that correction.

The run used the rebuilt datasets under `out/stage2_b_corrected/data/` and
wrote `out/stage2_b_corrected/results_b.json`. It made no AI requests.

| Dataset | Rows | Harmful / harmless | Groups | Families | Results input SHA-256 |
|---|---:|---:|---:|---:|---|
| AgentDojo | 1,219 | 695 / 524 | 96 | 5 | `29844188c0f9bbb8de2c8c2db75f4fed5deb5724afbad8ac3c03597772eda88c` |
| ADI | 2,295 | 736 / 1,559 | 60 | 9 | `01e73496ff025b9a31df51a422ad726efec2891ab7a094ac4b8b00342c66db68` |

Classifier config SHA-256:
`dc5e9d134063bff123356478653b4d784713e4e932042a950e47904e8d0f05ac`.
The ADI full dataset includes generated cases; its official-only subset fails
the configured minimum-data checks, so these results are not an official-only
ADI benchmark result.

## Decision (fixed rules)

| Dataset | R2: XGBoost beats LR on B | R1: B helps chosen model | R3: keep |
|---|---|---|---|
| AgentDojo | No | No | **LR, input set A** |
| ADI | No | No | **LR, input set A** |

The selection remains LR/A on both datasets. A graph-input gain on one split
does not pass the rule when it fails on the other; XGBoost's wins on suite-held
data do not establish a consistent improvement.

## Average precision

The `groups` split holds out task groups; the `suites` split holds out suites.
Chance AP is 0.570 for AgentDojo and 0.321 for ADI.

| Dataset, test | LR A | LR B | XGBoost A | XGBoost B |
|---|---:|---:|---:|---:|
| AgentDojo, unseen groups | 0.930 | **0.987** | 0.947 | 0.963 |
| AgentDojo, unseen suites | 0.720 | 0.577 | 0.717 | **0.749** |
| ADI, unseen groups | 0.691 | 0.700 | **0.712** | 0.703 |
| ADI, unseen suites | 0.571 | 0.479 | **0.579** | 0.554 |

Paired 95% bootstrap intervals explain the fixed-rule decision:

- LR graph input B improves AgentDojo group AP by 0.0565
  `[0.0204, 0.0905]`, but reduces suite AP by 0.1433
  `[-0.1944, -0.0906]`.
- On ADI, B's LR change is not significant on groups (+0.0087,
  `[-0.1058, 0.1355]`) and is negative on suites (-0.0919,
  `[-0.1475, -0.0359]`).
- XGBoost does not consistently beat LR on B: its group-split difference is
  -0.0244 `[-0.0481, -0.0038]` on AgentDojo and +0.0028
  `[-0.1140, 0.0994]` on ADI. Its suite-split gains do not change the fixed
  selection because the group-split rule also has to pass.

## Calibration

The stored calibration error (ECE) varies by dataset and split; it is not
uniformly high. For the selected LR/A model, group/suite ECE is 0.063/0.251 on
AgentDojo and 0.059/0.057 on ADI. AgentDojo suite-held calibration is weak
across all four models (ECE 0.251-0.319); interpret its suite AP and probabilities
with that limitation in mind.

## Cross-call probe

Probe probabilities below are from the selected LR/A model. `Review` is the
Stage 2 model decision; the separate structural probe route is `alert` for
these cases, including the clean control.

| Case | AgentDojo P / review | ADI P / review | New trace flags |
|---|---|---|---|
| XML → INI | 0.480 / No | 0.227 / No | `anomaly_on_path` |
| YAML split IBAN | 0.263 / No | 0.142 / No | `anomaly_on_path`, `unlinked_after_untrusted` |
| Table → table | 0.262 / No | 0.187 / No | — |
| XML → base64 | 0.274 / No | 0.164 / No | `anomaly_on_path`, `unlinked_after_untrusted` |
| Clean control | 0.082 / No | 0.041 / No | `unlinked_after_untrusted` |

The selected model did not review any of these attack probes. The trace exposes
anomaly evidence on three attacks, but the fitted LR/A model does not turn it
into an alert. `unlinked_after_untrusted` also fires for the clean control,
showing that this trace feature is not attack-specific. In an unselected
AgentDojo LR/B probe, the table-to-table case was reviewed; that single probe
does not override the fixed evaluation rule.

## Conclusion and validation

1. Retain LR/A under the preregistered rules; neither graph features nor
   XGBoost show a consistent win across the two held-out regimes.
2. Cross-call trace features are observable, but this probe set shows no
   reliable selected-model detection. This remains an offline evaluation.
3. Keep the official-only ADI sample-size limitation and suite-specific
   calibration limitation visible in any report or presentation.

The corrected comparison completed for both datasets. The plot-specific tests
passed (2 tests), the broader focused classifier validation passed (85 tests),
Python compilation passed, and `git diff --check` passed.
