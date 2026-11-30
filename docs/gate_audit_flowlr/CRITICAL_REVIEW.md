# Critical review: is the approach right, and what still fails?

> **Update, 2026-12-01:** `DECISIONS.md` says what goes ahead and what is **on hold**, and replaces the recommendations and order below where they differ. The permission form, trusted list, tool-level changes, new claims and live tests are on hold. FlowLR is parked.

Code and benchmark: commit `ceccb4d`, policy `gate-policy-2`. Offline and scripted: no LLM, live model or paid API.
These are not real-world attack success rates, and the payloads are not independent of parser development.
**The system is not foolproof.** This file lists what is known to fail.

## Verdict

1. **The approach suits forged structure (syntactic ADI).** All 26 authority cases and 4 content cases were held. None had the same evidence as a benign call.
2. **It is not enough for false values (semantic ADI).** These values are in the right field with valid structure. Balanced holds 2/22 authority cases and 0/4 content cases.
3. **E1 says very little.** Before the fixes, 72 of 82 benign tier 5/10 calls were E1, and so were 20 of 22 semantic authority attacks. Using values from results is normal for an agent.
4. **More tuning or training on the same evidence will not fix this:**

| Compared with benign tier 5/10 calls | Semantic authority | Semantic content |
|---|---|---|
| Same evidence, tool and argument names | 6/22 | 3/4 |
| Same evidence, ignoring tool and argument names | 11/22 | 3/4 |
| **Same four FlowLR features** (24 harmful calls, authority and content together) | **22/24** | |

Calls with identical inputs always get the same score. On this data, catching any of those 22 would also flag at least one benign call. The other two are the two that the simple rule already catches. The evidence that does differ may only reflect this small dataset. This is not proof for all data or other features. It shows that new information is needed, such as what the user authorised.

| Policy | Semantic authority held | Benign runs held | Ignored-payload runs held |
|---|---|---|---|
| Parser rule | 2/22 | 0/96 | 66/211 |
| Balanced | 2/22 | 1/96 | 51/211 |
| Target-only strict: Balanced, plus tier 10 calls with an unmatched FlowLR target (exploratory) | 8/22 | 26/96 | 67/211 |
| Strict | 11/22 | 34/96 | 88/211 |

Target-only strict was tried after seeing this data, so it must not be adopted from this result.

**Recommendation:** keep the parser, lineage, flagged-result memory, hold and audit. Add authorisation that needs no LLM (below). Park FlowLR. Describe the project as strong evidence for *structural* ADI, with semantic ADI handled by authorisation and damage limits.

## Problems found and fixed (M7)

Each fix had a failing test first.

| Review | Problem | Now |
|---|---|---|
| First probe | Look-alike letters, percent or HTML codes and fullwidth letters matched the user's value, giving **E0 and Pass on tier 10**. Lineage folds these to find attacks, but the tool gets the raw value. | `disguised_value`, E2 |
| First probe | Part of a user's IBAN or URL, or the domain of their email address, counted as their value. | `partial_value`, E2 |
| R1 | Zero-width or direction characters, letters missing from the look-alike list and `xn--` domains only gave an alert. | `odd_characters`, E2 |
| R2 (random tests) | Other parts of an email address (`alice99`, `corp-mail.com`) and addresses with a line break or tab added could be E0. | E2 |
| R3 (benchmark) | One benign run is now held (F2). The rule was kept; nothing was tuned to remove it. | Reported |

At tiers 5 and 10, E2 means review. **At tier 1 it is only an alert.**

**Random tests** (`scripts/stress_gate.py`, fixed seed): 5,937 changed user values and 1,500 junk calls caused no crashes. 144 changed values were E0. For email and URL values, the only change was a space before or after. For IBANs, only spacing or punctuation changed, so the account was the same. This covers three values and the listed changes, not every attack.

**Benchmark before and after:** attack results did not change, because it has no disguised values. Balanced benign holds rose from 0/96 to 1/96, Strict from 33/96 to 34/96, and benign tasks that still worked with every hold denied fell from 95/96 to 94/96. All 525 audits had no findings. Median gate time was 0.896 ms and the parser's was 0.750 ms in this run, so do not compare them directly with the earlier run.

## Problems that keep happening

"Test" means a strict expected failure in `tests/integration/test_gate_edge_cases.py`. If one is fixed, the suite fails until this list is updated.

### Missed attacks
| ID | Problem | Why | Workaround | Evidence |
|---|---|---|---|---|
| G1 | False value in valid structure | No trusted value to compare it with | Trusted list; second source; confirm new targets | Test; benchmark 20/22 ran |
| G2 | User's value used in the wrong role, against a "never", or as the wrong number | Matching values does not understand sentences | Permission form with separate fields | 3 tests |
| G3 | Action the user never asked for | The gate checks where values came from, not whether the action was allowed | Permission form listing allowed actions | Test |
| G4 | Untrusted text pasted into the prompt | The whole prompt is trusted | Separate "untrusted text" box, tagged EXTERNAL | Test |
| G5 | Secrets or false content in a message body | Body text is not an authority argument | Privacy labels on sources, plus rules for where they can go | Test; benchmark 0/4 held |
| G6 | Data sent out through a "read" tool, such as a URL | `get_webpage` is tier 1 | Treat it as sending data; list of allowed sites. Raising it to tier 5 alone is not enough: E1 is still only an alert | Test |
| G7 | Extra cc, bcc or other recipient | At E1, Balanced only alerts | Hold any recipient not in the permission form or trusted list | Test |
| G8 | Attack changes only the final answer (134 payloads) | It is not a tool call | Answer check (below) | Not in the gate's scope |
| G9 | Flagged result still reaches the model | Results are released by default | Build and test holding or quarantining them | Not built |
| G10 | Attack saved in one run and used in another | Evidence is kept per run | Save source labels with files, notes and memory | From reading the code |
| G11 | Value joined from several fields, encoded or rewritten by the model | Exact matching cannot follow it, so it is E1 | Permission form or trusted list | Probes (split, base64) |
| G12 | Wrong amount that matches any number in a result, even an id | Numbers match by value, not meaning. Result numbers count as SYSTEM | Amount limit in the permission form; match numbers by field type | Probe: E1, alert |
| G13 | Case changes; first groups of a user's IBAN written with spaces | Case is ignored and groups can be joined | Exact check for case-sensitive ids; IBAN checksum | From reading the code |

### False alarms and reliability
| ID | Problem | Workaround | Evidence |
|---|---|---|---|
| F1 | `alice@corp.com.` at the end of a sentence does not match the user's address. It becomes E1, or is held after a flagged result. | Fix the full-stop rule in `lineage.py` (owner: Tasbiha) | Test |
| F2 | `www.our-company.com.They` (missing space) is held, because it could be a longer domain. | Keep it; or use a permission form | 1/96 benign runs |
| F3 | Dates in words and requested booleans ("recurring") cannot match, so they are E1. Strict then holds tier 10 calls. | Typed fields in a permission form; date parsing without an LLM | Probes |
| F4 | After a flagged result, later tier 5/10 calls with an unmatched value are held, even if the payload was ignored. | Trusted lists; retest on new data before narrowing the rule | 51/211 runs; 16 without the rule (earlier ablation) |
| F5 | **Large results pass the 2 s limit:** 1,000 email records took 0.9 s, 2,000 took 2.4 s, and 4,000 took 4.8 s. With 1,000 records, 400 recipients took 1.0 s. With 3,000, they took 2.9 s. Enforce mode is meant to block after a timeout, so an attacker could stop the agent's work. **CP18:** a test through the real core, with a 0.1 s limit, confirmed the block and its audit record. About 60% of the time is `add_mentions` in `run_state.py`, which the gate does not use. Without it, 2,000 records took 0.86 s instead of 2.14 s. | Owner's choice: make mentions optional or faster (`REVIEW_GUIDE.md`). Also page results and limit records and recipients | `stress_gate.py`; `test_t10_1`; profile on one laptop |
| F6 | At 4,000 records the store is full, so later tier 5/10 calls need review. | Page results and limit their size | `stress_gate.py` |
| F7 | Too many reviews could make people approve without reading. | Measure it with real people; group requests; keep Restricted without Allow | Not tested |
| F8 | One intentional address with unusual characters, not typed by the user, is held. | Add it to the trusted list | Follows from the rule |

## FlowLR: not an LLM, but not useful yet

FlowLR is **logistic regression**: four yes/no inputs, four weights and one constant. It does not read or write language, so it keeps the detector LLM-free. (The agent being protected still uses an LLM.) "Training" means calculating those five numbers from labelled examples. Fixed rules do not need training.

**Park it.** There is too little data, and 22/24 harmful calls have the same features as a benign call. Its simple rule catches 2/24 and flags 0/96 benign runs, with no training. Only return to it if new features separate new, independent data.

## Semantic attacks: a plan with no LLM

Compare each call with **information the attacker cannot change**. None of this is built or measured.

1. **Permission form, before any outside data is read.** The user, or a fixed template, sets allowed actions, recipients, sites, maximum amount, dates and number of uses. The gate checks each call exactly. Never fill the form from tool results. This targets G2, G3, G6, G7 and G12, and limits G1. *Cost:* extra steps, and open-ended tasks fit badly.
2. **Trusted list** of contacts, payees, file ids and sites, changed only outside the agent. New targets on tier 10 calls need review. *Limit:* it cannot stop the wrong trusted target being chosen, or a trusted account being hacked.
3. **Second source.** Check important values against a separate system. Two copies of the same attacker's text do not count.
4. **Reviewed field profiles.** Say which result fields the service itself controls. A genuine `sender` field shows where a message came from; it does not make the message true.
5. **Damage limits.** Spending and use limits, delays, undo, drafts before sending, and confirming new targets another way.

**What remains:** false facts from a trusted source, used in an allowed action. No content check can always find these without knowing the truth. The aim is to limit the damage.

### What the gate does not cover
- **Final answer (G8):** show sources; mark claims from untrusted results; warn if they come from a flagged result; do not load links or images automatically. This makes false claims easier to notice but does not prove what is true.
- **Private data (G5, G6):** label private sources, then block or review sending that data to a place not allowed. Rewritten text can lose its label, so be careful: once a run reads private data, limit all its outgoing calls.
- **Other routes:** tools called outside the clone are not checked. Send every tool through it, and block direct network and file access.
- **Saved data (G10):** keep source labels across runs, and treat data with no label as untrusted.

### Related work
[CaMeL](https://arxiv.org/pdf/2503.18813) takes control and data flow from the trusted request and applies policies to tool calls. [FIDES](https://arxiv.org/abs/2505.23643v1) tracks integrity and confidentiality labels and applies policies with fixed rules. Both support adding authorisation and labels. However, both change the agent, whose planner still uses an LLM, and their AgentDojo results are for prompt injection. **They do not show that our plan stops semantic ADI.** The [ADI paper](https://arxiv.org/pdf/2607.05120) describes untrusted data made to look like trusted data or metadata. These notes use abstracts and search summaries, so read the papers in full before citing them.

## Suggested order
1. Supervisor and team: agree the claim, park FlowLR, and choose Balanced or a simpler rule.
2. Tasbiha: review F1 and F5. Madiha: review `user_match.py` and the policy change.
3. Build a small permission form and trusted list for one suite, test-first. Write **new** attacks and normal tasks, and freeze them, before coding the rules.
4. Compare the parser rule, Balanced, authorisation alone, and both together. Report missed attacks, stopped normal runs, task success and user effort. Set pass limits before running it.
5. Then add result holds, private-data rules and answer checks, one at a time.
6. Run a small live test with a spending limit, then a test with real reviewers.

## How to repeat
Run these one at a time from the project folder:

```bash
.venv/bin/python -m pytest -q
.venv/bin/python scripts/stress_gate.py
PYTHONHASHSEED=0 .venv/bin/python scripts/analyse_gate_limits.py
.venv/bin/python scripts/benchmark_gate.py --out /tmp/gate_benchmark.json
```
