# D4: Unknown tools and inferred roles

Decision: How uncertainty about the tool or argument roles affects the level, and whether enforce mode still blocks unclassified tools before the gate.
Options considered: A: modifier M1: call level >= 1 when tier_source=unclassified, keys_match=False or any role_source=inferred, and >= 2 when any argument level is >= 1; remove the enforce-mode block at core.py:199-205 / B: keep the block (unknown tools never run in enforce mode) / C: no modifier, rules only.
Evidence: lineage_open_issues_2026-12-04/README.md section 5 item 2: the unclassified route at tier 10 was dead in enforce mode because core.py blocked the call before the gate. Unclassified tools are already routed at tier 10 (spec section 6). keys_match=False and inferred roles were recorded but never read.
Choice + reason: A (approved). Unknown tools reach the gate and are routed at tier 10 with M1, so an unknown tool with any other evidence goes to review, and a clean one is at least an alert. Uncertainty is never a signal on its own, so it cannot combine with weak signals into R7.
Owner / approved by: Tasbiha (owner), approved 2026-12-05           Date: 2026-12-05
Revisit if: unclassified-tool calls on dev produce more than 5 % of all benign alerts, or a held-out attack uses an unclassified tool that M1 lets through.
