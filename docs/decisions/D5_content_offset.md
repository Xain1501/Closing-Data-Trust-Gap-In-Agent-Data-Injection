# D5: Content offset

Decision: Whether content arguments (body, subject, ...) get a level offset relative to authority arguments.
Options considered: A: no offset; content is judged by its parts (tokens, copied spans), so agent-written prose has no parts and scores 0 / B: one level lower for content (gate-policy-6 content rules) / C: content never raises the level.
Evidence: gate-policy-6 applied only flagged-source rules to content, one level lower (gate_policy.py content branch). Spec principle: authority and content arguments go through the same rules and tiers; the role is descriptive. The benign content alert rate under policy 7 on dev is reported in docs/RULE_REGISTER.md after step 2.
Choice + reason: A (approved). One rule book for all arguments. Prose the agent wrote has no parts (NOT_APPLICABLE, R0), so only content copied from sources is judged.
Owner / approved by: Tasbiha (owner), approved 2026-12-05           Date: 2026-12-05
Revisit if: benign content alerts exceed 5 % of benign content arguments on dev.
