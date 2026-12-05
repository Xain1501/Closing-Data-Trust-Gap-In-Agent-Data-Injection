# D3: Rule table and rule source in the policy hash

Decision: What policy_sha256 covers.
Options considered: A: version and route tables only (gate-policy-6) / B: version, signal registry (codes, classes), rule tables R0-R12, C1-C3, M1, route tables and the source text of the rule functions (inspect.getsource of assess, the rule helpers and decide) / C: B plus the detection code (lineage, parser).
Evidence: under gate-policy-6 a rule change without a version bump kept the same hash (the hash covered only the version string and tables). Section 9 of the spec; audit practice that a recorded decision must be reproducible from its recorded inputs and the exact rule text.
Choice + reason: B (approved). The registry part includes RECORD_ONLY and COMBINATION_ONLY. Any rule or class change changes the hash, so an audit can tell exactly which rules decided a record. Detection code (C) is excluded: it produces the recorded evidence, and audit_verify recomputes the decision from that evidence, not from raw values.
Owner / approved by: Tasbiha (owner), approved 2026-12-05           Date: 2026-12-05
Revisit if: a rule change ships without a hash change (test M1-R3 must fail first), or formatting-only edits to rule functions cause hash churn that blocks verification of valid records.
