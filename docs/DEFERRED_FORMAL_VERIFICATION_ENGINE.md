# Locked deferred engineering: Autonomous Formal Verification and Mathematical Assurance Engine

Status: owner-approved roadmap scaffold, 2026-12-05. NOT implemented or qualified. Activate when owner reaches this TestLab engineering phase; do not disrupt Identity or existing TestLab priorities. Reconcile against existing source and evidence before implementation. No new product, paid infrastructure, or deployment authorization.

## Scope
- Integrate pinned, licence-reviewed verification adapters via existing Testkube orchestration: Isabelle/HOL and seL4/l4v (preserve verified baseline), TLA+, Lean, Rocq, Dafny, Verus, Kani, CBMC, Z3. Select appropriate tools per property; no claim of universal proof automation.
- Add autonomous specification, proof generation, counterexample analysis, coverage and incremental rechecking workflows; deterministic independent proof checkers, never AI-only approval. Review specifications for completeness, vacuity, assumptions and trusted axioms. Maintain source-to-specification-to-proof traceability and actual implementation refinement evidence.
- Reuse HCIE persistent inventory, bounded partitions, dependency/call graphs, durable queues, modular proof interfaces, evidence hierarchy and reverse traceability. Compose proofs only with discharged assumptions. Recheck affected proofs on source, toolchain or configuration changes.
- Preserve tester-only contract: report factual evidence and defects; do not repair customer code, certify, deploy or authorize production admission. External Secure authority owns admission and revocation. TestLab workers cannot approve themselves.
- Isolate proof tools and untrusted inputs in independently qualified VM/microVM workers, with no production secrets, default-deny egress, resource quotas, cleanup and tenant boundaries. Do not execute untrusted public code until isolation acceptance is complete. Future seL4 integration keeps TestLab/Testkube outside trusted kernel and critical authority.
- Record signed, tamper-evident evidence: exact artifact/source hashes, specifications, assumptions, tool versions, proof/checker output, bounds, omissions and counterexamples. Export to Audit. Distinguish theorem proven, model verified, bounded verification, tested, partial, failed, inconclusive and unverified; never silently equate these. Required proof failures/inconclusive results fail closed in external release policy.

## First proof targets
1. TestLab worker isolation, tenant isolation, independent result verification, evidence authenticity, no false-success transitions, resource limits and recovery state validity.
2. Secure admission non-bypass, capability enforcement, independent authority, revocation, immutable artifact binding; preserve seL4 proof assumptions and supported configurations.
3. Identity authorization/recovery, Audit evidence, offline recovery protection, Manager financial authority, Universal Connect boundaries, Observability integrity, AppForge and TrillionEngine suitable critical components.

## Deferred acceptance checklist
- [ ] Reconcile existing scaffolding, requirements and evidence; approve exact properties and threat model.
- [ ] Implement adapter contract and small reproducible proof fixtures; independent positive/negative checks, counterexamples and timeout handling.
- [ ] Qualify isolation, evidence authenticity and checker independence; pin tool versions and review licences.
- [ ] Implement HCIE proof dependency indexing, incremental checks and CI integration within approved budgets.
- [ ] Demonstrate implementation-linked proofs for first critical properties, document assumptions and gaps, independently qualify before claims.
- [ ] Integrate Audit evidence and external Secure admission interfaces without violating tester-only boundary.

No blanket malware-free or mathematically verified system claim. Formal verification establishes specified properties under stated assumptions; testing and runtime enforcement remain necessary.
