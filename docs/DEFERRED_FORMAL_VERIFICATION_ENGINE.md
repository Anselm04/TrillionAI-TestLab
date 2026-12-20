# Locked active engineering: Autonomous Formal Verification and Mathematical Assurance Engine

Status: owner activated engine engineering on 2026-12-07. The [registered Boolean safety adapter](FORMAL_VERIFICATION.md) provides executable local evidence. [Engine qualification](ENGINEERING_COMPLETION_REGISTER.md) tracks the remaining work. FV-07 remains the independent ecosystem qualification after the engine is completed.

## Scope
- Integrate pinned, licence-reviewed verification adapters via existing Testkube orchestration: Isabelle/HOL and seL4/l4v (preserve verified baseline), TLA+, Lean, Rocq, Dafny, Verus, Kani, CBMC, Z3. Select appropriate tools per property; no claim of universal proof automation.
- Add autonomous specification, proof generation, counterexample analysis, coverage and incremental rechecking workflows; deterministic independent proof checkers, never AI-only approval. Review specifications for completeness, vacuity, assumptions and trusted axioms. Maintain source-to-specification-to-proof traceability and actual implementation refinement evidence.
- Reuse HCIE persistent inventory, bounded partitions, dependency/call graphs, durable queues, modular proof interfaces, evidence hierarchy and reverse traceability. Compose proofs only with discharged assumptions. Recheck affected proofs on source, toolchain or configuration changes.
- Preserve tester-only contract: report factual evidence and defects; do not repair customer code, certify, deploy or authorize production admission. External TrillionOS-Security authority owns admission and revocation. TestLab workers cannot approve themselves.
- Isolate proof tools and untrusted inputs in independently qualified VM/microVM workers, with no production secrets, default-deny egress, resource quotas, cleanup and tenant boundaries. Do not execute untrusted public code until isolation acceptance is complete. Future seL4 integration keeps TestLab/Testkube outside trusted kernel and critical authority.
- Record signed, tamper-evident evidence: exact artifact/source hashes, specifications, assumptions, tool versions, proof/checker output, bounds, omissions and counterexamples. Export to Audit. Distinguish theorem proven, model verified, bounded verification, tested, partial, failed, inconclusive and unverified; never silently equate these. Required proof failures/inconclusive results fail closed in external release policy.

## First proof targets
1. TestLab worker isolation, tenant isolation, independent result verification, evidence authenticity, no false-success transitions, resource limits and recovery state validity.
2. TrillionOS-Security admission non-bypass, capability enforcement, independent authority, revocation, immutable artifact binding; preserve seL4 proof assumptions and supported configurations.
3. Identity authorization/recovery, Audit evidence, offline recovery protection, Manager financial authority, Universal Connect boundaries, Observability integrity, AppForge and TrillionEngine suitable critical components.

## Source engineering checklist
- [ ] Reconcile existing scaffolding, requirements and evidence; approve exact properties and threat model.
- [ ] Implement adapter contract and small reproducible proof fixtures; independent positive/negative checks, counterexamples and timeout handling.
- [ ] Implement isolation, evidence authenticity and independent checking; pin tool versions and review licences.
- [ ] Implement HCIE proof dependency indexing, incremental checks and CI integration within approved budgets.
- [ ] Demonstrate implementation-linked proofs for first critical properties and document assumptions and gaps.
- [ ] Integrate Audit evidence and external TrillionOS-Security admission interfaces without violating tester-only boundary.

No blanket malware-free or mathematically verified system claim. Formal verification establishes specified properties under stated assumptions; testing and runtime enforcement remain necessary.

Track independent solver, reviewer and isolation qualification against the frozen source revision. Intended-host and hostile-input acceptance still govern activation. Existing signed evidence can serve multiple linked FV, LANG and TI criteria when the property, scope and revision agree.

## Concrete transition evidence

The registered Z3 and TLC adapters share bounded implementation-transition checking. The plan-admission and device-lease fixtures recreate reachable transitions through the actual SQLite stores, including retries, conflicting scopes and stale fences. Registered projection and witness digests bind the replay evidence. A contradictory observation, exhausted witness budget or changed projection cannot independently reproduce a verdict. The results cover the enrolled projection and inspected finite traces.

## Implementation sequence and measurable acceptance

- FV-01: Inventory existing formal verification code and fixtures; register requirement IDs and status in the engineering completion register. Implement a versioned proof-job contract, deterministic adapter registry, immutable input manifests and explicit result taxonomy. Reject malformed specifications, unknown tools and unsupported properties.
- FV-02: Implement real local-first TLA+ (TLC finite-state model checking) and Z3 (SMT checking) adapters with pinned versions, reproducible offline fixtures and licence review. Use existing TestLab/Testkube worker interfaces rather than a separate scheduler; no paid services. Add other listed tools incrementally as justified by language/property support, including Dafny, Lean, Isabelle/HOL and relevant implementation-level tools. Do not advertise an adapter until executed positive and negative qualification exists.
- FV-03: Verify TestLab's own critical state machines first: tenant access, lease fencing and stale worker rejection, duplicate admission, quota accounting, cancellation/recovery and independent reviewer acceptance. Define exact invariants, initial conditions, concurrency assumptions and bounds; demonstrate known-good and intentionally broken cases, including concrete counterexamples. Map each result to source revision and implementation tests; model-only results must never be called implementation proofs.
- FV-04: Integrate immutable proof artifacts, HCIE dependency invalidation, durable orchestration, independent checking and Audit export. Independent checker must use distinct authority, validate input hashes and checker version, reject replay/tampering and refuse unknown or incomplete evidence. For SMT results record solver trust assumptions; independently replay or check certificates where supported. Record satisfiability/unsatisfiability with the actual encoded proposition and bounds; solver timeout or unknown is inconclusive.
- FV-05: Implement read-only Node.js API and Flutter reporting for property-level status, scope, assumptions, counterexamples, tool versions and evidence links. Separate model checking, implementation proof, bounded analysis and runtime test coverage. Never aggregate a partial result into universal correctness or certification.
- FV-06: Qualify the real adapters and integration using positive, negative, vacuous-specification, timeout, missing-tool, malformed-output, tampering, stale-revision and resource-limit fixtures; demonstrate restart/recovery and incremental rechecking. Run actual CI and record exact revision, commands and outcomes. Keep live host and hostile-input acceptance separate from offline engineering; no live deployment or paid resources.
- FV-07: After engine qualification, use it for eligible critical properties in AppForge, Identity and other ecosystem products in the agreed ecosystem-wide qualification phase. Prioritize authentication, billing, permissions, financial approvals and recovery; report unsupported or unverified properties explicitly. Never modify submitted product code.

Source freeze requires executable implementation and engineering evidence for applicable FV-01 through FV-06 capabilities. Keep unsupported tool capabilities visible. Record offline independent qualification and physical/live acceptance separately. Continue normal engineering from the completion register and reuse the established evidence.
