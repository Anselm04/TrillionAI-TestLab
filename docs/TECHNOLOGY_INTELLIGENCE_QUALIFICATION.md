# Cross-product qualification requirements

Owner activated 2026-12-10. These requirements supplement, not replace, the existing engineering completion register, FV-01–FV-07 and LANG-01–LANG-50. They are qualification requirements, not claims of implemented or production-qualified capabilities.

| ID | Qualification domain | Rationale and required evidence |
|---|---|---|
| TI-01 | Specification-driven differential testing | Migrations and refactors must preserve specified behavior. Compare immutable baseline and candidate, independent expected outcomes, state changes, edge cases and observable side effects; report unsupported behavior explicitly. |
| TI-02 | Mutation and test quality | Coverage does not measure defect detection. Use disposable fixtures with known mutations; distinguish killed, survived, equivalent, timeout and infrastructure errors. Never mutate the submitted source. |
| TI-03 | Verifier correctness | An erroneous oracle can invalidate every downstream report. Use independently curated ground truth, blind positive and negative cases, false acceptance/rejection counts, missing evidence and disagreement. A crash is not a detected defect. |
| TI-04 | Formal assurance | Verify exact properties and assumptions; extend the existing formal engine, including appropriate Lean, P, TLA+, Z3 and other registered tools. Test vacuity, counterexamples, implementation linkage, checker independence, bounds, timeout and unknown results. |
| TI-05 | Workload identity | Independently test scoped, expiring, individually attributable credentials; revocation, tenant isolation, replay, audience and privilege escalation. Evaluate emerging standards only after maturity and compatibility review. |
| TI-06 | Durable agent execution | Test failure containment, checkpoint recovery, duplicate work, stale leases, restart limits, cancellations, partitions and escalation. |
| TI-07 | Persistent knowledge and skills | Test provenance, retrieval, isolation, deletion, poisoning resistance, reproducibility and independently established outcome correctness. |
| TI-08 | Model and tool routing | Compare matched workloads for correctness, latency, actual resource consumption, fallback and policy adherence. Do not infer quality from vendor rankings. |
| TI-09 | Security assurance | Test cryptographic migration and rotation, signatures, supply-chain evidence, defensive memory safety instrumentation and authorized isolated security scenarios. No blanket safety claim. |
| TI-10 | Remote engineering workspaces | Test authenticated sessions, device compatibility, control handoff, reconnect, isolation, cleanup and resource bounds. No production secrets in guest workloads. |
| TI-11 | Reusable software components | Qualify versioned contracts, compatibility, composition, dependency provenance, upgrades and rollback. Compare resource usage against matched independent implementations; component passes cannot substitute for integrated product testing. |
| TI-12 | Compliance evidence | Test control effectiveness independently of the existence of documents; validate evidence revision, integrity, freshness, completeness and export behavior. |

## Execution and status
- Reconcile every requirement against real source and existing tests before marking its implementation state. Existing self-calibration, formal verification, independent verification, traceability, resource accounting, property testing, resilience, agent and supply-chain modules are starting points, not proof of comprehensive coverage.
- TI-01–TI-08 classifiers and the TI-09–TI-12 classifiers in `security-assurance-accounting.js`, `remote-workspace-accounting.js`, `component-contract-accounting.js` and `compliance-evidence-accounting.js` account for supplied observations only. `technology-intelligence-evidence.js` can bind a revision-scoped record when provenance is independent, labels were withheld and a different reviewer reproduction is present. That binding is not independent qualification and does not invent a GitHub run.
- Preserve current in-flight work and existing dependency order. Implement and test applicable TestLab source capabilities before the source freeze. Track TI qualification separately and require the actual submitted revision and applicable environment for cross-product execution. Reuse the same evidence for equivalent acceptance criteria.
- The tester-only contract remains authoritative. No customer code repair, deployment, certification, production admission or unapproved paid resources.
- Initial references: Shopify engineering specification-driven migration; independent benchmark verifier research; Lean and P formal verification; IETF workload authorization drafts; Erlang supervision; portable agents; NIST post-quantum standards; component reuse and continuous compliance. Confirm versions, licenses and original evidence before adopting dependencies. 
