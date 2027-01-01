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

- TI-08 can measure enrolled local Node.js tool routes with `measureReviewedNodeRoutes`. Each worker verifies the enrolled self-contained module bytes and runs a matched input in a bounded child process. The collector checks exact result digests, records startup-inclusive elapsed time and child peak RSS, and passes the measurements to the existing selector after operator policy review. An incomplete measurement matrix leaves the route unresolved. The fixture exercises real processes and resource measurements. Provider routing, independent deployment measurements and production acceptance remain open.

- TI-01 through TI-03 have an operator-registered execution profile for the whole-system journal in `backend/src/technology-intelligence-profile.js`. It binds the fixture and submitted revision, plus the distinct baseline revision for TI-01. Collector and reviewer callbacks receive opaque case IDs. The profile classifies both receipts against enrolled expectations and requires agreement on the measured observations. A missing required differential observation, mutation timeout, verifier infrastructure error, disagreement or mismatched receipt leaves the requirement unresolved. The fixture regression demonstrates resumable journal execution of those controls. Deployment requires separately isolated and enrolled executors and product revision evidence.
- The `TI-09-SIGNATURE` profile enrolls signature controls in the reviewed security registry and uses the same journal and receipt checks. The integration fixture obtains both observations by executing the disposable Ed25519 controls. Signature-only execution still reports rotation, supply chain, memory safety and isolated scenarios as missing domains.
- `executeDefensiveAssurance` runs those four remaining domains plus the signature controls. Rotation uses disposable Ed25519 keys and rejects a retired key on the current payload. Supply chain executes the existing signed-envelope verifier, including tampered, substituted and critical-finding controls. Memory safety is a bounded local heap interpreter that rejects an out-of-bounds write, use-after-free and double-free; it is not ASan, CBMC or a proof. Isolation strips a real child-process environment and reuses the existing sandbox policy to refuse secrets, host shell and network relaxation. It is not a container, VM or cross-tenant boundary. The `TI-09-DEFENSIVE` journal profile requires every domain and records agreement only when none are missing. Production key custody, external scanners, native sanitizers and physical isolation remain open.
- `executeLocalWorkspaceControls` creates a disposable local directory, writes one bounded file, refuses a production-secret request, refuses an over-budget write, and proves cleanup by deleting and statting the directory. A wrong local token is unauthenticated. The `TI-10` journal profile classifies those filesystem observations with the existing remote-workspace accounting function. No remote desktop, device, or production session is opened. Device farms and hosted workspace products remain unqualified.
- Reconcile every requirement against real source and existing tests before marking its implementation state. Existing self-calibration, formal verification, independent verification, traceability, resource accounting, property testing, resilience, agent and supply-chain modules are starting points, not proof of comprehensive coverage.
- TI-01–TI-08 classifiers and the TI-09–TI-12 classifiers in `security-assurance-accounting.js`, `remote-workspace-accounting.js`, `component-contract-accounting.js` and `compliance-evidence-accounting.js` account for supplied observations only. `technology-intelligence-evidence.js` can bind a revision-scoped record when provenance is independent, labels were withheld and a different reviewer reproduction is present. That binding is not independent qualification and does not invent a GitHub run.
- Preserve current in-flight work and existing dependency order. Implement and test applicable TestLab source capabilities before the source freeze. Track TI qualification separately and require the actual submitted revision and applicable environment for cross-product execution. Reuse the same evidence for equivalent acceptance criteria.
- The tester-only contract remains authoritative. No customer code repair, deployment, certification, production admission or unapproved paid resources.
- Initial references: Shopify engineering specification-driven migration; independent benchmark verifier research; Lean and P formal verification; IETF workload authorization drafts; Erlang supervision; portable agents; NIST post-quantum standards; component reuse and continuous compliance. Confirm versions, licenses and original evidence before adopting dependencies. 

## Reproducing TI-04 through TI-08 in a registered journal

The classifiers in `backend/src/technology-review-controls.js` extend
`createTechnologyIntelligenceProfile`. Only case IDs and receipt scope go
to each callback. The coordinator checks all case IDs, the fixture policy
and the independent reproduction. Missing, duplicate or unrecognized cases
cannot establish a complete review.

- TI-04 checks a formal bundle against enrolled Ed25519 public keys, solver,
  tenant, journal run, revision and model. Only independently reproduced
  definitive results qualify for reporting. Counterexamples remain failures.
  The formal-evidence test exercises Z3 when configured. A bounded result
  stays bounded. This does not link a model to implementation code.
- TI-05 and TI-07 compare observed decisions to isolated workload and
  knowledge policy fixtures. The tests cover revocation, scope, replay,
  stale revisions, deletion, poisoning and foreign tenants.
- TI-06 requires the configured restart and cancellation conditions before
  classifying observed checkpoint, lease, containment and late-write behavior.
- TI-08 independently replays a captured set of measured route rows against
  fixed route enrollment and limits. Incomplete, timed out and unknown-policy
  data block review. It does not launch a provider or assume repeated timings
  will be identical across independent live runs.

Run `node --test backend/test/technology-intelligence-profile.test.js backend/test/formal-evidence.test.js`
in the configured CI environment. The whole-system fixture exercises positive,
faulty, missing, conflicting and replayed receipts. These controls test
classification and journal integration. Production workloads, actual provider
accounts, live agent recovery and segregated operators remain unqualified.
