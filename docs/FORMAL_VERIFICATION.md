# TestLab registered model verification

The offline operator CLI checks finite Boolean safety models with Z3 and a separately implemented reachable-state checker. Requirement identifiers and an immutable source revision are mandatory. Source conformance requires a separately verified refinement argument. Results apply to the registered model and recorded assumptions.

## Run and independently replay a result

Use an unprivileged Linux worker with Python 3 and an operator-pinned Z3 shared library. Z3 is MIT-licensed. Its SAT/SMT interface covers this Boolean transition model. TLA+/TLC or a proof assistant is appropriate for larger protocol specifications or source-to-model refinement. The local fixture qualifies Z3 4.13.3.0 and CI records the version and digest of its distro package.

Supply an absolute path to a private operator-owned JSON configuration with `solver` and `model` keys. `solver` contains the canonical `library` path, exact `librarySha256` and four-part `version`. The tests include a complete `model` example with revision, requirement IDs, initial condition, invariant and guarded actions. An action evaluates updates together against the prior state. An omitted update leaves its variable unchanged. Every state can also stutter. Expressions use Boolean literals, variable names, unary `not`, and binary `and`, `or`, `implies` and `equals`.

```sh
umask 077
node scripts/testlab-formal.mjs evaluate /absolute/private/config.json > /absolute/private/evidence.json
node scripts/testlab-formal.mjs verify /absolute/private/config.json /absolute/private/evidence.json
```

The evaluate command returns 0 for a proof, 1 for a replayable counterexample, 2 when there is no verdict, and 3 when the configured bound passed. A separate operator can reproduce the exact report through the verify command. Proof and test reports retain their original outcome labels.

## Run the registered TLC adapter

The existing evaluate, verify and signed-evidence commands accept a solver object with `kind: "tlc"`, `version: "1.7.4"`, a canonical `library` path to the upstream `tla2tools.jar`, the pinned `librarySha256` and a canonical absolute `java` executable path. The signed evidence scope uses the same digest in `solverSha256`. Existing Z3 configurations retain their default selection, and `kind: "z3"` selects Z3 explicitly.

Use the [TLA+ Tools v1.7.4 release](https://github.com/tlaplus/tlaplus/releases/tag/v1.7.4). Its JAR has SHA-256 `936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88`. The archive contains an MIT license for TLA+ Tools and an Eclipse Public License 2.0 dependency notice. TestLab consumes the upstream archive as an operator-provisioned tool and does not redistribute it.

This adapter compiles the existing registered Boolean model into a bounded TLA+ safety query. A single TLC worker checks the generated module. TestLab separately enumerates the reachable model states, and issues a definitive result only when both methods agree. The counterexample comes from independent enumeration. TLC uses an ephemeral JVM RMI socket internally. Qualify the intended host's network isolation before workload use.

## Retain independently signed evidence

Prepare a protected configuration for each role. Each configuration includes the exact `model` and a shared `scope` with `runId`, `tenantId` and `solverSha256`. Assign the run ID before dispatch and use the same ID after interruption. The worker and reviewer each require a private key, private SQLite database, workspace root and pinned solver configuration. The reviewer also requires the worker's public key. The verifying operator requires both public keys and the expected scope and model.

```sh
umask 077
node scripts/testlab-formal-evidence.mjs produce /absolute/private/worker.json > observation.json
node scripts/testlab-formal-evidence.mjs review /absolute/private/reviewer.json /absolute/private/observation.json > bundle.json
node scripts/testlab-formal-evidence.mjs verify /absolute/private/verifier.json /absolute/private/bundle.json
```

Use distinct operator accounts and state directories for collection and review. Both journals reuse the existing bounded, durable review receipt. An exact completed request returns its original result after restart. A replaced or interrupted request requires investigation. The reviewer signs a positive attestation only after reproducing the recorded definitive outcome. Incomplete observations retain their signed status with a no-verdict review.

## Testkube orchestration

Register `createFormalTestkubeProfile` in a durable execution journal with a pinned model, solver digest, tenant, workload fixture and worker/reviewer public keys. Reuse the [Testkube supervisor](INTERNAL_ENGINE_WRAPAROUND.md) for external workload identity and cleanup. The workload collector must bind the observed trusted artifact to the SHA-256 of the compact JSON formal bundle. The independent workload witness confirms the engine identity and artifact. The formal reviewer separately reproduces the mathematical outcome.

The journal records the precise `formalStatus`. A reproducible counterexample produces a failed property verdict even when the evidence collection process exits successfully. A bounded pass retains its bound. An incomplete run cannot publish a definitive verdict. Its signed worker and reviewer receipts remain available through the operator CLI.

| Result | Interpretation |
|---|---|
| `PROVEN_WITHIN_STATED_ASSUMPTIONS` | Independent enumeration reached closure of all reachable states and the Z3 bounded query agreed. |
| `DISPROVEN_WITH_COUNTEREXAMPLE` | Z3 found a violating execution and the independent checker reconstructed a trace from an allowed initial state. |
| `BOUNDED_VERIFICATION_PASSED` | Both methods agreed that no violation occurs within the recorded transition bound. |
| `INCONCLUSIVE` | Missing or conflicting solver output, vacuous initial conditions, or interrupted verification. |
| `TIMED_OUT` | The solver exceeded the configured time budget. |
| `UNSUPPORTED` | Generated input exceeded the adapter's supported resource bound. Unsupported models are refused at registration. |
| `NOT_EVALUATED` | Evaluation did not start. |

Property-based testing has its own empirical result contract. The formal CLI issues model verdicts only.

## Limits and further engineering

The adapter accepts up to eight Boolean variables, eight actions, eight steps, 384 expression nodes and 64 KiB of generated solver input. The unprivileged child has fixed memory, CPU, output and wall time bounds. It opens the solver library it hashes and spawns without a shell. The caller supplies registered data and the adapter generates all SMT-LIB. Customer-supplied SMT-LIB and executable proof inputs are outside the current adapter.

A source link binds one registered model to one recorded submission or HCIE revision. The model revision must be that recorded digest. When the recorded digest or the model digest changes, the current link is invalidated and an older result is no longer current. The link does not prove that the source implements the model. A formal topology registration names one worker host and a different reviewer host for one tenant. Registration does not qualify host containment or key custody. Concurrency properties beyond finite interleavings, broader input types and ecosystem-wide formal verification remain open.

`assessEcosystemProperties` records AppForge priority properties against independently signed formal bundles. `MODEL_CHECKED` means the model revision matches the assessed revision and the reviewer reproduced a bounded or assumed proof. It is not implementation-linked, does not execute any AppForge requirement, and cannot accept host containment or key custody. The ecosystem status stays `NOT_QUALIFIED`.

## Authenticated result inspection

An operator can set `TESTLAB_FORMAL_RESULTS_CONFIG` to an absolute path of a private version-1 catalog. Each entry pins the formal model, project, scope, evidence file, worker public key and reviewer public key. Store the catalog, evidence and both enrolled public-key files at canonical absolute paths outside submitted sources. Use owner-only files in private directories owned by the API service account. The API refuses to start with invalid key storage or identical worker and reviewer keys. The managed Identity API verifies both signatures on every read and requires `runs:read`, the exact tenant and the registered project grant. The Flutter dashboard exposes the formal report by run ID when the catalog is configured.

The report carries the model and immutable revision, requirement IDs, transition bound, assumptions and counterexample when the finding was independently reproduced. A signed reviewer decision declining independent reproduction leaves a definitive worker claim inconclusive. A missing or invalid reviewer signature makes the report unavailable. Each report describes the registered revision. Current source qualification and production topology acceptance require separate evidence. Provider identity setup and signed receipt storage remain under [TL-FV-RUNTIME](DEFERRED_PRODUCTION_ACCEPTANCE_REGISTER.md).

The account-deletion binding fence fixture models capture, withdrawal, replacement and commit. Its revision digest covers the request and API resource implementation files. The negative control allows a replacement request to satisfy the commit guard and produces the stale-binding trace. The API regression exercises the same withdrawal and replacement sequence against SQLite. The model result applies to the registered transition rules.

The device lease fixture identifies its model revision with a digest of the SQLite implementation source. It models two lease generations, verified release and expiry quarantine. Z3, TLC and finite-state replay check the same bounded safety proposition. Faulty heartbeat and release guards produce separate stale-lease counterexamples. The SQLite regression separately rejects combinations of current and stale tokens and fences.

## Mandatory toolchain gate

`evaluateMathematicalToolchain` is fail-closed. The mandatory properties are security, isolation, authorization, evidence integrity, recovery and non-bypassability. Each one uses the canonical finite Boolean model in `testlab-safety-models.js`. Acceptance requires a distinct worker key, a distinct reviewer key, separate environment identifiers, the explicit model-only assumption, a current source digest, independent reachability at a fixed point, and a fresh Z3 execution inside the gate. The resulting status is `MODEL_CHECKED_UNDER_STATED_ASSUMPTIONS`. It is not implementation-linked proof.

seL4/l4v is named and unimplemented. A signature cannot qualify it. Isabelle's authorization-invariant adapter, Dafny's method adapter, the `coqc` lemma adapter, the Lean theorem adapter, the Verus function adapter and the Kani bounded-assertion adapter are separate and are not executed by this gate. TLA+/TLC remains the existing bounded adapter and is not re-executed by this gate. CBMC, when an unprivileged operator pins its binary, checks two generated C fixtures at unwind 2. That is bounded verification of those fixtures only.

The gate never authorizes release. In-band TrillionOS-Security approval is rejected. External authorization stays `TRILLIONAI_SECURE_REQUIRED` in the existing versioned response contract. This legacy machine-readable status refers exclusively to TrillionOS-Security; it is not a separate project name. Preserve compatibility until a coordinated contract migration is verified. FV-07 stays reserved. Missing, invalid, inconclusive and bypassed evidence stays `FAIL_CLOSED`.

## Dafny method fixture

Pinned Dafny 4.11.0 can verify one generated method whose postcondition is `2 + 2 == 4` and must fail to prove `2 + 2 == 5`. The archive digest is fixed. Caller-supplied Dafny source is rejected. The result is not a proof of TestLab's JavaScript and it does not use the registered Z3 adapter. Job `dafny-method-verification` observed both outcomes. seL4/l4v still has no executing adapter.

## Rocq compiled equality

Pinned `coqc` can compile one generated lemma `2 + 2 = 4` and must reject `2 + 2 = 5`. The binary path and digest are supplied by the operator. Caller-supplied vernacular is rejected. The compiler is Coq's `coqc` 8.18.0, later renamed Rocq. This is not a Rocq 9 session, not a proof of TestLab's JavaScript, and not implementation-linked. The loaded standard library is not separately digest-pinned. Job `rocq-compiled-equality` observed both outcomes. seL4/l4v still has no executing adapter.

## Verus function fixture

Pinned Verus `0.2026.12.06.d8ac11a` can verify one generated function whose postcondition is `2 + 2 == 4` and must fail to prove `2 + 2 == 5`. The archive digest is fixed. Caller-supplied Rust is rejected. Rustc 1.100.1 is identified by its version string, not by a digest of every compiler file. Verus's bundled Z3 is not the registered Z3 adapter. The result is not a proof of TestLab's JavaScript and it is not implementation-linked. Job `verus-function-postcondition` observed both outcomes. seL4/l4v still has no executing adapter.

## Kani bounded assertion

Pinned Kani 0.68.0 can accept one generated harness asserting `1 + 1 == 2` and must reject `1 + 1 == 0`, both at unwind 2. The tarball digest is fixed. Caller-supplied Rust is rejected. The bundled CBMC is not the TestLab CBMC adapter. The matching Rust nightly is identified by version string, not by a digest of every compiler file. This is bounded verification of that harness only. It is not memory safety of TestLab and it is not implementation-linked. Job `kani-bounded-assertion` observed both outcomes. seL4/l4v still has no executing adapter.

## Lean compiled theorem

Pinned Lean 4.36.0 can compile one generated theorem `2 + 2 = 4` by `rfl` and must reject `2 + 2 = 5`. The tarball digest is fixed. Caller-supplied Lean is rejected. Bundled solvers are not the TestLab Z3 or CBMC adapters. This is not a proof of TestLab and it is not implementation-linked. Job `lean-compiled-theorem` observed both outcomes. seL4/l4v still has no executing adapter.

## Isabelle authorization invariant

Pinned Isabelle2025-2 checks one lemma generated from the canonical authorization model: accepted implies granted, including the initial state and both actions. The faulty accept guard must fail to prove the same lemma. The archive digest is fixed. Caller-supplied theories are rejected. This is not a proof of TestLab's JavaScript and it is not implementation-linked. Job `isabelle-authorization-invariant` observed both outcomes. seL4/l4v still has no executing adapter.

## seL4/l4v blocker

The published verification manifest's kernel sessions are not re-executed. `Lib` depends on sessions beyond a single HOL theory, and the manifest's Isabelle is the seL4 fork at tag `Isabelle2025-2`, not the official bundle hashed for the authorization lemma. Paid runners are not used. The adapter stays unimplemented. That is a blocker, not a pass.

## TrillionOS-Security observations

The observation interface names signed observation guards, capability isolation, containment, operational continuity and protected recovery. Supplying a statement does not qualify it and does not read or modify TrillionOS-Security. FV-07 stays reserved.



