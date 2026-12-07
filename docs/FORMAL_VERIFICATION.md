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

Next, route the structured report through the existing durable journal and separated signing authorities. Add implementation-linked model fixtures and digest-based invalidation in HCIE after versioned model registration. Independent host containment, key custody, concurrency properties beyond finite interleavings, broader input types and ecosystem-wide formal verification remain open.
