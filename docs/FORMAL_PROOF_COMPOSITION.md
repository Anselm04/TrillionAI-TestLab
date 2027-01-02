# Finite source-scoped composition of independently reproduced proofs (FV-04, FV-06)

`backend/src/formal-proof-composition.js` adds a trusted coordinator
composition interface for the registered finite Boolean model format. The
target model and approved components (two to eight) declare explicit injective
maps from each component's local variables into the target state. Component
model identity, source revision, tenant, project, variable mapping, actual
static dependency analysis, approved dependency roots and expected concrete
witness projection definitions are bound into a canonical composition cycle.
Individual component runs must carry that exact signed project/component/cycle
scope. An unrelated proof with the same requirement ID or the same source
revision is not interchangeable.

Composition discharges three concrete mathematical obligations by enumerating
the complete declared target Boolean state universe (maximum 256 states):

1. Every target initial state projects to an initial state of every component.
2. Every enabled target transition projects to a stutter or an enabled exact
   component transition, checked even outside the reachable target states.
3. The conjunction of component invariants entails the stated target
   invariant for every target assignment.

The initial state and guarantee intersection cannot be vacuous. A failed
obligation reports the assignment/action and component, when applicable. It
does **not** assert that an incompatible assignment or simulation failure is
necessarily a reachable implementation counterexample. This check is a
conservative sufficient condition for composing the declared finite models;
absence of a suitable projection is not proof of software failure.

The coordinator refuses incomplete or model-only component results. Each
component must have a fixed-point proof independently reproduced under
distinct enrolled Ed25519 authorities, signed within the exact approved
composition cycle, with a matching concrete-witness projection and witness
digest. Each source link is assessed through the existing independent
signature check; an exact static dependency manifest is bound and compared
against the signed cycle. All source links are rechecked before returning a
composed result. A retired source revision, incompatible manifest, forged
review, substituted component or changed composition cycle cannot be treated
as composition evidence. An unchanged component is not automatically reused
for a new source or cycle. Links are observed, not locked for future deployment.

A concrete SQLite fixture exercises two different source capabilities:
the durable managed grant-source pin and the durable session-revocation
mode pin. Each component is witnessed before and after its pin and across
reopen, including attempts to use unmanaged fallback. The combined target
interleaves the real API resources operations on one database. Its witnesses
cover all four reachable mode combinations and five actions (20 concrete
transitions); each component has six concrete transitions. Composition
enumerates all sixteen possible target Boolean assignments and checks the
projection relationships. The actual inspected API source and dependency
inputs are hashed; external runtime imports leave declared dependency
coverage explicitly **partial**, not silently complete.

Real Z3 and TLC independently verify the concrete component models, the
combined concrete target, and deliberate faulty targets with an incompatible
initial state, a non-simulating transition, or an overstrong goal. Both
registered solvers are tested with signed worker/reviewer component evidence,
source-link and dependency invalidation, forged signature and model-only
proof rejection. The TLC adapter also now recognizes the pinned 1.7.4
solver's exact initial-state invariant violation diagnostic (exit 12),
subject to its existing independent counterexample replay.

Focused local command:

```sh
cd backend
node --test test/formal-proof-composition.test.js test/tlc-formal-verification.test.js
```

Set the existing registered `TESTLAB_Z3_*` or `TESTLAB_TLC_*` variables to
exercise the real solver and signed evidence integration.

This does **not** prove complete source refinement, full transitive
runtime/build dependency capture, completeness of an operator's component
models, unbounded software behavior, a real-world or distributed system
configuration, nor independent physical hosts. The result explicitly records
`sourceProved:false`, component witness scope, the observed dependency
coverage, and no cache reuse, deployment or production authority.
