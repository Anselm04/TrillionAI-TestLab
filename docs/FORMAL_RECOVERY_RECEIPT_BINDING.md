# Bounded recovery receipt binding (FV-03, FV-06, TL-VM-CREDITS)

The registered Boolean model in `backend/src/formal-recovery-receipt.js`
checks a single immutable recovery receipt with two competing snapshots and
one differently scoped tenant. Its four reachable states and four modeled
actions yield 16 enabled/disabled transition observations. Identical replay
returns the existing acknowledgement; conflicting snapshot or tenant
bindings cannot replace the first accepted binding.

Each witness uses a new real private SQLite replay journal and an unrelated
foreign-tenant receipt. It reopens the journal after every action and checks
the exact persistent binding, return/exception outcome, and unchanged
unrelated receipt. The intentional faults accept a changed snapshot, accept
a different tenant, or forget the first binding on restart. Each violates
the finite invariant and differs from actual implementation transitions.

The revision digest binds the exact recovery journal and protected-config
sources. The projection definition digest binds the model and witness
implementation. The Z3 and TLC registered adapters check the bounded model.
The signed Z3 worker/reviewer replay uses separate disposable stores and
independent keys, verifies source linkage and invalidation. A successful
result remains finite and assumption-bound; it is not a concurrency proof,
actual provider reconciliation or independent intended-host acceptance.
The separate recovery regression tests exercise actual competing processes
and the rollback-sidecar race.

Local Z3 4.13.3.0 passed the finite model, three negative controls and signed
replay/invalidation. Hosted TLC and integrated CI remain required.

```sh
cd backend
node --test test/formal-recovery-receipt.test.js
```

Use the established `TESTLAB_Z3_*` and `TESTLAB_TLC_*` tool pins to qualify
the respective real solver adapters. No live financial operation or external
provider is involved.
