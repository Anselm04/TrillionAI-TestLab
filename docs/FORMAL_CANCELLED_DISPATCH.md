# Bounded cancelled dispatch and late receipt verification (FV-03, FV-06, TL-VM-CREDITS)

The registered Boolean model in `backend/src/formal-cancelled-dispatch.js`
covers one pre-admitted credit-backed job under a fixed approved fixture
profile. A durable worker commits a passing receipt before returning it across
the simulated controller transport. The owner may cancel before dispatch or
after the worker has committed but before the transport returns. A competing
tenant may attempt cancellation. The controller may then see a forged receipt
or recover the exact receipt through a separate signed reviewer.

Seven reachable states and six actions give **42 enabled and disabled transition
observations**. Each witness starts fresh controller, worker and reviewer
SQLite stores. It runs the actual local execution API, durable worker, signed
Node review runtime and journal, using a deterministic synthetic passing
report rather than starting a guest. The barrier is released only by the
modeled return transition. A cancelled running transport observes the abort
signal but still returns its committed result, exercising the real stale-result
fence and the distinction between settlement and visible test outcome.
All quiescent transitions reopen the controller and all stores. An active
in-process transport is not silently closed or restarted.

A queued cancellation releases the hold without charging; a running
cancellation retains the hold until an exact independently verified receipt
settles it. A forged signature does not invoke the reviewer, clear an
unconfirmed hold or charge a customer. A valid late signed PASS is accepted
for metered settlement exactly once but does **not** become a visible passed
test: the API returns the cancelled/reconciled disposition and the protected
journal retains a settlement receipt rather than an observation. An ordinary
uncancelled completion remains a visible reviewed PASS. Both worker and
reviewer use their separate persistent request/receipt journals; actual
cryptographic verification of the two distinct authorities is exercised.
The second tenant's balance, spent and held amounts remain unchanged.

Three deliberate model faults release an in-flight cancelled hold, publish a
late PASS as a result, or settle a forged/unreviewed recovery. Each yields a
finite counterexample and disagrees with the observed implementation witness.

The source digest binds the inspected API, durable execution, credit, Node
worker/reviewer journal, signed review runtime, receipt recovery and evidence
source modules. The projection digest includes the model, test and fixture
report helper. The existing formal adapters bind observed transition results
to this projection and source scope. Real Z3 and TLC independently check the
same finite model. The Z3 formal evidence test also uses distinct formal
worker/reviewer keys and persistent evidence stores to reproduce the proof
and checks that a changed source digest invalidates its current link.

Focused concrete state comparison (no solver required):

```sh
cd backend
node --test test/formal-cancelled-dispatch.test.js
```

Set the existing `TESTLAB_Z3_*` or `TESTLAB_TLC_*` qualification variables
to include registered local solver execution. Hosted CI qualification is
separate.

Unmodeled: failed or partial-cleanup receipts, worker commit interruption before
the declared barrier, concurrent jobs, arbitrary crash timing, receipt
retention/pruning, external provider or host outages, guest containment, real
payment settlement or deployment. This is bounded implementation-linked
evidence of selected concrete state transitions, not universal source proof.
