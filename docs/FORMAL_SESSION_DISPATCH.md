# Bounded session dispatch verification (FV-03, FV-06, TL-ID-GRANTS)

The registered Boolean model in `backend/src/formal-session-dispatch.js`
checks one admitted job per login for two distinct sessions of the same
authorized account, under an unchanged private managed grant and unexpired
entitlement. There are 13 reachable states and four modeled actions (revoke
either session, pump the queue, and reopen): 52 enabled/disabled transition
observations. Repeating either a revocation or the completed pump is checked
against the actual idempotent result. Revocation after a completed job does not
invalidate its earlier authorized dispatch.

Each witness creates fresh SQLite stores, enrolls the two credit-backed jobs,
and replays the reachable path through the real API controller, execution
journal, managed grant and persisted session revocation methods. Both stores
and the controller are reopened after each action. The guard composes the same
current managed-grant and exact persisted-session predicates as the server.
The deterministic fixture execution records whether it was actually invoked
under an active session; it is not a guest or customer execution.

The projection checks retained authority and tenant ownership, independent
session revocation, no repeated execution, no dispatch of a revoked queued
login, no collateral interruption of the still-authorized login, releases
without charge for denied jobs, exact settlement for admitted fixture outcomes,
and an unchanged second tenant's ledger. The negative controls deliberately
model a revoked login being executed and a revoked login suppressing the other
active login. Both produce finite counterexamples and disagree with the
actual implementation witnesses.

The model revision digest binds the inspected API, journal, managed grants,
credit and protected config source files, including the server that composes
the gate. The projection definition digest includes both witness code and
model source. The existing formal adapter binds the model revision and each
observed transition into the witness digest. Registered solver verification
uses the existing Z3 and TLC adapters with explicit local tool identity;
the Z3 test additionally checks signed worker/reviewer reproduction in
separate disposable stores and invalidation when the linked source changes.
This is a finite implementation-linked projection, not an implementation proof
of all executions or a live Identity provider/security qualification.

Run the focused test without a solver for the concrete SQLite and finite
reachability comparison:

```sh
cd backend
node --test test/formal-session-dispatch.test.js
```

Set the existing `TESTLAB_Z3_*` or `TESTLAB_TLC_*` qualification variables
to run the corresponding real solver tests. No external solver or paid
service is needed. Hosted CI and independent operational qualification remain
separate from local evidence.

Unmodeled: concurrent changes between a successful guard and worker dispatch,
token or entitlement expiry during work, provider errors, managed policy
replacement, other subject or tenant combinations, general queue sizes,
actual guest isolation, billing provider settlement, and live deployments.
