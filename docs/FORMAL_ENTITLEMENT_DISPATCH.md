# Bounded entitlement dispatch verification (FV-03, FV-06, TL-VM-CREDITS)

The registered Boolean model in `backend/src/formal-entitlement-dispatch.js`
covers a single already-admitted credit-backed execution under a fixed approved
grant. Generation 1 initially has capacity for the hold. The monotonic test
clock may reach that entitlement's expiration while the job admission remains
valid. Generation 2 may arrive before or after expiration, renew the deadline,
and lower the spend cap below the existing hold. A duplicate event must remain
idempotent and a distinct stale generation must not extend the entitlement.
The controller may then pump the admitted job.

The reachable state graph contains eleven states and four modeled actions:
44 enabled and disabled transition observations. Each witness creates fresh
SQLite stores, enrolls the tenant and a second untouched tenant, submits one
actual metered controller job, and replays the reachable path. Every modeled
action is followed by closing and reopening the controller and both stores.
The executable fixture is deterministic and only checks authorization and
metering; it does not launch guest or customer code. The simulated controller
clock advances without waiting or changing the machine's wall clock.

The witness checks the exact persisted entitlement generation, deadline and
spend cap; verifies the actual dispatch/rejection against the model; asserts
that denied jobs release holds without charging and an eligible job settles
exactly once; checks that the foreign tenant's balance, held and spent values
are unchanged; and verifies that the approved authority and ownership survive
reopen. An independently selected newer generation renews the deadline but
cannot erase or bypass the lowered cap. Both exact retransmission and a
modified stale extension are checked against the actual credit event ledger.

Three faulty models ignore expiration, ignore the lower cap, or allow stale
generation rollback. Each yields a finite counterexample, and the corresponding
transition prediction disagrees with the actual controller witness. The model
revision digest binds the inspected API, credits, durable execution and managed
grant source files. The projection definition digest binds the model and
witness code. Existing formal adapter and source-linked evidence contracts
bind transitions and require independent signed reproduction before marking
the scoped evidence current. Changing the linked source digest invalidates that
evidence. This is **not** a full proof of billing or source correctness.

Local focused command (SQLite and reachability; no external tool required):

```sh
cd backend
node --test test/formal-entitlement-dispatch.test.js
```

Set the existing `TESTLAB_Z3_*` or `TESTLAB_TLC_*` qualification variables
for actual solver execution. The Z3 path also tests distinct signed worker and
reviewer evidence stores and source invalidation.

Unmodeled: additional generations or renewals with raised caps, concurrent
queue entries or in-flight policy races, network/provider events, wall-time
changes, unrelated entitlement properties, guest containment, external
financial settlement, and deployment. Hosted CI and independent operational
qualification remain separate.
