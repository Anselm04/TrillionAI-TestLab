# Bounded managed-grant generation verification (FV-03, FV-06, TL-ID-GRANTS)

The registered Boolean model in `backend/src/formal-managed-grant-generation.js`
covers two fixed authorized tenants, each with one pre-admitted metered job.
The initial protected managed policy grants both tenants access to the same
approved fixture project. A single trusted generation increment removes A
without affecting B. The operator may present an older baseline after the
migration, a conflicting policy at the current generation, or restore the
exact protected policy previously pinned by SQLite.

The five reachable states distinguish the valid/conflicting initial generation
and the valid/stale/conflicting advanced generation. Five actions (advance,
stale presentation, conflicting presentation, restore, reopen) produce 25
enabled and disabled transition observations. Each witness creates fresh
SQLite resources and an execution journal, loads the actual managed grant
reader, and replays the reachable path through protected atomic fixture
publication. After each action both the controller and stores reopen. The
actual grant generation and digest are checked, rollback and local unmanaged
fallback are refused, and current authorization is checked for both tenants
and for a mismatched tenant identity.

Every transition is corroborated by an actual queue pump at the observed
successor. A valid baseline permits both jobs; a valid advanced policy denies
A before execution and releases its credit hold while B alone completes and
settles exact fixture usage. With a stale or conflicting policy, an existing
controller fails closed before dispatch, a restarted controller cannot open the
unavailable managed policy, and both jobs remain untouched with their holds.
The two tenant accounts are checked independently for exact balance, held,
spent, execution count and ownership. Fixture runtime work is deterministic,
not a customer or guest execution. A rejected live pump can be shut down without
treating that already-observed authorization rejection as a successful run.

Three mutant models deliberately allow stale rollback, permit access when a
conflicting policy is supplied, or deny the unaffected tenant after the
legitimate policy migration. Each has a finite counterexample and disagrees
with the observed implementation transition.

The model revision digest binds the actual managed-grant, protected config,
executor, resource and credit source files. The projection definition digest
binds the model and witness code, and the formal adapter binds each observed
transition into its witness digest. Real Z3 and TLC exercise the same bounded
projection with the registered tool pins. The Z3 test also binds separate
worker/reviewer signed reproduction to the retained exact source revision and
checks that changing the source digest invalidates that evidence.

Run the focused implementation-linked witness without an external solver:

```sh
cd backend
node --test test/formal-managed-grant-generation.test.js
```

Enable the registered local solver via the existing `TESTLAB_Z3_*` or
`TESTLAB_TLC_*` qualification variables. This bounded evidence does not
establish a universal source proof or real provider authorization.

Unmodeled: concurrent policy writers; a third generation; tenant/session
lifecycle beyond these two fixed identities and a single immutable enrolled
project; transient backing store/provider outages; scheduling races between
a policy check and real dispatch; arbitrary malformed policy documents;
environment or guest containment; actual customer billing and deployment.
