# Restored active credit admission integrity

The inactive reconciliation previously reconstructed counters from
credit-owned jobs only. Removing an active execution's credit record
and adjusting the held counter therefore produced a false local match.
A cross-tenant reservation drift was also not visible. Real disposable
SQLite fixtures reproduced both failures before the correction.

The restored ledger now checks active execution, ownership, reservation
and credit-state bindings in both directions, through the union of
tenant-owned execution IDs, reservation IDs and credit job IDs.
Prepared/pending jobs require a held credit row and unresolved jobs
require a reconciliation row; all require a reserved tenant-owned
reservation and matching execution ownership. No raw foreign tenant or
job IDs are returned. Historical completed jobs that may predate
enforcement are not newly required to have credit rows. The check is
read-only and cannot settle or modify the original ledger.

Actual synthetic restored states are inspected for normal admission,
missing credit with adjusted counter, wrong owner, wrong reservation
tenant, wrong reservation state, wrong credit state and wrong counter.
The finite model has 49 reachable enabled or disabled transition
witnesses and both pinned Z3 and TLC refute four deliberately unsafe
acceptance mutations. Only this bounded restoration integrity policy
is checked; it is not a live provider acceptance or settlement authority.

## Temporal progress model

Pinned TLC also checks eventual completion of a fixed two-job durable
execution model under expressly stated weak fairness for each run
action. The independent monotonic finite graph checker inspects
nonterminal fair stutter lassos. Twelve actual repository-owned
Node/SQLite transitions run both possible orders, capacity pause,
already-terminal refusal and reopening/reverification. The fixture
verifies a fixed arithmetic result; no live workload is involved.
Removing either fairness assumption or disabling the second job
produces a model liveness counterexample. This is temporal verification
of the finite model, not a guarantee of implementation scheduling,
unbounded throughput, real-world worker fairness or production readiness.
Scoped LANG-35 for JavaScript.

## Native compiler target layout evidence

Actual GNU C/C++ freestanding x86 objects are compiled for both
32- and 64-bit SysV targets. A bounded ELF section holds compiler-derived
pointer width, long and long-double width, packet size/alignment and
four field offsets. Fresh, independently invoked compiler processes
reproduce exact object and section digests, with a known expected
target-specific layout and tampered-report control. Neither artifact
is linked or executed. Scoped LANG-21/24 on C and C++ only; signed
independent review and other runtime architectures remain unqualified.

### Irreversible enforcement marker

A restored credit account is only admitted after the API has pinned
credit enforcement irreversibly. Directly deleting the marker or its
table previously left reconstructed counters matching. Both actual
SQLite corruption controls now fail closed as
CREDIT_ENFORCEMENT_MODE_MISSING. The finite restoration policy includes
the presence of that mode marker, with 64 reachable enabled/disabled
transition witnesses and a fifth unsafe-acceptance mutation checked
by the actual Z3 and TLC solvers. No change is made to the source ledger.
