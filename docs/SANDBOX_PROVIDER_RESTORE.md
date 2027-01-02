# Sandbox provider reconciliation and encrypted restore

An enrolled disposable provider ledger has three distinct transaction
journal tables and a synthetic `sandbox:` tenant/provider scope. A
version-1 credit-only statement can match the credit counters while
omitting the entitlement and transaction pairing. It cannot qualify
this sandbox. Partial or completely removed enrollment tables do not
downgrade the reserved synthetic scope to the legacy ledger format.

Local accounting without external evidence explicitly reports that
sandbox transaction pairing requires independent review. A partial
schema is reported as a mismatch. Account retention includes this
non-authorizing result without transaction identifiers or receipt
contents. The existing normal legacy ledger treatment is unchanged.

The actual SQLite fixture reproduces the former signed downgrade and
tests missing and fully stripped enrollment. Two independent inactive
restorations of one encrypted, signed and pinned provider backup are
checked for exact identical accounting and atomic transaction pairing.
A deliberate altered transaction binding leaves credit counters
unchanged, but the pinned backup digest refuses the altered snapshot;
even a correctly re-signed statement for the changed snapshot fails
the atomic pairing check. Both backup and ledger checks are read-only.

No payment is executed, no live entitlement or erasure is authorized,
and production provider custody and real operational recovery remain
separate. Focused accounting, sandbox and retention suites: 26 passed,
zero failed.

Actual integrated regression: 1,533 passed, 78 gated, zero failed.
