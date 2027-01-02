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

## Externally retained current checkpoint

Local structural and transaction review alone can match an authentic
older restored DB. To detect that case, retain the latest observed
sandbox checkpoint independently of the restored database and have the
enrolled collector and reviewer sign its exact domain-separated body.
It binds the synthetic sandbox/provider/tenant, both enrolled key
digests, transaction count, and ordered signed transaction history
digest. The checkpoint can be supplied to the offline sandbox audit
and usage methods and as an exact pre-state condition on apply. A
successful apply returns a new *observed*, not independently signed,
next checkpoint. Refresh the independently retained authority after
the operation before claiming current-state matching again.

The inactive protected reconciliation command accepts the signed
envelope as the optional top-level `sandboxCheckpoint` field alongside
the reviewed v2 provider statement. It checks the actual same inactive
snapshot against both artifacts and refuses mismatched or missing
authority. A valid older statement, re-signed for the older exact
snapshot, cannot override a newer retained checkpoint. Tests also
prove that the older checkpoint itself still matches the older copy:
only an independently maintained current checkpoint establishes the
intended freshness boundary. No external provider call, monetary
settlement, live activation or production readiness is asserted.
