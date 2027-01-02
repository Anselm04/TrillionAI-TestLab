# Restored execution-credit identity integrity

Local credit reconciliation previously reconstructed quantities and states
but could trust the first matching account or sum a duplicated event after
an imported SQLite schema lost its uniqueness constraints. A coherently
adjusted balance or held amount could therefore appear matched, or two
active executions could reference the same reservation.

The inactive, read-only reconciliation now checks the uniqueness of the
selected account, event IDs, credit request identities, credit/execution
job identities, ownership, reservations, optional protected job evidence
tables and the irreversible credit-mode marker. It checks shared identifiers
across tenant boundaries without returning other tenants' data. Ambiguous
identity returns MISMATCH before a provider statement can be reported as
matched against the ambiguous ledger. No settlement, crediting, release,
activation or deletion is authorized by this review.

Actual SQLite tests rebuild affected tables without their original
uniqueness constraints, with and without coherently adjusted counters.
Ten observed corruption cases are rejected. Eight finite independently
projected fixture cases (one valid and seven corrupt) are compared against
the implementation over 24 projected transitions. Pinned Z3 and TLC
qualification rejects deliberately accepting selected corrupt states.
This is a scoped restoration property, not a general database integrity
or live financial provider proof.
