# Finite specification completeness and implementation witnesses

This adds a finite, explicitly delimited specification assessment
alongside the existing structural and differential assessors. A
bounded integer domain, closed typed comparison predicates, arithmetic
terms and explicit assumptions are normalized with strict work bounds.
The enumerator records concrete contradictory overlaps, uncovered
assignments, unreachable clauses, empty assumptions and missing
authority labels. A second implementation compiles only the admitted
predicate AST to mathematical integer formulas; a pinned Z3 library
independently checks the existence of each condition and each clause's
reachability. Disagreement, timeout, malformed input and missing
authority never become a qualified result.

The exact specification and revision are bound to two different
Ed25519 public keys. Each role signs separately with its own key.
A distinct key is evidence of two signatures, not evidence that real
operators or their storage are independent. Actual external authority
enrollment remains a distinct acceptance requirement.

The fixed source-connected fixture applies the reviewed policy to
actual TestLab submission admission through disposable SQLite
transactions and a coordinator reopen. Exhaustive finite byte and
reservation-count domains include permitted/rejected candidates;
all required inputs must appear exactly once. After each candidate,
an independently opened read-only database checks both tenants'
retained reservations and accounting, including no change after
rejection. Unexpected errors are inconclusive, not negative controls.
Exact implementation source/fixture closure is checked before and
after; observed results are compared with the declared specification.
This is evidence for the fixed admission policy and declared domains
only, not all product state spaces, arbitrary customer code or
universal language specification completeness. No live customer
data, production approval or deployment is involved.

## Dedicated provider sandbox operational integrity

A dedicated offline sandbox could previously be opened through the
ordinary API ledger constructor, which changes SQLite journal mode,
and its online usage/new-transaction paths could ignore an unrelated
older signed-row mismatch or forged account counters. The API now
refuses either the dedicated application identity, whole/partial
sandbox tables or reserved synthetic tenant credit records before
changing journal mode. New sandbox files receive a dedicated SQLite
application ID; legacy enrolled files remain readable under their
existing markers. A normal API ledger refuses synthetic provider
credit events.

Every sandbox audit, usage and transaction now verifies the complete
bounded, dual-signed journal and exact event bindings; rederives the
current entitlement and balance; rejects unrelated API jobs,
reservations, ownership, refunds and a removed credit mode; and
checks the complete state after writes before committing. Failed
checks preserve the preexisting database without accepting new
transactions. Existing simultaneous duplicate-delivery and rollback
controls remain intact.

A separate finite specification with two distinct synthetic authority
keys and actual pinned Z3 agreement checks the complete 16-state
combination of historical-link, counter, enforcement-marker and
ordinary-ownership corruption through four real SQLite operation
paths: audit, usage, new transaction and reopen. All 64 observations
match the admitted finite decision table. A deliberately weakened
predicate disagrees with real implementation witnesses and invalidates
the original approval signatures. This is scoped to the dedicated
disposable provider sandbox; no live settlement, customer data or
permission to activate payments follows. Complete authenticated
rollback of a sandbox to older valid bytes still requires a separately
retained current authority checkpoint.
