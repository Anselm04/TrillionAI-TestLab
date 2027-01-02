# External current execution-credit restoration authority

A locally consistent credit ledger can still be an authentic old restore.
The ordinary inactive reconciliation now supports a separately retained
current credit checkpoint. It fingerprints one tenant's account, ordered
credit events, credit requests, related executions, ownership, reservations
and protected job bindings, plus presence and schema shape of the relevant
tables and mode marker. The bounded logical projection is independent of
file timestamps and does not disclose another tenant's unrelated events.

The collector and reviewer independently inspect the protected inactive
database and sign the same tenant-hashed logical digest and positive
checkpoint generation using distinct Ed25519 keys. Inconsistent ledgers
cannot be signed through the capture workflow. The protected operator
script `scripts/testlab-current-credit-checkpoint.mjs` reads a role-owned
configuration and private key file. It never includes private keys in
its returned receipt. The independently retained expected generation and
checkpoint SHA-256, public keys and dual signed envelope can be supplied
as `currentCreditEvidence` to `scripts/testlab-credit-reconciliation.mjs`.
The exact current evidence is checked against the same inactive snapshot
used for reconciliation. A mismatch cannot produce a matched provider
statement against the ambiguous state.

Actual synthetic SQLite controls compare unchanged current state, a
coherently changed credit event/counter, a valid rollback to a previous
generation, cross-tenant scope, swapped keys, substituted signatures and
an unrelated other tenant's credit event. Private role key file permissions
are checked. Local matching without external authority does not establish
currency. Even a matched external checkpoint supplies no authorization
to activate, settle, release, deploy, or access live payment systems.

The existing prepared execution capture/restore workflow also accepts
the optional externally retained current credit envelope. Its scoped
credit check must match the same inactive API snapshot used for the
independent journal/API pair. The pair digest remains the historical
backup binding; it is not substituted for current credit authority.
A real encrypted prepared-pair restoration matches its historical
receipt without an authority, matches the original current envelope,
and refuses the newer external generation after a subsequent credit
event on the source. The restored bytes and held reservation remain
unchanged.
