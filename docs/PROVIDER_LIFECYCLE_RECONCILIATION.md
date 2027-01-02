# Reviewed provider lifecycle reconciliation (TL-VM-CREDITS)

The protected operator CLI and inactive snapshot checker accept two explicit
signed statement schemas. Version 1 checks normalized credit events only and
retains its original signature encoding. Version 2 checks **every valid
historical credit and entitlement event** for one tenant, including a
superseded entitlement generation that cannot be detected from the current
counter totals alone. Neither version settles a payment, changes an account,
grants credits, authorizes restoration, or contacts a provider.

Use a disposable provider-neutral normalized sandbox statement. A version 2
body has the same outer keys as version 1: `schemaVersion`, `provider`,
`tenantId`, `snapshotSha256`, `statementSha256`, and `entries`. It accepts
at most 512 transaction entries with these exact shapes:

- `TOPUP`: `kind`, `transactionId`, and `credit` (ledger `eventId` and
  positive VM-millisecond `units`).
- `PLAN_CHANGE`: `kind`, `transactionId`, and `entitlement` (ledger
  `eventId`, positive `generation`, `expires` epoch milliseconds,
  positive `spendLimit` in VM milliseconds, positive `simultaneous` at most
  100).
- `RENEWAL`: both the `credit` and `entitlement` fields above, with
  `kind` and `transactionId`.

The statement is a complete scoped inventory; missing or extra event IDs,
amount mismatches, and any generation, expiry, limit, or concurrency
mismatch fail comparison. Event IDs cannot be repeated across any entry or
across credit and entitlement halves; transaction IDs cannot be repeated.
The source ledger has no provider transaction-ID column, so the paired
renewal is **reviewed normalized evidence**, not an independently observed
atomic transaction. The report explicitly identifies this limitation.
Internal VM usage refunds are compared against their job reservations in the
existing local ledger reconciliation; they are not treated as cash refunds
or provider credits.

Both independent enrolled Ed25519 roles sign the exact canonical body using
`providerCreditStatementPayload`. Version 2 canonicalizes by transaction
ID and uses a distinct signature domain. The checker rejects a changed
provider, tenant, snapshot identity, body, or signature, and refuses the
same public key in both roles. The protected CLI uses the existing
`providerEvidence` field with collector and reviewer public PEM keys and
signatures. Provider statement hashes are reviewed assertions; raw provider
receipt collection, actual payer identity, exchange rates, real provider
settlement, and separately hosted reviewer custody remain outside this
qualification.

The test `backend/test/execution-credit-reconciliation.test.js` uses a real
SQLite ledger with duplicate renewal events, a later plan change, a topup,
an internal usage refund, held jobs, and a foreign tenant. It checks
historical generation drift, orphaned renewal halves, malformed or duplicate
identities, signature modification, protected CLI exit status, no ledger
mutation, and aggregate-only output. A changed historical entitlement can
pass the local counter check and the legacy credit-only statement but must
fail a version 2 comparison signed for that exact snapshot.
