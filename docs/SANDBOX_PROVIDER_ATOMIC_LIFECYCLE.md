# Disposable reviewed provider transaction lifecycle

This engineering path closes the local transaction-pairing gap in the
existing provider-neutral normalized statement. It is not a Stripe
integration, payment processor, live entitlement grant or production
activation.

A dedicated, private, newly created sandbox database uses the same
`ApiResources` schema and `ExecutionCredits` ledger as the API. It accepts
only explicit synthetic `sandbox:` instance, provider and tenant
identities, a pinned distinct collector/reviewer Ed25519 key pair, and
`DISPOSABLE_SANDBOX` signed receipts. The sandbox cannot be opened on an
ordinary existing API database or re-enrolled with a different authority.

Each normalized signed transaction has a unique transaction ID and an
opaque synthetic receipt hash. Renewals bind one entitlement and one
credit event; plan changes and topups bind their respective single event.
The actual ledger changes, transaction record, and per-event transaction
bindings are committed in one SQLite rollback transaction. Exact retries
are idempotent, conflicting receipts or reused event IDs are rejected,
and any second-half failure rolls back all changes, including a preceding
entitlement update. No customer payment or live entitlement is touched.

On the same inactive snapshot used by the existing V2 signed normalized
statement, the reconciliation helper additionally checks the enrolled
sandbox authority and each persisted transaction signature, identity,
exact event binding and full transaction inventory. A changed transaction
ID can still satisfy legacy credit/entitlement value comparison, but cannot
pass the sandbox transaction-pairing gate. Ordinary or legacy ledgers retain
the original reviewed-not-ledger-bound limitation. Internal usage refunds
are not cash refunds.

Focused qualification exercises actual SQLite paired renewal, plan and
topup events; exact replay; conflict and reused IDs; failed second-half
rollback with restart; concurrent duplicate delivery in two separate
processes; wrong scope and signer; ordinary database refusal; tampered
historical rows and mismatched transaction ID despite matching event
values. The result is a disposable local qualification only, not raw
provider settlement, live customer payment or production custody.

Qualification: 17 focused lifecycle/reconciliation tests and 1,472 integrated
actual-toolchain tests passed, 78 gated, zero failures (1,550).
