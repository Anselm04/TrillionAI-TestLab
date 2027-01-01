# Metered durable VM execution

TestLab can enforce prepaid execution credits for registered, independently reviewed VM jobs. Units are VM process milliseconds recorded by the worker and bound into the signed report. The API verifies the exact worker and reviewer bundle before settling. Worker staging, reviewer overhead and storage remain subject to separate engineering limits.

## Offline operation and policy

Use a disposable protected API database, managed Identity grants and the separated [durable VM runtime](DURABLE_VM_JOBS.md). Resolve all preexisting queued and unreconciled unmetered jobs before starting the API with `TESTLAB_EXECUTION_CREDITS=1`. The database records the mode so a restart with credits disabled fails closed. Grant `usage:read` to tenant users authorized to view the ledger and retain the existing project-scoped run grants.

Apply operator-owned fixture events with `node scripts/testlab-execution-credits.mjs DATABASE WORKSPACE_ROOT EVENT_FILE`, using absolute paths. The database directory and event file require private owner permissions. An event includes a globally unique `id`, an approved `tenant`, and a `kind`.

| Event | Fields and effects |
|---|---|
| `ENTITLEMENT` | `generation`, `expires` in Unix milliseconds, `spendLimit` and `simultaneous`. A higher generation replaces the entitlement. Expiry zero revokes it. The gross spending limit is cumulative for the ledger account. |
| `CREDIT` | `units` of prepaid capacity. Replaying an identical event has no effect. Reusing an event ID with different contents is rejected. |
| `REFUND` | `jobId` and `units` to return after a settled charge. The cumulative refund cannot exceed that verified charge. A refund returns prepaid balance without restoring the hard spending cap. |

`POST /execution-jobs` requires `project` and a stable `requestId` when metering is enabled. The same tenant, key, project and revision receive the same admitted job. Reusing a key for another project or revision is rejected. The reservation shares a SQLite transaction with ownership, storage admission and the queue record. Dispatch rechecks subscription, remaining budget and Identity access. Keep the same request ID after an uncertain response. Flutter reuses it for that project while the session remains open.

Each admitted job reserves up to 180,000 units before launch. A reviewed completion settles its measured units once and releases unused capacity. A confirmed pre-start cancellation or denied dispatch releases the hold. Missing, corrupt or outside-budget results enter reconciliation with their hold intact. Restart revalidates retained terminal evidence before settlement. An authorized customer can fetch their balance, reservations, spending and latest 50 execution entries at `GET /execution-usage`. When the response provides `nextBefore`, `GET /execution-usage/before/<jobId>` returns the next older page under the same permission. The cursor must belong to the authenticated tenant. Flutter shows each entry's reservation, verified charge, any refund and unresolved reconciliation status.

If a worker committed its signed report but the reply was lost, the coordinator retrieves the original receipt from the protected worker service without requesting a second execution. The controller validates the worker signature, obtains independent review, and settles the original reservation atomically. An absent receipt, uncertain termination or explicit running cancellation keeps the hold. The local recovery test restores the interrupted hold and signed worker receipt from an encrypted backup.

The coordinator rotates through outstanding reconciliations, attempting at most one per pump. An unavailable receipt keeps its hold while a later job with independently verified evidence can settle. Admission remains paused while any reconciliation is unresolved.

This milestone uses simulated operator events. Provider transaction reconciliation, incomplete-worker teardown evidence and operational retention and recovery qualification remain open. Commercial provisioning and live payments are disabled.

## Review restored ledger counters

Run `node scripts/testlab-credit-reconciliation.mjs CONFIG` with a private operator JSON file containing `database`, `workspaceRoot` and `tenantId`. Point the database to an inactive protected copy outside submitted source. The command reconstructs account counters from one tenant's recorded credit events and metered job states, and compares entitlements, refunds, holds and execution ownership. Its report binds to the snapshot digest, retains the unresolved hold count and returns decimal strings for exact totals. A mismatch, unavailable account or exceeded budget returns a nonzero exit. Use independently retained receipts to establish provider or worker authenticity. The counter comparison cannot grant credits, settle an execution or release a hold.

The optional `providerEvidence` object compares all recorded tenant credit events to a normalized provider statement. It contains `expectedProvider`, `collectorPublicKeyPem`, `reviewerPublicKeyPem`, `collectorSignature`, `reviewerSignature` and `body`. The body binds the provider, tenant, exact snapshot digest, separately retained source statement digest, and normalized event/transaction IDs and integer credit units. Both Ed25519 reviewers sign the domain-separated bytes returned by `providerCreditStatementPayload(body)`. Distinct enrolled keys are required. Normalization and signing involve operator-reviewed inputs. This path never calls a provider or applies events. A match is consistency evidence for the normalized statement and ledger copy, with raw provider authenticity remaining an external acceptance requirement.

## Review before submission

The Flutter dashboard loads GET /capabilities/reviewed and shows only
registered projects visible to the current principal. Selecting a project
displays its immutable revision, VM definition, CPU, memory, timeout and
maximum hold. Approval sends the catalog's approvalSha256 with the project
and, when metered, a session-stable request ID for uncertain retries.
The digest binds the offer to the same tenant and user. A stale offer is
rejected before creating a reservation. HTTP 409 requires refreshing the
catalog and checking prior submissions before retrying. The digest is a
precondition only. The API still checks permissions, entitlement, available
credits, capacity and admission limits. Existing programmatic callers without
the optional precondition retain their earlier submission contract.

## Admission order and recovery boundary

The protected API and execution journal are separate SQLite databases.
Metered submissions use a durable outbox to recover interrupted admission
under the existing exclusive coordinator lock.

1. The journal validates the registered profile and prepares a random job
   UUID in memory. Under the API writer lock, admission rechecks the
   request ID, entitlement, spending, concurrency, queue, storage and UTC
   attempt limits. A refusal creates no journal row. Concurrent retries
   return the original job ID.
2. The same API transaction commits ownership, authority, reservation,
   credit hold and a `PREPARED` job with an `api_execution_outbox` entry.
   A prepared job counts against all limits. It cannot dispatch or settle.
   The entry binds the exact profile and definition to the original
   revision, expiry, job, tenant, user, session and reservation details.
   The checksum detects inconsistent records. It relies on protected
   stores and does not authenticate an operator.
3. A second API writer transaction checks those bindings and creates the
   journal row under the reserved UUID, or reuses the same intact queued
   row. It removes the outbox entry and changes the admission to
   `PENDING` together. Dispatch separately checks the deadline, capacity,
   account and current Identity grants. Expiry or an authorized cancellation
   during preparation blocks the job and releases the unused hold. A
   journaled cancellation before execution survives a crash during that step.

Startup, the queue pump and a retry with the original request ID resume
prepared admissions. An interrupted journal insert can leave either zero
or one matching journal row. A synchronous first-insert failure with
confirmed absence allows reversal of the new hold, attempt and storage
reservation. Uncertain outcomes retain the committed intent. Changed
bindings, running or verified records and uncertain execution results
prevent prepared publication. Stop the coordinator and inspect the
protected stores if recovery reports a mismatch. Preserve both stores
together. Restart recovery assumes neither database has been independently
rolled back or replaced.

Legacy unowned journal rows remain undispatched. A missing journal row
for an existing pending job still requires reconciliation. Existing
internal callers may continue to bind an assigned job ID or allocate
one through the synchronous callback. Those paths and unmetered submissions
do not use the metered outbox. Offline counter reconciliation reports
`preparedHolds` separately from unresolved execution holds and validates
the outbox bindings when present.

The admission regression tests exercise policy refusals, retries, process
exit on both sides of the journal insert and after publication, changed
bindings, cancellation and expired approvals. The finite credit model
compares each of its 48 transitions across direct, deferred and prepared
allocation after database reopen. It models reservation through publication
as one transition. The separate process-exit tests cover interruptions
within that transition.

## Online credit consistency

Preparation, admission, the dispatch check, balance display, release and
settlement compare the tenant's aggregate held units with all active HELD
and RECONCILIATION rows. Each active row must retain the full unused
180,000-unit reservation. Dispatch additionally binds the held row to the
selected job, tenant, project and revision. Release and settlement require
a matching API owner, reservation and credit tenant. A missing account or a
contradiction blocks financial mutation. Do not recreate a missing account
by replaying only its last entitlement. Preserve both protected databases
and reconcile against the original credit events and signed usage records.
The online check uses an index on open holds. It does not reconstruct the
history of settled charges, payments or refunds.

The Flutter dashboard checks clamped availability, charge and refund bounds,
page totals and repeated execution IDs. It discards replies after a change of
request provider. The cross-runtime fixture in
`frontend/test/support/reviewed-admission.mjs` issues a local controller
admission and cancellation using SQLite, then supplies the controller's
actual responses to Flutter assertions. It has no running execution worker
and no provider connection. Hosted VM tests separately exercise HTTP,
Identity and process isolation.
