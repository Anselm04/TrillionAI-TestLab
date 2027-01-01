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

Metered API submissions defer journal allocation until the API state
database holds its SQLite writer lock. The transaction rechecks the request
ID, validates entitlement and reserves provisional credits. It then checks
the coordinator queue, tenant storage and UTC attempt budgets before calling
the synchronous journal allocator. Concurrent retries return the previously
bound job without creating another journal entry. A policy refusal writes
no journal entry. If the journal write fails, the API transaction releases
its provisional hold and rolls back the attempt and storage reservation.

The journal and admission database remain separate. If a crash occurs after
the journal insert and before the API commit, an unowned journal row may
remain. Dispatch still requires committed ownership and a matching pending
admission. Preserve both stores during recovery. Existing internal callers
with an already assigned job ID can still bind it directly.

The admission regression tests exercise duplicate submissions, missing
entitlement, insufficient balance, spending and concurrency caps, a full
queue, storage and daily limits, and failed journal allocation. The finite
credit model checks each of its 48 transitions against both allocation paths
after reopening the database. This verifies the stated projection only.
