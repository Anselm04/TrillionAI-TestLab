# Customer-safe cancellation confirmation after offline rack review

A canceled running mobile job deliberately entered `CANCEL_REQUESTED` and
lost its completion token. Prior to this workflow it could remain
uncertain even after the operator and independent reviewer signed an exact
offline rack maintenance receipt. There is now a separate protected,
replayable confirmation step. It never converts cancellation into
`REVIEWED`, approves a test result, grants a payment, or authorizes data
erasure or deployment.

## Offline phases

1. Use the existing [offline rack maintenance](OFFLINE_RACK_MAINTENANCE.md)
   challenge and operator/reviewer signatures. The existing `RECOVER` action
   remains read-only for the queue; it consumes the signed receipt and
   advances the rack fence atomically. The canceled customer job remains
   `CANCEL_REQUESTED`. Do not repeat device commands or invent a test
   result.
2. After recovery, use a protected operator config with
   `action: "CONFIRM_CANCELLATION"`, the same private canonical
   `rackDatabase`, `jobsDatabase`, `workspaceRoot`, the original
   `deviceId`, pinned distinct `operatorPublicKeyPem` and
   `reviewerPublicKeyPem`, plus the canceled `jobId` and consumed
   `challengeId`. Do not supply replacement evidence. Run
   `node scripts/testlab-rack-maintenance.mjs CONFIG`.
3. The CLI acquires the existing stopped-queue supervisor lock, re-verifies
   the stored Ed25519 signatures against the pinned keys, checks the exact
   original store identity, challenge scope, prior queue binding, observed
   time, persisted successful recovery and advanced rack fence. It accepts
   historical evidence only because the receipt was consumed within its
   original challenge lifetime; the later confirmation itself may occur
   after that lifetime. A newer rack fence is valid only as evidence that
   the previous fence is no longer active. The confirmation never changes
   that newer lease or any rack row.
4. In one queue SQLite transaction, persist the exact cancellation audit
   record with unique job and challenge IDs, and move only the still-fenced
   cancellation from `CANCEL_REQUESTED` to `CANCELLED_CONFIRMED`. If that
   transaction fails, neither write persists. A retry with the same verified
   receipt returns the previous recorded outcome; a different or changed
   receipt cannot overwrite it. A failed `RECOVER`, invalid signature,
   missing, rolled-back or changed fence, substituted job, other current
   state, or active coordinator refuses confirmation.

A normal mobile API read repeats the exact stored job, dispatch,
definition, managed ownership binding and cancellation-record digest check.
The operator workflow already checked the raw rack signatures; this
protected queue projection does not independently re-verify those signatures
on every read. Missing or inconsistent cancellation projection becomes
BLOCKED, never a reviewed test. Managed authorization remains tenant,
subject and project scoped. The API exposes only the fixed safe outcome,
not a device, rack, maintenance challenge or signature. Flutter distinguishes
the confirmed cancellation from both cancellation intent and canceled
before dispatch, and refuses a later purported successful test. The work
remains in tenant custody, including after confirmation; inactive retention
inventory requires the corresponding review binding and does not authorize
erasure. Older snapshots without confirmed cancellations remain readable.

This step is available only to a cancellation covered by actual signed
offline rack maintenance. It is not a general way to resolve every canceled
job (for example a canceled queue allocation without any maintenance
receipt, or standalone device leases). Physical observation, hardware
cleanup, operation key custody, cross-host acceptance and genuine customer
deployment remain outside this offline engineering evidence.
