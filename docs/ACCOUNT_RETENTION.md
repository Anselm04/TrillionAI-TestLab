# Account data retention inventory

The protected operator CLI inventories retained TestLab data before a deletion decision. It operates on an inactive restoration, uses the registered tenant and Identity subject, and leaves the copies read-only. Shared tenant assets, held executions and prepaid records are identified for continued custody. Product data from other tenants, raw customer payloads, secrets and Identity provider credentials are excluded.

1. Restore the exact independently retained manifest into an inactive directory using [protected recovery](PROTECTED_BACKUPS.md).
2. Create a private operator configuration with `tenantId`, `subjectId`, `workspaceRoot` and `stores`. Use absolute paths to the restored API, submission and HCIE databases. The API database is required. Use `api`, `submissions` and `hcie` in the stores object. The CLI marks omitted submission and HCIE stores explicitly. Include `mobile` whenever the API database has mobile ownership records.
3. Run `node scripts/testlab-retention.mjs /absolute/private/retention.json`. Retain the inventory and backup manifest receipt in the approved recovery location.

The result reports execution counts linked to the named subject, shared tenant report and execution counts, credit event totals, submission state and accounted HCIE storage. It binds each query to the SHA-256 digest of the input database. The CLI refuses live SQLite sidecars, unsafe data paths and incomplete database reads.

The inventory does not issue a deletion authorization. Physical object manifests, external services, backup retention periods and provider-owned account data require further lifecycle engineering and independent custody evidence.

The companion binding command, `node scripts/testlab-deletion-binding.mjs CONFIG`, associates the inventory digest with a pending request. Its private configuration uses the same fields and adds `requestDatabase`, the absolute path to the existing request database. This database must be owner-private and outside submitted sources. Use separate restored inventory stores because the binding command writes to the request database.

Supply the pending request's ID as the second argument when reviewing a specific request. If that request was withdrawn and replaced, the command rejects the binding. The request is checked again when the inventory is recorded.

## Attach a reviewed inventory

The collector and reviewer each run the retention command on their own protected copy of the same inactive stores. In each private configuration, add an `attestation` object with `role` (`collector` or `reviewer`), the exact pending `requestId` and that role's enrolled Ed25519 `privateKeyPem`. The command signs the request identity, tenant, subject and exact inventory digest. Retain each receipt in the protected review location with its enrolled public key.

To attach the receipts, add a `review` object to the binding command's private configuration with the two complete receipts (`collector` and `reviewer`) and the separately enrolled `collectorPublicKeyPem` and `reviewerPublicKeyPem`. The binding command rescans its inactive stores, verifies both role signatures and checks that the same request is still pending before atomically recording the review digest. An exact retry returns the same record. Replaced requests, changed inventories, exchanged roles, and duplicate signing keys are rejected.

The review preserves the inventory's explicit omissions. Its record binds reviewed retention evidence to a pending request. Physical custody, legal disposition and erasure execution remain separate.

## Interpreting incomplete custody records

The inventory reports a tenant's execution ownership links that lack either a
job or a submitting authority as `unattributedExecutions`. Unknown execution
states remain open for review. A null `openSubjectExecutions` or
`unattributedExecutions` in a deletion binding means the restored schema
cannot establish that count. Unknown submission states are grouped under
`UNKNOWN` so arbitrary stored text is never exported as a state. HCIE
`accountedStorageBytes` is null when any included run lacks an accounting
record. Inspect `unaccountedRuns` before relying on a total.

When credit tables are available, the inventory invokes the existing
inactive credit reconciliation against the same database digest. A changed
digest aborts collection. The signed inventory and binding summary preserve
the check status, held milliseconds as a decimal string, unresolved hold
count and issue codes. Missing accounts, unavailable ledgers, budget limits
and mismatched counters require separate investigation. These checks do
not reconcile external provider records or authorize settlement.

The additional custody fields change the inventory digest. Preserve earlier
receipts as historical evidence. Collector and reviewer must inspect the
same restoration with the same inventory version. An existing request
bound to a different digest cannot be overwritten or silently upgraded.

## Managed mobile custody

Quiesce API admissions and mobile work before collecting the two databases.
Use the same protected restoration point for both files. Set `stores.mobile`
to the absolute private path of the restored managed queue. Supply the same
stores to the collector, reviewer and pending-request binding commands.
Keep the coordinator and its supervisor lock outside the restoration.
Never remove live SQLite sidecars or locks to make a collection pass.

The inventory compares every mobile job ID and tenant between the API and
queue, checks the recorded admission binding and requires one matching
dispatch record per job. An omitted queue with mobile ownership anywhere in
the API, operator mode, missing or conflicting records, unknown states,
inconsistent dispatch fields and expired active admissions or heartbeats
stop collection. Reconcile stale work in the protected operating environment
before taking another quiesced restoration. A queue with no API ownership
must also be empty. The earlier inventory format remains unchanged when
there are no mobile links and the queue is omitted.

Mobile inventories and their signer receipts identify the tenant and subject
together through `scope.subjectScopeSha256`. They omit raw account, job,
device, session and project identifiers. Each receipt covers the inventory
digest, including both database digests. Treat it as protected evidence.

`stores.mobile.subjectJobs` counts the subject's stored states.
`subjectCustodyHolds` counts every job except a cancellation recorded before
dispatch. Blocked, cancellation-requested and reviewed work stays on hold.
These counts concern retention only. They do not change credit reservations
or rack leases. A stored `REVIEWED` state has no independent receipt
verification in this inventory. Verify device cleanup, signatures and
artifact custody separately. The binding summary preserves the counts,
tenant custody and verification limit. Deletion and erasure remain disabled.

## Bind the inventory to one independently retained backup

For a new retention collection, an operator can additionally supply the
same private `backupBinding` object in the inventory, both signer
configurations, and the deletion-binding command:

```json
{
  "backupPath": "/private/encrypted-backups/BACKUP_UUID",
  "expectedManifestSha256": "SHA256_FROM_INDEPENDENT_OWNER_RECEIPT",
  "encryptionKeyHex": "64_LOWERCASE_HEX_DIGITS_FROM_ENROLLED_BACKUP_KEY",
  "signerPublicKeyPem": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n",
  "storeNames": {
    "api": "state/api.sqlite",
    "submissions": "state/submissions.sqlite",
    "hcie": "state/hcie.sqlite"
  }
}
```

The configuration must remain owner-private, mode 0600, outside submitted
sources, under the same custody as backup decryption keys. Never put the
key in a repository, command-line argument, receipt or logs. Use the exact
logical member names from the approved backup configuration. Every inventoried
store must appear once in the mapping, and no omitted store may appear in
it. Include `mobile` when the queue is included.

The collection authenticates the pinned signed manifest, decrypts and
authenticates its index under the enrolled key, validates index bounds and
compares the SHA-256 digest actually inventoried from every restored SQLite
store with the corresponding authenticated index entry. A changed store,
wrong key, substituted valid backup or mismatched mapping aborts collection.
The resulting inventory and both review signatures bind the manifest pin,
signer fingerprint, backup ID, mapping digest and matched store names. The
binding summary preserves those fields without exposing logical filenames
or private keys. A review without the backup pin cannot be replayed as a
backup-bound review or vice versa. Earlier unbound receipts remain
historical evidence and are not silently promoted.

`AUTHENTICATED_BACKUP_INDEX_MATCH` proves that the inspected database bytes
match the selected members of that one authenticated backup. It does not verify
current ciphertext availability or physical custody, the completeness of
operator-selected sources, cross-database transactional consistency, retention
periods or erasure obligations. Omitted stores remain explicit. The normal
protected restore process must still verify ciphertext and contents; actual
physical custody and deletion authorization remain separate and disabled.

## Cross-store retention and HCIE reservation accounting

All included inactive SQLite members must be distinct protected files.
Their device/inode, size, times, permissions, link count and owner are
checked across the entire collection and optional backup verification,
not just during each individual query. The same multi-schema file
cannot stand in for two separately selected members. A changed set or
live sidecar aborts the collection; it does not authorize recovery.

The HCIE inventory now retains read-only reservation reconciliation.
It checks the exact persisted budget policy, run bindings, storage
reservations and orphan rows, plus tenant and global quota totals.
This detects hidden corruption even where the subject's own storage
count remains unchanged. A missing or incomplete modern ledger is
reported as a mismatch; unavailable legacy accounting remains
explicit. The review-bound summary retains only issue codes, scope
and status, not raw foreign tenant or reservation identities.
Live HCIE admission uses the same checks and refuses coherent
over-budget rows or a changed enrolled policy without freeing custody.
A matched offline inventory describes the observed stored policy only;
independent current authority and physical custody remain separate.
Both retention signers bind the exact result, and a changed restoration
cannot reuse those signatures. Deletion and erasure remain unauthorized.

## Submission reservation integrity

The submission admission transaction now writes a second durable
reservation custody tuple containing tenant, original revision,
file/byte count, creation time, state and staging identity. Reserve,
complete and uncertain transitions update both copies atomically.
Admission and executable source selection refuse an unconfirmed
reservation, orphan, torn tuple, invalid state, changed enrolled
policy or tenant/global budget mismatch. The staged result must
also carry the exact tenant/revision submission key. A mismatched
or incomplete ledger does not release held bytes or file counts.

The inactive retention inventory independently checks the same
custody projection and records only non-authorizing issue codes and
scope. Fully stripped modern reservation tables cannot masquerade
as unavailable legacy data; this distinction also applies to HCIE.
A legacy reservation without its original custody is not recreated
from mutable counters. It remains held and requires independently
verified migration or restoration prior to new admission. No
deployment, automatic data migration or erasure is authorized.

The signed finite Z3 specification includes nine fixed SQLite
states: intact custody, one-sided counter drift, missing reservation
or custody, state mismatch, coherent over-budget values, changed
policy and fully removed policy/custody entries. The actual
reopened admission accepts only the intact case; all eight refusals
preserve the observed pre-state. The existing byte/count finite
admission models are rerun. Coherently replacing both copies with
an older valid snapshot requires an external current authority;
local paired records alone do not establish rollback protection.

## Independently retained current reservation checkpoint

The operator can now observe the logical current HCIE and submission
reservation ledgers from protected inactive copies. The read-only
checkpoint hashes the exact stored accounting policy and sorted
reservation rows, including current states, source revisions, counts
and custody bindings; no raw reservation identifiers or paths enter
the resulting checkpoint. Both enrolled Ed25519 roles must reproduce
the same valid ledger projection and sign it independently. The
checkpoint carries a deployment-specific scope and positive monotonic
generation. Retain the latest checkpoint digest and generation
outside the restored stores, under the enrolled independent authority.

Use the protected operator command
`node scripts/testlab-reservation-checkpoint.mjs CONFIG` to observe or
sign an inactive checkpoint. The configuration supplies `scopeId`,
`generation`, `workspaceRoot`, the selected `stores` mapping
(`submissions` and/or `hcie`), both public PEM keys, and optional
`attestation: {role, privateKeyPem}`. Keep each role key in its own
private file. An observation alone is explicitly not current authority.
Assemble the two matching receipts into the envelope
`{body, collectorSignature, reviewerSignature}`.

The retention and pending-deletion binding commands accept optional
`reservationAuthority` with the same scope, both public PEM keys,
the envelope, independently retained `expectedGeneration` and
`expectedCheckpointSha256`. The included logical reservation store
set must match the envelope exactly. A healthy but older authentic
restoration, coherent within-budget row drift, altered signature,
wrong scope, omitted store or mismatched latest pin is refused.
Physical SQLite layout differences do not invalidate equivalent
logical custody; the authenticated backup binding is still required
when exact backup bytes are part of the intended review. The signed
inventory and binding summary carry only the current checkpoint
digest, scope hash, generation, matched store names and
non-authorizing status. Neither releases reservation holds nor
authorizes deletion, erasure or deployment.

Actual focused restoration tests passed 23 checks including two
independent inactive copies, old authentic snapshot versus current
authority, coherent drift, vacuum-equivalent rows, wrong authority,
CLI signing and pending request dual-signature binding. The older
checkpoint still matches its own older restoration if deliberately
selected; the external independently retained current pin is
essential. No live authority enrollment or physical custody is
claimed.

## Bind a retention decision to current execution-credit custody

The inventory, both independent retention signers and the protected
deletion-binding command accept the same optional
`currentCreditEvidence` object documented in
[external current execution-credit restoration authority](CURRENT_EXECUTION_CREDIT_CHECKPOINT.md).
This contains only enrolled public keys, the separately retained expected
generation and checkpoint digest, and dual signed envelope; it contains
no signing private keys. If supplied, the same inactive API snapshot
must match the independently retained logical credit fingerprint and
pass the existing reconciliation. An authentic older restore, altered
current envelope, or missing credit ledger blocks collection, signing
and request binding. An existing historical inventory without the
optional authority retains its earlier digest and is not represented as
current. The reviewed binding includes the current checkpoint generation
and digest, but never grants deletion, activation, settlement or
deployment authority. The protected command rejects a wrong generation
without mutating the restored database or recording a new binding.

For the dedicated disposable sandbox, `sandboxReview` can additionally
contain the existing reviewed version-2 `providerEvidence` (public PEM
keys, signatures, and the exact snapshot-bound statement body) and the
independently retained `sandboxCheckpoint` envelope described in
[SANDBOX_PROVIDER_RESTORE.md](SANDBOX_PROVIDER_RESTORE.md).
A matched current provider statement, transaction journal and external
checkpoint are all required on the same inactive restore. Retention and
pending-request binding preserve only canonical digests and the aggregate
review result. An authentic older copy with a superseded external anchor,
or mismatched snapshot statement, is refused before a binding is recorded.
The synthetic provider path has no live payment, entitlement, or erasure
authority.

## Match actual staged submission files to inactive reservation custody

For a bounded inactive intake restoration, the inventory, both independent
retention signers and deletion-binding command accept the optional private
`submissionCustodyRoot`, the existing staged-intake root. The protected
submission database is mandatory and its paired reservation accounting must
match. The root must be canonical, private and separate from submitted worker
sources. Use quiesced operator-owned copies with no concurrent writers.

The review opens only the identified tenant's known staged directories.
It validates each original manifest against the stored revision, tenant,
file count, byte total and staged identifier. Every enumerated file is
checked read-only for exact size, digest, private ownership and a single
link; extra files and directories, missing paths, metadata substitutions
and symlinks fail closed. Reserved and uncertain admissions remain held,
not treated as staged. The bounded review covers at most 1,000 selected
reservations, 20,000 staged files, 512 MiB of staged bytes and 1 MiB per
manifest; exceeding a limit blocks confirmation rather than truncating it.

The signed inventory and request binding preserve only an aggregate scoped
digest, counts, byte total and non-authorizing disposition. Independently
restored copies with the same bytes and reservation ledger match; other
tenants' payloads are not inspected. This does not verify unknown/unowned
intake directories, HCIE physical objects, external backup authority,
production hosts or erasure. No files or reservations are released.

### Restored execution custody integrity

Before reporting subject execution counts, the offline inventory now
reconciles job identity independently through tenant ownership,
execution reservation and credit links. The resulting tenant-known
identities must each have an unambiguous job, owner, authorization and
reservation; a reservation cannot bind multiple jobs. A missing or
foreign link, duplicate grant, invalid state, or unscopable restored
job/authority leaves the subject count unknown. Scope-ambiguous global
rows are reported only as an existence flag, without foreign identifiers
or counts. More than 20,000 tenant-known identities blocks the inventory
rather than truncating it. The signed backup/restoration workflow and
credit reconciliation still apply; no deletion or settlement is authorized.
The synthetic corrupted SQLite restore cases and finite implementation-linked
Z3/TLC witnesses cover the matched, missing, foreign, duplicate and unknown
identities, with mutations that hide missing custody or authorize deletion
rejected by the independent model.
