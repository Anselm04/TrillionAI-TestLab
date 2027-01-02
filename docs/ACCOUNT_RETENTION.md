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
