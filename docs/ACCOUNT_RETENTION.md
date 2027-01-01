# Account data retention inventory

The protected operator CLI inventories retained TestLab data before a deletion decision. It operates on an inactive restoration, uses the registered tenant and Identity subject, and leaves the copies read-only. Shared tenant assets, held executions and prepaid records are identified for continued custody. Product data from other tenants, raw customer payloads, secrets and Identity provider credentials are excluded.

1. Restore the exact independently retained manifest into an inactive directory using [protected recovery](PROTECTED_BACKUPS.md).
2. Create a private operator configuration with `tenantId`, `subjectId`, `workspaceRoot` and `stores`. Use absolute paths to the restored API, submission and HCIE databases. The API database is required. Use `api`, `submissions` and `hcie` in the stores object. The CLI marks omitted stores explicitly.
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
