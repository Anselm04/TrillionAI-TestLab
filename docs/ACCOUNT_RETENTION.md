# Account data retention inventory

The protected operator CLI inventories retained TestLab data before a deletion decision. It operates on an inactive restoration, uses the registered tenant and Identity subject, and leaves the copies read-only. Shared tenant assets, held executions and prepaid records are identified for continued custody. Product data from other tenants, raw customer payloads, secrets and Identity provider credentials are excluded.

1. Restore the exact independently retained manifest into an inactive directory using [protected recovery](PROTECTED_BACKUPS.md).
2. Create a private operator configuration with `tenantId`, `subjectId`, `workspaceRoot` and `stores`. Use absolute paths to the restored API, submission and HCIE databases. The API database is required. Use `api`, `submissions` and `hcie` in the stores object. The CLI marks omitted stores explicitly.
3. Run `node scripts/testlab-retention.mjs /absolute/private/retention.json`. Retain the inventory and backup manifest receipt in the approved recovery location.

The result reports execution counts linked to the named subject, shared tenant report and execution counts, credit event totals, submission state and accounted HCIE storage. It binds each query to the SHA-256 digest of the input database. The CLI refuses live SQLite sidecars, unsafe data paths and incomplete database reads.

The inventory does not issue a deletion authorization. Physical object manifests, external services, backup retention periods and provider-owned account data require further lifecycle engineering and independent custody evidence.

The companion binding command, `node scripts/testlab-deletion-binding.mjs CONFIG`, associates the inventory digest with a pending request. Its private configuration uses the same fields and adds `requestDatabase`, the absolute path to the existing request database. This database must be owner-private and outside submitted sources. Use separate restored inventory stores because the binding command writes to the request database.

Supply the pending request's ID as the second argument when reviewing a specific request. If that request was withdrawn and replaced, the command rejects the binding. The request is checked again when the inventory is recorded.
