# Independently reviewed offline rack quarantine maintenance

A managed rack device that lost a heartbeat, was cancelled, or failed cleanup
was deliberately left quarantined indefinitely. This operator-only workflow
provides a bounded path to clear one exact quarantined fence after separately
signed physical maintenance observations. It does **not** add a worker or
customer endpoint, execute device commands, qualify device hardware, certify
cleanup or authorize customer release.

## Preconditions

- Stop the mobile API/coordinator (the CLI acquires its existing SQLite
  supervisor lock). Stop any rack-only service, physical worker, outstanding
  device command and out-of-band hardware access. Preserve both databases.
- Resolve unresolved RUNNING queue records using the existing coordinator
  restart/blocking procedure, then stop the coordinator again. Do not replay a
  cancelled or blocked run. The maintenance command refuses a running job,
  changed/multiple/orphaned dispatch binding or contradictory job token.
  CANCEL_REQUESTED remains that state; the command does not create a worker
  review receipt or change a customer job result.
- Use the existing private, local, canonical rack and mobile-job databases
  outside the submitted source workspace. The command requires existing
  single-link owner-only files, distinct state/lock paths, and no inactive
  database sidecars. An unresolved hot journal or WAL must be handled by
  protected recovery, not by deleting it. Do not use network storage.
- Pin two distinct, independently controlled Ed25519 public keys in the
  protected operator configuration. The offline maintainers, not workers,
  must own the associated private keys.

## Challenge and recovery

Run `node scripts/testlab-rack-maintenance.mjs CONFIG` with an existing
owner-only JSON configuration. Supply the exact `rackDatabase`,
`jobsDatabase`, `workspaceRoot`, `deviceId`, `operatorPublicKeyPem`,
`reviewerPublicKeyPem` and `action` fields.

1. For `action: "ISSUE"`, optionally provide `ttlMs` (1,000–600,000).
   The persisted random challenge binds one exact device, host, platform,
   fence, previous rack job, scoped queue-binding digest, store identities,
   and enrolled key fingerprints. It excludes worker lease tokens. Preserve
   the challenge returned by the CLI.
2. Independently inspect and stop the actual device/worker and verify
   cleanup and the full required device reset using the operator-approved
   hardware procedures. Retain the observation artifacts and hash their
   exact evidence bundle. Neither a heartbeat, app uninstall receipt,
   lease expiry nor worker assertion alone is sufficient.
3. The operator and independent reviewer both sign the exact normalized
   proof bytes from `rackMaintenancePayload` in
   `backend/src/offline-rack-maintenance.js`. The proof is:

   ```json
   {
     "schemaVersion": 1,
     "challengeId": "<issued UUID>",
     "scopeSha256": "<issued challenge scope digest>",
     "observedAt": 1893456000000,
     "evidenceSha256": "<verified maintenance evidence package digest>",
     "hostStopped": true,
     "cleanupVerified": true,
     "deviceResetVerified": true
   }
   ```

   Use the actual UTC observation time in milliseconds, inside the challenge
   lifetime; the sample number is not a signing instruction. Both signatures
   are standard base64 Ed25519 signatures encoded over the same domain-separated
   payload. They cannot substitute for the physical procedure.
4. Use `action: "RECOVER"` and `evidence` containing exactly `proof`,
   `operatorSignature`, and `reviewerSignature`. The command repeats the
   offline ownership, queue, store identity and fence checks, verifies both
   signatures, consumes the challenge and moves the device to idle in one
   rack SQLite transaction. It increments the fence, erases the old token
   and job binding, and clears readiness. No next allocation can take place
   until a fresh authorized host inventory reports that device ready.
   It retains the complete signed proof in `rack_maintenance`; no proof or
   challenge is returned via the existing worker/customer transport.

The protected operator and reviewer configuration and databases are part of
the local trust boundary. A holder of both independent private keys or
arbitrary writes to the protected databases is not treated as an untrusted
tenant. This workflow does not provide hardware fencing against an
out-of-band running USB command or an anti-rollback guarantee if protected
stores are independently restored to old snapshots. The standalone
`DurableDeviceLeases` foundation remains unchanged and quarantined devices
using that separate lease database still require its own maintenance
integration.

The real SQLite and CLI tests exercise active coordinator exclusion,
corrupted/missing bindings, cancelled and blocked jobs, stale or expired
proofs, distinct signer identities, cross-process challenge replay, exact
fence advancement, and a fresh host inventory before reallocation. They use
synthetic device IDs and ephemeral signing keys. Physical cleanup,
real hardware identity, separate operator/reviewer custody, and production
host acceptance remain separate.
