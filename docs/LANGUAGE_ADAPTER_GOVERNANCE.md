# Signed local language adapter custody (LANG-43)

The trusted operator and independent reviewer enroll an explicit registered
language/profile with two distinct Ed25519 signatures, exact revision,
implementation, configuration, declared dependency digests, toolchain
identity and bounded static-analysis or isolated-trusted-fixture scope.
The manifest registry rejects unknown adapters, conflicting/ skipped/stale
generations, invalid signatures and arbitrary runtime scope.

A durable private SQLite transaction retains each signed generation and
revocation tombstone. Exact replays are idempotent; same-generation changes
fail closed. A revocation must match the previously enrolled artifact
scope and prevents reenrolling the same artifact on a later generation.
A genuinely different explicitly signed artifact may be enrolled at the
next generation. On read, verify the stored signatures and exact requested
manifest before reporting a match. Protected path/file identity and safe
rollback-only sidecars are required.

Local tests enroll all 47 actual registered parser identities, exercise
reopening, stale/conflicting generation, distinct-key/signature failure,
revoked artifact rollback, changed pins and persisted tampering, and
refuse unsafe symlinks. The returned result conveys manifest match only,
never execution, customer admission, deployment or evidence reuse.

This is custody of declared pin metadata, not complete dependency
attestation, external anti-rollback witness, physical worker isolation,
actual key custody or adapter authorization. Trusted orchestrator
integration remains required before any customer source execution.

```sh
cd backend
node --test test/language-adapter-governance.test.js
```
