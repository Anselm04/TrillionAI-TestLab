# Engineering execution checkpoint

Status date: 2026-12-08. This file records what was actually run and where it lives. It is not acceptance of external custody or production recovery.

## Repository

- Repository: `Anselm04/TrillionAI-TestLab`
- Latest `main` before this change: `e42f32a6d7da2adde930b1bcf8e746511b593d93`
- Branch: `engineering/interrupted-recovery-linkage`
- Previous branch tip: `755029f2577ada6222ff258449f6be10eb9cbeb9`
- Engineering commit: `56874701a13ce4764f4e14f4f10e749395b544b7`
- Pull request: https://github.com/Anselm04/TrillionAI-TestLab/pull/143
- Merge: not confirmed yet. Do not treat this file as proof of a main merge.

## Completed in this unit

Interrupted recovery qualification now requires:

- A configured Ed25519 retention registry with key id, active/revoked status, and validity window.
- Rejection of unknown, revoked, expired, malformed, algorithm-substituted, ledger-signed, and self-carried policies.
- A simulated checkpoint-custody provider. The receipt must have been issued by that provider. A bare signature is not custody. Older receipts for the same tenant and run are stale or rolled back.
- Descriptor-bound SQLite reads, canonical paths, symlink refusal, in-process duplicate and concurrency refusal, and no activation, settlement, release, or deletion.

## Not completed

- No independently hosted custody service.
- No hardware or offline trust root. The registry lives in the calling process.
- Duplicate and concurrency guards reset when the process restarts.
- Account lifecycle PRs #139 and #142, and formal-report PR #141, are still open and not on `main`.
- LANG-01–LANG-50 are not started.

## Tests executed

Focused:

```
node --test backend/test/interrupted-recovery.test.js backend/test/interrupted-recovery-security.test.js
```

Result: 6 passed, 0 failed.

Broader:

```
cd backend && npm test
```

Result: 416 passed, 2 failed, 5 skipped. The two failures are `Insufficient backup/restore storage` in `backend/test/protected-backup.test.js` and `backend/test/node-execution-review.test.js`. This sandbox's `/dev/shm` is 64MB. The default SQLite snapshot budget is 128MB. `backend/src/protected-backup.js` was not modified. The last `testlab-ci` run on `main` (`47813261365`) succeeded.

Not executed: Flutter tests, Docker end-to-end, Testkube, and a second full-suite run after the storage failures.

## Security findings

- The previous check only compared retention and ledger key ids and reopened SQLite by path. Both are replaced.
- Simulated custody must not be described as external retention.
- A caller who can choose the registry and custody instances is the operator composition root. A public key on the policy is ignored and, if present, rejected.

## Files in this unit

- `backend/src/interrupted-recovery.js`
- `backend/test/interrupted-recovery.test.js`
- `backend/test/interrupted-recovery-security.test.js`
- `docs/ENGINEERING_COMPLETION_REGISTER.md`
- `docs/PROTECTED_BACKUPS.md`
- `docs/ENGINEERING_EXECUTION_CHECKPOINT.md`

## Next engineering task

After this unit is on `main`, rebase and qualify:

1. `engineering/account-retention-inventory` (#139)
2. `engineering/account-deletion-intake` (#142)
3. `engineering/formal-result-inspection` (#141)

Then implement uncertain cancellation during partial cleanup without releasing a hold that may have been consumed.

## Resume commands

```
git fetch origin
git checkout engineering/interrupted-recovery-linkage
node --test backend/test/interrupted-recovery.test.js backend/test/interrupted-recovery-security.test.js
```


## Checkpoint — 2026-12-10 integrated qualification recovery

Status date: 2026-12-10. This section is the continuation record. Earlier sections in this file remain historical and are not current main.

- Repository: `Anselm04/TrillionAI-TestLab`
- Last main commit before the comprehension-coverage change: `fe509ca39f6e623f325132400f081722f63618fd`
- Merged onto main in this recovery, in order: #169, #166, #167, #168, #147, #148, #170, #154, #141, #163
- Abbreviated commit `3406f96` is not present in the fetched repository history and was not reconstructed
- Open and not merged: #165 (conflicts with the #163 register edit), #151 (conflicts), #153 (draft source inventory)
- Combined main CI and VM runs for the merge burst were cancelled by workflow concurrency. Those cancelled runs are not qualification evidence. The pull request opened from this checkpoint is the verification for the Python comprehension declaration.
- Python grammar parsing is `FIXTURE_QUALIFIED` only for the recorded CPython 3.12.8 guest (`isolated-python-ast-execution`, run `48524887727`, revision `bbb2688f0fc462fadd0eea339bdd3d3fa62e4301`). Customer runs stay `NOT_EXECUTED`. Semantic analysis stays `NOT_IMPLEMENTED`. Unsupported languages stay `UNSUPPORTED`.
- Production readiness: not established. AppForge qualification: not executed (19 requirements remain `NOT_EXECUTED`).

## Next engineering task

1. Wait until this pull request's GitHub checks succeed, then merge it. Do not merge while checks are pending or cancelled.
2. Rebase #165 onto that main and keep both TI-06 and TI-07 in the register. Merge only after its checks succeed.
3. Reconcile #151 against the current production registers. Leave #153 draft until the inventory is regenerated from the merged tree.
4. Continue LANG comprehension one adapter at a time. Do not report an unsupported language as tested.
