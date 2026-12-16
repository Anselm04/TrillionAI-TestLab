# Engineering execution checkpoint

## 2026-12-16 resume — reviewed corrections and sandbox commerce

- Authoritative main before this batch: `59db20bebd6fb872c3dd363b08b39aee6ab69853` (owner in-house release assurance policy only).
- Open pull requests [#270](https://github.com/Anselm04/TrillionAI-TestLab/pull/270), [#271](https://github.com/Anselm04/TrillionAI-TestLab/pull/271), [#272](https://github.com/Anselm04/TrillionAI-TestLab/pull/272) and [#273](https://github.com/Anselm04/TrillionAI-TestLab/pull/273) are superseded on that main. Provider credit comparison, one evidence snapshot, strict lifecycle timestamps and tenant-bound admission are already in source. Do not merge those branches.
- [#286](https://github.com/Anselm04/TrillionAI-TestLab/pull/286) and [#287](https://github.com/Anselm04/TrillionAI-TestLab/pull/287) were still open and not on main. Their unique commits are rebased here: cross-revision HTTP retest, formal-checklist wording, and physical Go type-diagnostic locations. Close those pulls after this branch merges. Do not merge them independently; both were behind main.
- Local Node 22.24.0 passed `backend/test/http-contract-profile.test.js` (11) and `backend/test/commercial-sandbox-journey.test.js` (3). Go 1.27.5 `go test` in `backend/tools/go-syntax` passed, and `node backend/test/go-parser-imports-e2e.mjs` passed against that built worker. The official Go tarball SHA-256 used locally was `174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91`.
- The new commercial profile is a loopback sandbox journey only. It does not qualify AppForge, live payments, or production.
- Generation 1.0 remains open. Continue with submitted-product adapters for the still-unmapped AF-007–AF-017 and AF-019 behaviors, broader language semantics, and implementation-linked whole-system composition. Keep independent qualification and live-host acceptance in the deferred register. The security repository name is TrillionOS-Security.

## Continued source engineering

- Baseline `b072afa9be2497a7258e7b66e9c67b62d6ec0c8e` passed [main CI](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/49511284987) and [main VM qualification](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/49511284878).
- [PR #280](https://github.com/Anselm04/TrillionAI-TestLab/pull/280) merged at `4d6b7750e176f49a86b5885ad5c71b544455eda4` after [CI](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/49514913859) and [VM qualification](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/49514913828) passed. It adds cycle-bound requirements resume and removes the independent qualification dependency from source freeze while preserving release safeguards.
- [PR #281](https://github.com/Anselm04/TrillionAI-TestLab/pull/281) merged at `e59a2156f39b291c8156dbd8fc36fadb4d4995e8` after [CI](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/49515261872) and [VM qualification](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/49515261797) passed. It checks order and multiplicity in read-only synthetic event projections.
- [PR #282](https://github.com/Anselm04/TrillionAI-TestLab/pull/282) merged at `6e0269b42786b2e1ef86f84259b3bf2a46178aa9` after [CI](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/49515716799) and [VM qualification](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/49515716638) passed. It connects the finite model to real SQLite transitions and checks both negative controls with Z3.
- [PR #283](https://github.com/Anselm04/TrillionAI-TestLab/pull/283) shares the submitted TypeScript resolver and fixes false per-file verdicts under diagnostic truncation. All 77 focused TypeScript tests passed on Node 22.24.0. GitHub and merge evidence are linked from the PR.
- Generation 1.0 remains open. The original adapter and orchestration inventory, broader language support, further implementation-linked verification and whole-system composition still require source work. Independent qualification and production validation have separate status.

## 2026-12-15 resume checkpoint

- Baseline main `7fb5fddb4a55db0badc86e9bb552db5c50c9a596` passed [push CI 49268178194](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/49268178194).
- The December 8 instructions below are historical. Main already contains the interrupted-recovery link, deletion intake, formal result inspection, and the regression for uncertain cancellation during partial cleanup. The newer completion register records the local retained custody export and provider account lifecycle admission.
- [PR #274](https://github.com/Anselm04/TrillionAI-TestLab/pull/274) carries the pending engineering from #270–#273 onto the baseline, including corrections for five direct fixture callers of tenant-bound admission. All 704 executed backend tests passed on Node 22.24.0 at `de24df8f326ec1153f3da5b5133eb50ca1b2c3b5`. A further 20 tests were skipped locally. See [PR CI](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/49506335326) and [VM qualification](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/49506336071) for GitHub results.
- The next committed batch adds exact scalar checks and wires reviewed HTTP observations through the existing requirements coordinator. Loopback fixtures cover verified pass, verified failure and reviewer disagreement. Continue the original adapter and orchestration work against the remaining approved environments, then the open LANG, FV, TI and applicable SSA/AF-SA requirements. The original-scope inventory still needs completion.
- Keep independent qualification and live host, custody, provider and production validation in the deferred acceptance register. Retain the tester-only boundary for defect reporting and retest. The security authority repository is TrillionOS-Security. Generation 1.0 remains open.

### Integrated original-scope work

- PR #274 merged at `ea19cc8fd23cee61c8fdc0b96d672ca8dc83b03c` after both pull-request workflows succeeded. See [main CI](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/49507310767) and [main VM qualification](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/49507311054) for the merged SHA.
- [PR #275](https://github.com/Anselm04/TrillionAI-TestLab/pull/275) merged at `c172397a3af33620029334ed3773f7678da3fd28`. Its scalar HTTP contract and traceability batch passed [PR CI](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/49507255035) and [PR VM qualification](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/49507254998).
- [PR #276](https://github.com/Anselm04/TrillionAI-TestLab/pull/276) merged at `9b49949e81053e86cc678b26f3d5bf3118f9b7c1` after [PR CI](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/49507746052) and [PR VM qualification](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/49507746081) passed. Unmetered execution admission creates the storage reservation and publishes ownership in one API-state transaction. The local suite passed 708 tests with 20 skips at `ce96e9672a79a9af0e34e77ad691caa9971736a1`.
- [PR #277](https://github.com/Anselm04/TrillionAI-TestLab/pull/277) merged at `a34c54d65352ab116f98baed6fd8df1e840d2e00` after [PR CI](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/49508164244) and [PR VM qualification](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/49508164227) passed. Its registered read-only access cases used separate synthetic bearer values in the collector and reviewer fixtures.
- [PR #278](https://github.com/Anselm04/TrillionAI-TestLab/pull/278) merged at `2048533fb5cafdaece1b3e01cf414e99719fd505` after [PR CI](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/49508976807) and [PR VM qualification](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/49508976831) passed. Both local SQLite fixture tests also passed on Node 22.24.0.
- The locally integrated revision `96f0207d687aa75a1b36e3948a8fd771a85e8767` passed 713 backend tests with 19 skips, including the real sandboxed Chromium 156.0.8078.79 fixture tests. [PR #279](https://github.com/Anselm04/TrillionAI-TestLab/pull/279) also enables the browser tests in GitHub CI. The first run passed the new reverse-focus case but blocked the existing forward case after about six seconds, so the next revision allows up to 15 seconds for the initial sandboxed browser handshake. All later individual command limits remain six seconds.

## Historical checkpoint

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
