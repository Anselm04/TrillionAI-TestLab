# HCIE distributed worker operation

The trusted supervisor owns the source store, inventory, chunk database, map queue and reduction database. It drives `createHcieDistributedRun().step()` through indexing, scheduling and reduction. A local SQLite lock admits one supervisor per run and is released on process exit. Worker processes claim from the same durable map queue through its private listener. They cannot open the stores, select a tenant, request an arbitrary path or publish test verdicts.

## Admission and storage

Give each operator-approved run a dedicated coordinator, queue, inventory, source store and reduction directory. Create the queue with the run identifier, tenant, revision, analysis policy and task limit. Pass the same scope to the supervisor. Reopening a database with a different run, tenant or policy fails.

Use one protected `HcieRunAdmission` database for the fleet sharing the same capacity. It durably reserves retained run counts, logical source bytes, map task counts and worker slots across tenants and globally. The reservation takes effect before indexing or scheduling. The sealed inventory is checked against the run's source byte limit. The map queue limits its task rows and each result has a fixed size ceiling. Interrupted runs retain their reservations across restarts. Capacity is reclaimed through operator reconciliation after retiring the run and its storage.

The protected ledger accepts optional `tenantOverrides` for tenant-specific run, byte, task and worker limits under the same fleet ceiling. Configure the same policy on every supervisor sharing the ledger. The operator's `inspectCapacity(tenantId)` call reports retained reservations and effective headroom from one SQLite snapshot. Admission remains atomic and can decline a later request after another supervisor reserves capacity.

For quota-bound execution use `openQuotaBoundHcieRun` with an operator-provisioned, private Linux filesystem mount. Set `volume.root`, `volume.maxBytes`, and `volume.minFreeBytes`. The entry point checks the mount's capacity and identity, binds it to one tenant, and creates the evidence layout on that volume. This includes captured objects, SQLite journals and the supervisor lock. Configure `storageBytes` on both the tenant and fleet `HcieRunAdmission` policies. The ledger reserves the declared filesystem capacity before intake and scheduling. The kernel enforces the hard limit. The supervisor pauses if the usable reserve is crossed or the mount changes. Keep the fleet ledger on protected storage of its own.

Call the returned `ingest({sourceRoot})` against a trusted, separately admitted source tree. The source-byte reservation is the logical intake budget and the physical reservation covers filesystem overhead. Supply a fail-closed host capacity check for additional memory and worker resources. Drain the private worker listener before closing the run. Keep one dedicated mount per quota allocation.

## Private worker connections

Each service listens exclusively on IPv4 loopback. Use dedicated worker credentials for each run and an authenticated private SSH forward for workers on another host. Pin the coordinator host key and restrict the SSH account to the single listener port. Run the worker and its forward under a protected OS account with synchronized time. The worker client accepts only an IPv4 loopback origin with an explicit port and refuses HTTP redirects.

```sh
ssh -N -T -o StrictHostKeyChecking=yes -o ExitOnForwardFailure=yes \
  -L 127.0.0.1:18787:127.0.0.1:18787 hcie-worker@coordinator.example
```

Invoke `runHcieRemoteWorkerOnce` with the local forwarded origin, the approved worker identity and secret, the pinned revision and policy digests, and a read-only analyzer. The worker verifies the descriptor and chunk digest. The coordinator rereads the immutable source independently before reviewing the observation. A rejected observation becomes incomplete. A stale lease cannot complete a task. Interrupted workers can be replaced after lease expiry with the durable attempt count intact. The worker can repeat the exact submission after a temporary transport failure. A receipt written with the result lets the original worker recover the acknowledgement after coordinator restart.

The coordinator sets `leaseMs` (30 seconds by default) and `maxAttemptMs` (five minutes by default and at most five minutes) for each remote attempt. The worker renews while the analyzer is running, beginning halfway through the confirmed lease. Each renewal rechecks capacity, worker ownership and the task's current fencing token. The queue transaction caps the durable expiry at the original attempt deadline. Capacity denial, a rejected renewal, loss of contact or lease expiry aborts the analyzer signal and prevents submission. Reserve enough time for independent review and submission within the last confirmed lease. Analyzer isolation and cancellation enforcement belong to the runner that invokes the analysis tool.

## Incremental analysis

An operator can supply `incremental` to `createHcieDistributedRun` for a policy whose observations remain valid across revisions when all analysis inputs are unchanged. Its `baseline` contains the previous run's `runId`, `maxTasks`, completed `report`, sealed `inventory`, `chunks`, `queue`, and `dependencies`. Supply the current revision's dependency manifest as `incremental.dependencies`. Use a completed baseline from the same tenant and analysis policy.

Each dependency manifest contains one explicit row for every indexed inventory file: `{path, dependencies, unresolvedExternal, coverage}`. `coverage` is `COMPLETE` only when the producer has enumerated every direct input; use `UNKNOWN` when any input cannot be established. A complete row lists source, generated, build, lockfile, runtime and configuration inputs in `dependencies`. Unresolved package/module references are recorded in `unresolvedExternal`. A missing row, an extra row for a non-indexed file, unknown coverage, any unresolved external reference, a missing file, a changed edge or file fingerprint, or a closure over 4,096 files prevents reuse. These cases remain in the normal full-analysis worker flow.

Quota-bound incremental runs require `dependencyTrust` containing the enrolled producer's Ed25519 `publicKey`, its operator-pinned `signerSha256`, and the approved `analyzerSha256` and `analysisContextSha256`. Compute the latter with `hcieAnalysisContextDigest` over the analyzer binary, manifest-producer binary, runtime, resolver, configuration and external-input fingerprints. The producer signs the canonical bytes returned by `hcieDependencyManifestPayload(scope, dependencies)`. The scope contains `tenantId`, `revisionSha256`, `inventoryDigest`, `policySha256`, `analyzerSha256` and `analysisContextSha256`. Supply Base64 signatures in `incremental.signature` and `incremental.baseline.signature`. Both signatures must verify under the enrolled key and pinned fingerprint. A missing signer, wrong key, policy, analyzer, runtime, resolver, configuration, external-input, revision, inventory or graph mismatch fails admission. The signer private key must remain in protected operator-controlled custody; this code verifies the enrolled public-key fingerprint but does not provide an HSM or secret-management service.

The coordinator pins both dependency manifests and the baseline in its durable run binding. During the checkpointed reuse phase, it offers the prior observation to the current reviewer with independently read current bytes. Rejection returns the task to normal analysis. An accepted reuse keeps current-revision review evidence and a link to the baseline run, task and observation digest. Reports record the reused task count. Keep the baseline evidence for as long as those links need to resolve.

## Qualification

The standard backend suite covers remote worker submission, retry after restart, tenant scope, storage admission and local operation. `hcie-distributed-run.test.js` runs an analyzer through the loopback transport beyond its first lease and checks that renewal preserves the original attempt and its independent review. It also verifies that capacity denial interrupts the analyzer, leaves no accepted observation, and permits fenced recovery by another worker. `hcie-map-queue.test.js` checks the expiry ceiling across SQLite connections. To qualify a pinned, operator-approved source tree, use a clean evidence directory outside the source and supply an independently recorded SHA-256 for the input revision.

```sh
node backend/test/hcie-repository-qualification.mjs \
  /absolute/source /absolute/new-evidence-directory "$REVISION_SHA256" 419430400
```

The qualification runs eight separate loopback worker processes and compares source accounting against an independently derived inventory. It records bytes, file and chunk counts, reviewer-backed map coverage, coordinator memory and elapsed time. It exercises source reads and evidence reduction without executing the submitted application. The backend regression suite also runs two revisions to check direct and transitive dependency invalidation, changed configuration inputs, unresolved external imports, explicit unknown coverage, signer/context rejection, coordinator restart, and equivalence of every reused observation against an independent full rerun. Qualify the intended dependency manifest producer, physical host separation, private tunnel access and production quota enforcement on the deployment topology.

Append `--full-replay` to verify every sealed leaf against an independently read source range and its staged chunk. The report records the leaf counts and ordered outcome digest. The full traversal is limited to 20,000 reduction nodes. A rejected leaf, capacity pause or cancellation leaves the full replay incomplete. The default invocation retains the three reverse-trace samples.

To reproduce the hard limit and reserve recovery on an isolated filesystem, run the mounted-volume fixture from the repository root.

```sh
docker run --rm --network none --read-only \
  --tmpfs /evidence:rw,noexec,nosuid,nodev,size=8m,mode=0700 \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=32m \
  --mount "type=bind,source=$PWD/backend,target=/lab,readonly" -w /lab \
  -e TESTLAB_HCIE_VOLUME=/evidence \
  node@sha256:4e5e4d771c83a7427bf92fa7706b43a3bb0e0374ff2583319a4af2e46e05e694 \
  node --test test/hcie-evidence-volume.test.js
```

See the [engineering completion register](ENGINEERING_COMPLETION_REGISTER.md) and [deferred production acceptance register](DEFERRED_PRODUCTION_ACCEPTANCE_REGISTER.md) for the evidence and deployment gates.

## Independent coverage replay

Register the version 4 coverage profile with distinct collector and reviewer
worker IDs, credentials and backing evidence stores. Re-enroll the changed
definition digest when upgrading an earlier version. Each roster is part of the definition, without
credential data. The reviewer must schedule a full run. The collector may
use incremental reuse. Reserve separate identities for the independent map
reviewers. An enrolled execution identity cannot accept an observation.

The coverage profile now verifies the inventory seal, rereads every retained
source object including empty files, rebuilds the scheduling manifest and
compares the ordered map queue against every reduction leaf. This also runs
when verifying an existing observation. Keep both sets of stores available.
Missing source or inconsistent review, reuse or queue records prevent
verification. Configure the deadline for the cost of source replay. The
profile admits a configured maximum of 100,000 tasks and 100,000
steps; the default step budget is 1,000 and the maximum deadline is
120 seconds. These are admission ceilings, not throughput evidence.

Credential enrollment cannot prove physical separation of machines. The
operator must provision protected accounts, forward authentication and
private stores as required by TL-S3-NET.

If an analyzer returns while a renewal is awaiting a reply, the client waits
for that reply before finalizing. Refused or failed renewals interrupt the
attempt even when the analyzer already produced a candidate. Caller
cancellation also interrupts the pending renewal. The server remains
authoritative about any lease extension committed before disconnection.

## Repeatable progressive workload

Run `node scripts/acceptance/hcie-progressive.mjs /absolute/new-evidence-dir 64 512 2048`
from the repository root. The synthetic harness writes the input fixtures,
retained sources, journals, reductions and per-run qualification JSON beneath
a new directory. Allow room for two complete evidence copies plus each source
tree. Select smaller increasing file counts to constrain the disk budget.

Each file holds 1,024 comment lines of 64 bytes each. For each file count
the harness runs two independent qualifications with eight local processes,
pauses and reopens the coordinator, and replays every leaf against the
original bytes. It compares the inventory digest, task digest, reduction root
and replayed outcome digest across trials. Timing includes full replay. Worker
RSS is the largest individual process high water mark, measured separately
from the coordinator. These figures cannot estimate simultaneous fleet usage.

| Files | Source MiB | Trial times (ms) | Coordinator peaks (KiB) | Largest worker peaks (KiB) |
| ---: | ---: | ---: | ---: | ---: |
| 64 | 4 | 6187 / 6666 | 71096 / 70708 | 69140 / 69076 |
| 512 | 32 | 40510 / 65741 | 106888 / 105800 | 81356 / 82968 |
| 2048 | 128 | 227955 / 128035 | 120232 / 162904 | 121696 / 118524 |

These Linux Node 24.22.3 runs used a shared cloud host under concurrent load.
Both trials at each listed size agreed with zero incomplete chunks. The
128 MiB pair spans the addition of durable worker provenance to the queue.
Both returned root
`6f6e93c4e5c559643d93fd2bdefe4d61b473c24136d0f8bf8272c1f4873e5115`
across 2,097,152 synthetic lines. The
measurements exercise byte-count and digest observations. They establish
neither a memory ceiling nor production multi-host or semantic capacity.

The queue retains the owning worker ID from the durable lease on completion.
It never takes this identity from submitted observation fields. Replay matches
each remote result to its registered role. Worker selection can vary without
changing the reduction root. Older results without recorded worker identities
remain readable for historical investigation. Run a fresh collector and reviewer
pair to establish version 2 coverage for those sources.

## Recovery checks for signed runs and retained quotas

A quota-bound incremental run can reserve space before its target inventory
is populated. Both signed graph scopes and the complete baseline must already
verify. Intake may then populate or resume the target. Until all expected
target entries match the graph and the signed inventory digest, the first
index step fails with the checkpoint unchanged. Reopening a later checkpoint
requires a complete target immediately. Reopening recomputes inventory digests
for both revisions, including after a partial reuse pass.

Capacity inspection and reservation recheck the stored worker, task, source
and physical-storage amounts against the reservation bindings. Missing or
orphaned storage rows and inconsistent counters block admission. Restore the
protected ledger from a reconciled backup when these checks fail. They detect
inconsistencies within an existing database. They cannot reconstruct the
fleet ledger following complete loss of its protected storage.

## Capacity replay with admission and queue checks

At `0200cbb05dd47510d1d80681ed0fd7f1b9d49077`, Node 22.24.0 on the
same four-CPU-quota Linux host ran the following command using eight
loopback workers and synthetic 64 KiB JavaScript comment files.

```sh
node scripts/acceptance/hcie-progressive.mjs /absolute/new-output 64 512 4096
nice -n 12 node scripts/acceptance/hcie-progressive.mjs /absolute/new-large-output 8192
```

| Files | Source MiB | Trial times (ms) | Coordinator peaks (KiB) | Largest worker peaks (KiB) |
| --- | --- | --- | --- | --- |
| 64 | 4 | 3,722 / 2,824 | 89,520 / 88,232 | 79,844 / 79,996 |
| 512 | 32 | 19,986 / 20,131 | 117,592 / 117,496 | 87,036 / 86,320 |
| 4,096 | 256 | 104,847 / 107,363 | 166,732 / 165,356 | 129,720 / 129,808 |
| 8,192 | 512 | 307,019 / 268,965 | 170,728 / 171,200 | 131,296 / 128,424 |

The 256 MiB pair covered 4,194,304 generated lines per run. The shared
reduction root was
`fdbc036800b9f67cc6581998ef18a691c9f99c0336bdd619dbde927d51c12711`.
The 512 MiB pair covered 8,388,608 generated lines per trial. Both produced
`fc3256a73f1049799250b0ae6bc6668982c0e5a187ee1f46c6f7286846493ce6`.
These two trials ran at reduced CPU scheduling priority on a shared host.
Each pair agreed on the inventory, expected tasks, reduction root and
source replay outcome. Each trial reported zero incomplete observations
and verified capacity pause and reopen. Per-process maxima do not give
total concurrent memory usage or establish a fixed bound at larger sizes.
The source generator emits repetitive comments, so these timings do not
characterize semantic workloads, multiple tenants or private-network hosts.

## Maximum registered synthetic file count

On `ea10eae7b8197a0d09e657172640be998880466a` the same Linux environment
ran the harness at its current ceiling of 10,000 files. The Node 22 process
used eight loopback workers and reduced scheduling priority.

```sh
nice -n 10 node scripts/acceptance/hcie-progressive.mjs /absolute/new-output 10000
```

| Trial | Files | Source MiB | Generated lines | Elapsed ms | Coordinator peak KiB | Largest worker peak KiB |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 10,000 | 625 | 10,240,000 | 209,937 | 170,744 | 131,252 |
| 2 | 10,000 | 625 | 10,240,000 | 278,868 | 173,072 | 135,032 |

Both trials analyzed all 10,000 files with zero incomplete observations.
The capacity pause and reopen check passed. The inventory, expected tasks,
reduction and source replay matched between trials. The reduction root was
`16bc2c50b0f72520b320b1a7f0acb1871e1f40ff62a91d5c373491139a082238`.

Each 64 KiB file consists of 1,024 repeated, padded JavaScript comment
lines. Elapsed times depend on contention on the shared host. No scaling
slope, aggregate memory ceiling, production throughput, realistic semantic
workload or distributed capacity guarantee follows from these observations.


### Backing evidence custody separation

Independent collection and review previously checked distinct wrapper
objects and, after reduction, the reduction database inode. Two
independently constructed inventory or chunk store wrappers could
still point at the same SQLite file or reuse the same source-object
directory. The profile now checks all actual inventory, chunks,
map queue, source directory, coordinator and reduction backing
identities before collection and again when checking stored coverage.
It rejects the same inode through distinct paths, hard-link aliases,
nested evidence directory reuse and a replaced backing file even
when its bytes are identical. Database/source handles retain their
original identity; newly created coordinator/reduction files are
bound when first observed. An existing unchanged authentic path
can be reviewed again, but a replaced file requires a fresh
registration and independent verification.

These checks do not represent a hostile filesystem sandbox or prove
separate physical hosts. Independent OS/operator custody and live
production topology remain external acceptance gates.


### Independently signed map review authority

The coverage profile supports explicit distinct Ed25519 public map
review authorities on both collector and independent reviewer runs.
Enroll both reviewer IDs, reviewed implementation definition digests
and public keys as protected operator configuration. A signed review
receipt binds the exact tenant, run, task, revision, analysis policy,
source chunk digest and observation digest. The private signing key
remains with the enrolled reviewer; neither the worker nor the
coordinator may substitute another receipt. The durable map queue
and reduction preserve the signature. The signed-mode profile
rechecks each analyzed leaf against the exact enrolled key and
original run, and includes both public-key digests in the profile
definition. Missing, cross-run, wrong-key or altered receipts cannot
produce accepted signed evidence. Legacy local callback review is
not promoted to cryptographically independent signed review.

Actual two-run tests exercise independently signed map results,
same-key enrollment refusal, authentic receipts signed for another
run and an incorrect key, altered retained receipt, and restored
original evidence. Distinct local signing keys prove two enrolled
cryptographic authorities, not independent physical service
identities. External key custody, host separation and production
deployment remain separate acceptance gates.

The independent profile also requires a single private link for
each retained source object during reads and full replay. Separate
directories are not sufficient if identical source objects are
hard-linked to the same inode. A deliberately hard-linked reviewer
copy is refused even though its digest matches; restoring the
independently captured object restores the valid review. Ordinary
capture deduplication within one store is unchanged.

The existing measured 1,025-task per-role fixture now enrolls separate
signed map reviewers on both runs. Actual full collector and full
reviewer pass replays all 2,050 signed task observations and compares
the same semantic outcome digest while keeping queue access paged.
This is a scoped disposable-loopback measurement; intended network
topology and production throughput remain open.

The signed map coverage profile exposes an explicit
`STATIC_SIGNED_HCIE_MAP_COVERAGE` evidence kind and the matched
review authority status in whole-system traces. Stored evidence is
rechecked before aggregating the scoped coverage. A deliberately
altered retained signature causes the existing property to become
unresolved rather than remaining a previously reviewed pass. No
product certification, source execution or deployment claim follows.
