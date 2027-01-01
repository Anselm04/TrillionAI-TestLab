# Durable, independently reviewed VM jobs

This is a trusted-project qualification workflow. Public hostile uploads remain
disabled. The API still launches its VM worker in its own OS account; moving
that worker into a separately confined account/host and accepting the actual
production topology remain release gates. Separate processes and signing keys
alone do not prove operating-system or administrative independence.

## Execution and evidence

`POST /execution-jobs` accepts exactly `{"project":"<approved project>"}`.
Existing Identity project grants and `runs:submit` apply. Admission first reserves
the existing durable daily attempt/report/storage budget, publishes tenant
ownership, then dispatches that exact journal job. An unowned orphan cannot
execute. One coordinator owns the journal; stop its predecessor before restart.
Interrupted running jobs are blocked, never automatically replayed. Queued jobs
expire after four minutes or at the authenticated session expiry, whichever is
earlier. Running/review work shares that deadline. Bearer tokens are not saved.

The worker captures approved immutable input, executes the fixed Node command
in its pinned VM and signs the exact report with Ed25519. The separately
operated reviewer validates the worker signature and registered job context,
captures its own approved snapshot and executes another pinned VM. An
EVIDENCE_ACCEPTED receipt requires matching status, exit code, observed cases,
Node version, source metadata and inventory. A matching failure remains FAILED.
Disagreement yields BLOCKED. Invalid evidence prevents signing.
Timing-dependent output is preserved separately, not asserted byte-identical.
This establishes repeated observations of the named command, not complete test
coverage or product certification. A compromised common hypervisor, kernel or
test suite remains outside this independence claim.

Each signature binds the job, profile definition, revision, report digest and
signing authority. The definition binds guest hashes, project, command, child
identity, network/resource policy, acceleration and test deadline. Worker and
reviewer keys must differ. The controller revalidates both reports and signatures
when publishing and reading VERIFIED jobs, and when stored observations are
used by the existing coordinator/retest interfaces. Missing or replaced bundles
cannot satisfy verification. Reviewed raw reports are not published through the
Identity `/runs/:id` checksum-only route.

### Job context and upgrades

The live controller, worker and reviewer require a fresh boot challenge for
each role. Both reports must carry the exact `executionContext` fields
`runId`, `profileId`, `definitionSha256` and `revisionSha256`. Each role generates
its own nonce. Review reconstructs the expected challenge from these fields
and `execution.contextNonce` and checks the echo in the serial frame. Reusing
a report for a second job or changing a profile deadline invalidates that
binding. This checks consistency of signed evidence. It does not establish
hardware attestation.

Upgrade all three services together after draining pending work. Preserve
older signed receipts and their original profiles for operator reconciliation.
The live services reject legacy reports without the boot binding. The direct
review library accepts a historical pair when both lack context and nonce and
the caller has left `requireExecutionContext` disabled. Mixed pairs are
ineligible. Historical pairs without inventories remain without language
evidence. Never add a new job identity to an old receipt.

`GET /execution-jobs/:id` polls saved jobs; another tenant gets 404.
`POST /execution-jobs/:id/cancel` fences queued/running work and aborts the runtime
signal. A late PASS cannot replace cancellation. The execution slot stays busy
until execution/review settles. CANCEL_REQUESTED explicitly does not establish
termination; preserve and inspect uncertain cleanup evidence. Budgets are not
automatically refunded after cancellation or uncertain work.
Any interrupted/blocked started job, running cancellation or unverified runtime
completion durably pauses further execution with NEEDS_RECONCILIATION. This also
blocks legacy synchronous runs. A disconnected reviewer may still be tearing
down its guest; an aborted HTTP request is not a termination acknowledgement.
Stop and inspect the actual worker/reviewer processes and preserved evidence
before an operator reconciles that admission record. Restart does not clear
this gate. Queued cancellations/expiry do not claim execution or trigger it.

The Flutter dashboard provides submission, saved-job refresh/polling and
cancellation. It reads the current account token on every request, stops polling
on disposal/errors/terminal states and rejects VERIFIED responses missing the
review context. Cryptographic verification occurs at the authenticated API; the
client does not claim a separate local signature verification implementation.

## Operator configuration

No account, credential or approval is provisioned by startup. Supply separately
enrolled worker/reviewer Ed25519 key pairs. Private key/config files must be
owned by the service account and mode 0600, outside submitted source. Never
reuse the backup signing key or give the worker the reviewer private key.
Use private canonical state directories (0700), separate from submitted sources.
Journal database parents must also be private and outside source. The Node
services require Linux x64, unprivileged users, pinned read-only guest files,
QEMU/genisoimage and the existing measured host capacity gate.

Each `profiles` entry has `id`, `project`, `revisionSha256`, `kernel`, `initrd`,
`kernelSha256`, `initrdSha256`, optional `acceleration` (default tcg), and
`testTimeoutMs` (default 30000). Source/guest digests and policy must agree on both
services; host paths can differ. Reconfigure both services explicitly to approve
a changed revision/policy. Neither request bodies nor repository files can
choose profiles, images, executable commands, credentials or paths.

Start the reviewer with `TESTLAB_NODE_REVIEW_CONFIG` pointing at its private JSON
configuration and `node backend/src/node-reviewer-main.js`. Its configuration
fields are `profiles`, `workspaceRoot`, `snapshotRoot`, `reportRoot`, `database`,
`workerPublicKey`, `reviewerPrivateKey`, `controllerToken`, and optional `port`.
The controller token is a separately generated random 64-character hex secret.
Only its public signing-key fingerprint and loopback listener port are logged.

Set API `TESTLAB_NODE_EXECUTION_CONFIG` to a separate private JSON configuration
with `profiles`, `snapshotRoot`, `bundleRoot`, `database`, `workerPrivateKey`,
`reviewerPublicKey`, `reviewerPort`, `controllerToken`. It uses the existing
`TESTLAB_WORKSPACE_ROOT`, `TESTLAB_REPORT_ROOT`, authentication and
`TESTLAB_API_DB`. Keep `bundleRoot`, report and snapshot roots mutually separate.
Legacy synchronous `/runs` profiles remain explicitly configured separately.
Missing durable configuration returns 503; there is no weaker fallback.

Reviewer transport is authenticated loopback HTTP, with bounded bodies,
deadlines, one execution slot and no redirects. Cross-host operation needs a
separately qualified authenticated encrypted transport. The reviewer keeps up
to 1000 durable review records and refuses new work when full. Exact completed
requests return the cached signed receipt; changed or interrupted requests are
blocked rather than executed again. Operator reconciliation/archival must
preserve evidence and receipt trust before changing retention. The API permits
at most 100 pending admitted jobs, uses existing tenant hard limits, and accounts
conservatively for worker report, bundle and journal bytes. Reviewer capacity
and retained records are controlled separately; this is not distributed billing.

## Recovery of a committed worker receipt

The protected loopback worker service provides a read-only receipt lookup for the exact original execution context. A completed row returns its signed report and attestation. An interrupted row remains uncertain. A missing row provides no evidence of termination or the absence of resource consumption.

When the original result reply is lost, the controller can retrieve the existing receipt and submit it for independent review. A definitive signed bundle can restore an eligible interrupted journal result and reconcile its accounting record. Exact scope, worker and reviewer signatures, and report integrity are checked before publication. Skipped or explicitly cancelled executions remain blocked.

## Qualification and release limits

Unit qualification covers signature/context replacement, disagreement, matching
failure, durable receipt replay refusal, missing review evidence, admission,
tenant ownership, expiry, cancellation races and late-result fencing. The VM CI
lane additionally runs the actual API, HTTPS Identity fixture, worker VM and
separate reviewer process/VM, including cross-tenant denial and cached review.
These fixtures are not signed physical-device acceptance, production credentials,
commercial entitlements, protected-host deployment or separate OS-account proof.
The existing production readiness record retains those unfulfilled gates.

## Controller restart fencing

The reviewed Node API acquires a nonblocking OS-backed SQLite lock beside its canonical journal before it runs interruption recovery. A second process opening the same journal is refused while the active controller holds the lock. A normal shutdown waits for the current pump before releasing ownership. Process exit releases the lock and permits the next controller to recover the journal. Interrupted dispatch remains blocked until the existing independent receipt review accepts its evidence.

Keep the journal and adjacent supervisor lock in the same operator-owned directory on the supported local SQLite filesystem. Each worker fleet can retain its own protected journal. The coordinator lock does not grant deployment or execution authority.

## Independent case agreement and cancellation

The VM review path re-reads the captured TAP summary and checks the top-level
plan, number of test and suite records, named result lines in order and exact
Node version. Each case and suite must carry a duration and type. A successful
record with failure diagnostics is ineligible even if its result and summary
claim success. A run with skipped or todo tests cannot establish a reviewed pass.
A missing case summary (including an old exit-only report) is ineligible for
new VM review. Preserve old receipts for operator reconciliation. Raw TAP
is still guest output and does not establish hostile-submission containment.

Review rebuilds the observation from the captured guest data and the enrolled
VM policy. It requires explicit timeout, capture and cleanup outcomes. Version
1 VM reports must also include their snapshot metadata, named check, UTC
timestamps and a positive integer guest duration within the 180,000 ms
reservation ceiling. The duration must fit the recorded interval with one
millisecond allowed for rounding. Guest durations may differ across boots.
Boot-bound reports require the source inventory. No report grants deployment
or certification authority.

After a cancellation request, a late independently verified passing receipt
is available for charge reconciliation only. It is excluded from journal test
observations. After settlement the API returns BLOCKED with reason
CANCELLED_RECEIPT_RECONCILED without a pass or report. Independently reproduced
failures remain visible with the cancellation context.

## Source identification inside a reviewed VM job

Before preparing the read-only input image, both services run
`inventorySnapshot` on their own private copy. The ordered evidence digest
covers per-file decisions including conflicts, unknowns and exclusions.
The report contains only aggregate language counts, revision and digests.
It does not add paths or file contents. Entries above 4 MiB or paths beyond
4,096 characters count as excluded from language identification. This limit
does not discard any file from the approved VM input. The VM snapshot policy
and guest checks remain in force. A missing, altered or writable selected
file, resource refusal or cancellation stops collection.

The worker signature and independent review cover the inventory. The two
services must agree, including on the evidence digest. A historical pair
without inventories has no language evidence. A pair where only one report
includes an inventory cannot establish agreement. Identification counts
describe source files. They establish neither executed language coverage
nor semantic analysis.

## Recover a job reference after disconnect

An authenticated caller with `runs:read` can call
`GET /execution-jobs/recent`. The API inspects at most the latest 50
execution ownership entries for the current tenant, by insertion order.
An entry needs a published admission, a journal reference, an enrolled
profile and current read access to the project. A missing entry does not
establish that a request failed. The window is bounded before project
filtering. It is not a ledger export.

The response contains only the project, run and profile IDs and the original
revision and definition digests. No test result, assertion of integrity,
authorization to execute, or billing verdict is conveyed by this list.
Open `GET /execution-jobs/{runId}` for the independently checked evidence.
The Flutter dashboard binds every poll to the selected reference. A revised
source must receive a new approval. It never resubmits by selecting history.
A local origin change clears the token. Changing the local token or origin
discards cached reports, job selection, active polling and pending request
IDs. Recheck recent jobs and credit history before resubmitting an uncertain
request from another session.
