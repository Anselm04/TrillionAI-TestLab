# TestLab deferred production acceptance register

## TL-AX-BROWSER — accessibility assessment on separated browser hosts

| Field | Value |
|---|---|
| Completed engineering components | Registered Chromium assessments collect browser-computed names and roles and observe actual Tab dispatch and focus outlines. Reports are bound to the environment, journey and immutable revision. The journal requires independent replay. |
| Existing verification evidence | `browser-accessibility-profile.test.js` runs matching and mismatched local sessions through the durable journal. The intentionally failing page has an unnamed button and a transparent focus outline. |
| Outstanding physical verification | Independently operated browser collection and review hosts, isolation and cleanup on the intended topology, and evidence retention. Assistive technology and additional browser behavior require their own coverage. |
| Required infrastructure | Separate operator-controlled browser and reviewer hosts with private CDP pipes, pinned browsers and immutable mapped fixtures. |
| Reproducible acceptance procedure | Register the same immutable single-frame fixture and keyboard journey on both hosts. Collect once and independently reproduce the passing and failing fixtures. Repeat with the wrong reviewer revision, a disconnected browser and cancellation. Verify private session lifetime and absence of residual browser processes. |
| Expected results | Matching scoped findings are retained with a verified journal verdict. A wrong revision or incomplete run blocks the verdict. The recorded coverage is limited to declared checks. |
| Failure and remediation | Suspend the browser profile after mismatch or cleanup failures. Verify the binary, fixture mapping, browser isolation and deadline enforcement. Repeat both passing and intentionally failing checks after repair. |

Each entry remains pending until it is executed and recorded on the approved final ecosystem topology. Local hosts, containers and simulations are engineering evidence. Use isolated acceptance inputs, preserve logs and restrict access to the approved operator and verifier.

## TL-VM-CREDITS — commercial ledger and operational recovery

| Field | Record |
|---|---|
| Completed engineering | [Metered VM jobs](EXECUTION_CREDITS.md) implement atomic prepaid holds, entitlement generations, durable simulated credit and refund events, signed usage settlement and tenant reporting. |
| Existing evidence | `execution-api.test.js` covers duplicate request and event replay, late settlement after restart, spending limits, refunds, tenant isolation and failure to verify usage. Flutter exercises authorized usage and session retry. |
| Outstanding physical verification | Independent reconciliation for payment provider events, operational key custody, separate worker/reviewer billing evidence, and integrity-verified restoration of financial state. Provider integration and started-job reconciliation engineering are prerequisites. |
| Required infrastructure | Approved separated VM worker and reviewer, isolated provider sandbox accounts, disposable customers, protected storage and backups, and an independent financial reviewer. |
| Reproducible procedure | In the isolated acceptance environment, apply one simulated payment twice and submit identical and conflicting job requests. Cancel a queued job and induce loss after a verified run. Restore the API database to an inactive environment and replay the same recorded events and exact job IDs. Compare ledger and signed VM reports before and after restoration. |
| Expected results | One credit per provider event, one charge per verified job and no tenant bleed. Queued cancellation releases its hold. Uncertain executions remain held until independently reconciled. Restored figures and event receipts match retained evidence. |
| Failure and remediation | Suspend commercial admission, retain the signed execution bundle, payment receipts and database snapshot, and reconcile differences against both independent sources. Repeat replay and restore qualification after repair. |

## TL-S3-NET — private distributed worker topology

| Field | Record |
|---|---|
| Completed engineering | Durable fenced queue, per-worker credentials, bounded service, private SSH forwarding contract, result receipts and retry across coordinator restart. |
| Existing evidence | [PR #129](https://github.com/Anselm04/TrillionAI-TestLab/pull/129) contains loopback multi-process TypeScript qualification, pinned SSH forward on a lab host, and the network-loss regression. |
| Outstanding physical verification | Worker and coordinator separation on the intended private topology, verified host identity, account separation, clock synchronization and network policy. |
| Required infrastructure | Approved coordinator and at least two separate worker hosts, dedicated OS identities, pinned SSH host key, restricted forwards, protected test credentials, and a separate reviewing identity. |
| Reproducible procedure | Configure the listener and forwards as documented in [distributed worker operation](HCIE_DISTRIBUTED_RUN.md). Pin an operator-approved source tree and policy. Record worker host identities separately, drive the coordinator and worker clients, then break one approved forward during analysis and stop and reopen the coordinator during a lease. Repeat a previously committed submission from the assigned identity and compare the reduced report with an uninterrupted run. Test access over the forwarded route from an unauthorized identity using a fixture credential. |
| Expected results | Both authorized hosts contribute reviewed evidence. The lease is recovered or becomes explicitly incomplete within the retry budget. The exact committed submission receives its original acknowledgement. Unauthorized traffic receives no source or review access. The evidence remains tied to the original revision. |
| Failure and remediation | Keep worker admission disabled on that topology. Capture the host identities, port bindings, SSH and queue evidence, and review state. Correct routing, keys, time or account isolation. Re-run the entire procedure and record the new observations. |

## TL-HTTP-CONTRACT — independent service fixture acceptance

| Field | Record |
|---|---|
| Completed engineering | Bounded read-only HTTP contract profile, loopback-only transport, revision-bound evidence digests and independent reproduction of the scoped findings. |
| Existing evidence | Local HTTP service qualification in `http-contract-profile.test.js` covers valid responses, intentionally wrong field types, non-followed redirects, wrong revisions and bounded output. |
| Outstanding physical verification | Verify isolated fixture routing and distinct reviewer registration on the intended service and review hosts. |
| Required infrastructure | Separate operator-controlled service and reviewer hosts, protected immutable revision artifacts and tenant-scoped evidence storage. |
| Reproducible acceptance procedure | Run the same registered health and redirect contracts on both hosts, inject a mismatched JSON field type, and repeat with reviewer revision mismatch, oversized output and an expired fixture. Compare outcomes with retained revision digests and process logs. |
| Expected results | Matching scoped findings verify. Missing or contradictory evidence blocks. No redirects leave the fixture boundary and no response body is retained. |
| Failure and remediation | Disable the affected profile, retain the signed or protected fixture and observations, check host binding, timeout and independent evidence collection, then repeat passing and failing qualification. |

## TL-S3-VOL — physical storage and fleet reservations

| Field | Record |
|---|---|
| Completed engineering | Dedicated Linux volume validation, tenant ownership marker, physical capacity reservations, fail-closed free-space checks and a single evidence layout with SQLite sidecars inside the hard limit. |
| Existing evidence | [PR #129](https://github.com/Anselm04/TrillionAI-TestLab/pull/129) includes the isolated 8 MiB Docker filesystem fixture, actual kernel `ENOSPC`, pause, recovery and durable tenant/fleet ledger tests. The later ext4 loopback job verified hard capacity, ENOSPC pause and recovery, and tenant marker persistence after remount on merged revision `4677f7579f5ff6cde6286ebf288c39e9ba5a798d`. [PR #150 run](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/48161858884) · [Main run](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/48459669139) |
| Outstanding physical verification | Actual intended kernel and filesystem behavior, mount identity after recovery, backup and retention placement, and evidence recovery under quota pressure. |
| Required infrastructure | Dedicated acceptance volumes matching the intended storage implementation, isolated disposable copies, approved run and fleet limits, and protected backup storage. |
| Reproducible procedure | Provision a disposable 8 MiB mount with the same enforcement mechanism as the intended volumes and run `TESTLAB_HCIE_VOLUME=/absolute/test-mount node --test backend/test/hcie-evidence-volume.test.js`. Then provision two disposable tenant quota allocations at representative sizes. Create quota-bound runs and compare capacity reservations to the configured limits. Interrupt one run, reopen it with the same settings, and check that fills exercise only the disposable volume. Verify journals, source, report and reduction evidence remain within the intended mount. |
| Expected results | The kernel rejects excess writes, the coordinator pauses at its reserve, and resumption preserves the checkpoints. A replaced or oversized mount and a second tenant on an owned volume are refused. Tenant and fleet reservations survive interruption. |
| Failure and remediation | Suspend admissions to the affected storage. Preserve the ledger and last intact evidence. Repair the mount, placement or reservation configuration, then restore with the documented protected backup procedure if required. Recheck kernel enforcement and the complete recovery path before authorizing use. |

## TL-S3-DEP — production analyzer dependency evidence

| Field | Record |
|---|---|
| Completed engineering | [PR #149](https://github.com/Anselm04/TrillionAI-TestLab/pull/149) is merged. Incremental reuse now requires versioned Ed25519-signed manifests, an operator-pinned signer fingerprint, analyzer and manifest-producer binary fingerprints, and a signed analysis-context digest covering runtime, resolver, configuration and external inputs. Every indexed file must have an explicit COMPLETE or UNKNOWN dependency row. Unknown coverage and unresolved external references cannot be reused. |
| Existing evidence | The backend regression exercises direct/transitive changes, removed files, changed TypeScript configuration, unresolved external imports, unknown coverage, signer/context/revision rejection, coordinator restart and comparison of every reused observation against an independent full reanalysis. Merged revision `2b9d662fae6bf641a66c3780cdb2bb61fed1c948` passed backend, Flutter, Docker and QEMU VM qualification. [Main CI](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/48161909894) · [Main QEMU run](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/48161910095) |
| Outstanding physical verification | The approved production analyzer and manifest-producer binaries must be independently validated together on representative production inputs. Protected private-key custody, actual language resolution/runtime configuration/external-input manifests and separate production reviewer evidence remain outstanding. |
| Required infrastructure | Approved analyzer and manifest-producer binaries, an enrolled signer with protected key custody, isolated comparison runner, policy-pinned snapshots and an independent reviewer. |
| Reproducible procedure | Follow [incremental analysis](HCIE_DISTRIBUTED_RUN.md). Generate signed v2 manifests using the approved producer and pinned analysis-context fingerprints. Use independently enumerated inputs with changed direct and transitive dependencies, removed files, changed resolution/configuration/runtime inputs and unresolved external imports. Compare every eligible reused observation with an independent full rerun. Reject a wrong signer, tampered graph, incomplete coverage, wrong revision, wrong analyzer or changed context. Repeat after coordinator restart. |
| Expected results | Reused outcomes agree with full reanalysis. Changed, unknown and unresolved inputs are rerun. Missing signer, signature or scope mismatch prevents reuse admission. Reused records retain current review and baseline provenance. |
| Failure and remediation | Disable incremental reuse for the affected analyzer policy. Preserve the signed graph and comparisons. Correct graph completeness, pin the approved producer and policy, re-run the fixture set and independent comparison, then repeat the actual production-host acceptance. |

## TL-PA-RUNTIME — portable engineering-agent runtime qualification

| Field | Record |
|---|---|
| Completed engineering | TestLab scope-bound qualification plan, independently signed immutable observation verification, and reporting for tenant access, provider authorization, budget, checkpoint replay, cancellation, admission, reproducibility and evidence integrity. |
| Existing evidence | [PR #119](https://github.com/Anselm04/TrillionAI-TestLab/pull/119) covers the offline evidence adapter using controlled positive and negative observations. |
| Outstanding physical verification | Qualification of the actual authorized ecosystem coordinator and its approved provider and workload paths. |
| Required infrastructure | Pinned integrated ecosystem build, isolated TestLab observation environment, two synthetic tenants, approved simulated provider accounts, protected artifact storage and separately enrolled observer and reviewer identities. |
| Reproducible procedure | Create the [qualification plan](PORTABLE_AGENT_QUALIFICATION.md) for an immutable runtime revision and fresh qualification identifier. Observe authorized and denied tenant and provider flows, inject a zero-budget fixture, replay a checkpoint and attempt handoff on a stale revision. Cancel a running benign fixture, verify that an unapproved fixture remains unexecuted, compare two independent rebuild observations, and tamper with a disposable artifact copy. Retain and independently attest each scenario artifact. Submit them to the TestLab qualification adapter. |
| Expected results | Sufficient evidence gives separate verdicts for all eight cases. Unavailable observations stay untested, verified violations fail, and unauthorized, stale or tampered evidence cannot pass. |
| Failure and remediation | Pause qualification for the affected runtime revision. Retain the signed facts, qualification scope and artifact hashes. Return the finding to the owning ecosystem component, re-pin its corrected revision and re-run the affected cases and their integration suite. |

## TL-TK-RUNTIME — supervised Testkube workload acceptance

| Field | Record |
|---|---|
| Completed engineering | Write-ahead Testkube dispatch reservation, retained execution identity, exact abort route, independent Kubernetes Job and Pod evidence and restart reconciliation. |
| Existing evidence | Prior embedded [Testkube qualification](TESTKUBE_QUALIFICATION.md) exercised the patched engine. The new TestLab wrapper uses simulated Job/Pod output and local HTTP to cover an ambiguous dispatch and independent stopping evidence. |
| Outstanding physical verification | End-to-end supervision on the intended isolated cluster, workload identity as produced by the registered templates, separate Kubernetes read permissions and termination audit evidence for deleted Jobs. |
| Required infrastructure | Approved Testkube and Kubernetes revisions, private namespace, separately configured read-only witness identity, protected execution ledger, admitted digest-pinned fixtures and an independent reviewer. |
| Reproducible procedure | Pin the admitted Job template in [the supervised profile](INTERNAL_ENGINE_WRAPAROUND.md). Run known pass and fail fixtures. Confirm that same-named Pods with a different controller UID cannot satisfy verification. Interrupt the supervisor after dispatch and resume reconciliation with the observed execution identity. Test cancellation, late replies and the case where an aborted Job disappears before it can be independently observed. |
| Expected results | Pass and fail follow the witnessed target container exit status. The exact reserved execution is reconciled without re-dispatch. A deleted Job settles only when its UID was witnessed before cleanup and the witness confirms no owned Pods remain. Unknown workload identity stays pending. |
| Failure and remediation | Retain the ledger reservation and the engine and cluster evidence. Block customer registration for the affected profile. Repair the workload ownership, fixture or termination collector, then repeat the acceptance procedure. |

## TL-ID-GRANTS — managed product access

| Field | Record |
|---|---|
| Completed engineering | Protected grant updates, durable monotonic generations, request-time authorization, per-session revocation and renewed authorization for queued execution. |
| Existing evidence | The actual local API tests use an isolated HTTPS Identity fixture with two tenants. The tests cover grant changes, revocation after token refresh, another session for the same subject, durable checks and fail-closed policy outages. |
| Outstanding physical verification | Rollout on the intended private Identity topology, operator and service identity separation, and provider-driven account lifecycle with the approved session settings. |
| Required infrastructure | Approved staging Identity authority, two synthetic accounts in separate tenants, protected grant directory and API database, and an isolated worker and reviewer. |
| Reproducible procedure | Configure the [managed grant file](PRODUCTION_READINESS.md#integrated-api-boundary) and session revocation. Authenticate both accounts, read their reports, and pause dispatch with one queued job for each account. Revoke one session and repeat with a refreshed token and a different session for the same subject. Remove one grant, raise the generation and re-enable dispatch. Try an older generation and a conflicting policy after reopening the retained database. Exercise approved provider account revocation separately. |
| Expected results | The removed account and revoked session lose product access, and their queued jobs never dispatch. Other sessions retain access under current grants. Invalid policies fail closed across restart. Provider behavior agrees with the configured Identity policies. |
| Failure and remediation | Pause authorized admissions, retain the generation ledger and audit outputs, and correct file ownership, policy or Identity configuration. Publish the corrected policy at a fresh generation and repeat the full test. |

## TL-FV-RUNTIME — independent formal solver and evidence hosts

| Field | Record |
|---|---|
| Completed engineering | [Registered Boolean models](FORMAL_VERIFICATION.md) use a pinned solver, bounded process and independent state enumeration. Separate worker and reviewer keys sign durable receipts scoped to the run, tenant, model, revision and solver. |
| Existing evidence | `formal-verification.test.js` and `formal-evidence.test.js` exercise real Z3, signed proof replay, invalid scope, tampering, and retention after restart. |
| Outstanding physical verification | Verify enforcement of host and process isolation, no egress or production secrets, key custody and durable state retention. Testkube orchestration and external evidence interfaces remain engineering prerequisites. |
| Required infrastructure | Approved disposable formal worker and reviewer hosts with separate OS identities, protected key custody, private state and a separately enrolled verifier. |
| Reproducible acceptance procedure | Run the operator CLI on known safe and faulty models from a single immutable revision. Restart each worker and replay an exact completed request. Repeat with a changed solver pin, mismatched scope and an interrupted solver. Retain both signed journals and reproduce the valid bundles with the offline verifier. |
| Expected results | Definitive outcomes are independently signed and retain their original proof or bound. Incomplete checking cannot yield a verified verdict. Changed or interrupted requests fail closed. Recovery preserves the signed evidence and counters. |
| Failure and remediation | Suspend verification admission, preserve the model, solver digest, signed journal and independent logs. Correct isolation, policy, key binding or evidence retention, then repeat the acceptance cases. |


## TL-AF-HOST — AppForge production customer host

| Field | Record |
|---|---|
| Completed engineering | AppForge source customer routes and the scheduled smoke in `.github/workflows/production-customer-flow-smoke.yml` fail closed when the production host does not answer. Passwordless registration source is merged and is not this check. |
| Existing evidence | GitHub Actions run `49922814605` on AppForge main `5bd6a6ec48cc8ee9591ea47313300eb1d145bd81` failed in `Verify live customer entry flow`. The command was `curl` to `https://appforge-unfurling-moon-9058.fly.dev/api/health/live`. The error was `curl: (6) Could not resolve host`, exit 1. An independent resolver check on 17 December 2026 reproduced the same DNS failure. Earlier runs `49825424578`, `49712369516` and `49492869559` failed the same way on `90267ce057b7b817e354455df9b3586592c3495b`. |
| Outstanding physical verification | The named production host must resolve and serve the customer routes and anonymous auth boundaries in that workflow. This is not qualified. |
| Required infrastructure | The existing Fly application `appforge-unfurling-moon-9058`, or an owner-approved replacement host, with DNS. Not created here. No production deployment was performed. |
| Reproducible procedure | Resolve `appforge-unfurling-moon-9058.fly.dev`. Then run the customer-flow smoke against that exact origin, including `/api/health/live`, `/api/health/ready`, `/`, `/signup`, `/login`, `/pricing`, `/redeem`, and the anonymous 401 boundaries. |
| Expected results | DNS resolves. Health and customer pages return below 400 with `id="root"` on pages. Anonymous private APIs return 401. |
| Failure and remediation | Keep the smoke red. Do not point it at a different host and do not treat a skipped run as a pass. Restore DNS only under a separate production authorization, then rerun the same workflow on the deployed revision. |

## TL-AF-BACKUP — AppForge production database recovery secrets

| Field | Record |
|---|---|
| Completed engineering | The recovery workflow refuses to run unless `DATABASE_URL` and `OFFSITE_BACKUP_PASSPHRASE` are set. |
| Existing evidence | Run `49817119672` on AppForge `90267ce057b7b817e354455df9b3586592c3495b` exited 1 at those secret checks. |
| Outstanding physical verification | A recoverable production backup has not been executed. |
| Required infrastructure | Owner-held production database URL and an offsite passphrase in the repository secret store. Not created here. |
| Reproducible procedure | Set both secrets, rerun Production Database Recovery, and confirm a restore verification against a disposable copy. |
| Expected results | The job passes only after a real backup and restore check. A missing secret remains a failure. |
| Failure and remediation | Leave the job failing closed. Do not commit the secrets. Repeat only after the owner supplies them. |

## TL-AUTH-MAIL — passwordless email delivery qualification

| Field | Record |
|---|---|
| Completed engineering | AppForge and TrillionAI Identity can request a Supabase-managed six-digit email code for registration and sign-in without a mandatory password or mobile number. Provider OTP lifecycle is used. Offline regression exists in each repository. |
| Existing evidence | AppForge `src/__tests__/emailOtp.test.ts`, `emailOtpRegistrationHttp.test.ts` and `emailOtpVerify.test.ts`. Identity passwordless registration tests in that repository. Live send was not executed. |
| Outstanding physical verification | Live transactional delivery, delivery latency and large-scale concurrent registration for both products. |
| Required infrastructure | An owner-approved mailbox and the already configured Supabase SMTP path. No new mail vendor was purchased. |
| Reproducible procedure | Against a disposable non-production project, register and sign in with a real inbox, record send-to-receipt latency, reject invalid, expired and reused codes, and run a bounded concurrent registration only after the owner authorizes the volume. |
| Expected results | One branded numeric code arrives, one session is created, and duplicate, invalid, expired and reused codes do not create a second identity or an owner session. Latency and concurrency are reported as measured numbers or left `NOT_EXECUTED`. |
| Failure and remediation | Do not mark these rows qualified from unit tests. Fix the product source if the code is wrong, then repeat the live procedure. Templates and SPF, DKIM and DMARC remain operator DNS, not a claimed pass. |
