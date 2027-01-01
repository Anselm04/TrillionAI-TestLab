# Production engineering and acceptance

This record distinguishes implemented controls from environment qualification.
TestLab remains a tester and evidence reporter; it does not repair or certify
submitted software. No deployment or paid resource activation is authorized.

## Integrated API boundary

The API always binds to loopback. A hosted installation needs its own trusted
TLS reverse proxy and explicit operational acceptance. `TESTLAB_AUTH_MODE=local`
preserves the operator-only token workflow. `TESTLAB_AUTH_MODE=identity` uses the
existing shared Supabase account authority used by the embedded Identity
component; no separate Identity service or subscription is introduced.

Identity mode requires `TESTLAB_IDENTITY_ORIGIN` (the existing HTTPS Supabase
project origin), `TESTLAB_IDENTITY_PUBLISHABLE_KEY`, `TESTLAB_API_DB` (persistent
SQLite path) and operator-maintained `TESTLAB_ACCESS_GRANTS` JSON. Each grant
contains `userId`, `tenantId`, `projects`, `permissions`, and `requireMfa`.
Permissions are `runs:read`, `runs:submit`, `mobile:read`, `mobile:submit`,
`farm:read` and `usage:read`. No account, grant, credential, MFA enrollment or approval is created
automatically. Grants come from trusted operator configuration, never client
input or user-editable account metadata. Email confirmation is required.

TestLab validates the exact bearer at the pinned provider's `/auth/v1/user`
endpoint and checks its subject, issuer, audience, role, expiry, and first-party
session assurance. It rejects anonymous identities reported by the token or
account response, service-role bearers, and third-party OAuth client tokens.
Provider outages fail closed. An account with a verified TOTP factor must use
an AAL2 session even when its product grant allows AAL1. The product grant can
also require AAL2. The authorization unit tests and the local HTTPS API fixture
verify these controls. Immediate ecosystem-wide session revocation, privileged
step-up, and provider access-window enforcement remain separate acceptance gates.
[Identity account guard](https://github.com/Anselm04/TrillionAI-Identity/blob/f9eca98686faade5863647035797caddfa8d3da8/backend/src/guards.ts)

For managed product grants, set `TESTLAB_ACCESS_GRANTS_FILE` to an absolute path
outside submitted sources and unset `TESTLAB_ACCESS_GRANTS`. The
file and API database must be owned by the coordinator under private canonical
directories. The file uses version 1 and a positive integer generation.

```json
{"version":1,"generation":1,"grants":[]}
```

An empty grants array revokes all product access. Publish updates by atomically
renaming a complete owner-only file into place. Increase the generation for
each policy change. The API reads the current policy after Identity validates
each session. It rejects a rollback, a conflicting policy at the same
generation, or an unavailable file. A managed database requires the managed
file on future restarts. When restoring an operator policy, republish it at a
new generation and retain the database containing the current generation.

The durable dispatcher rechecks the submitting account's current tenant,
project, permission and MFA policy before queued work starts. It retains
admission reservations for blocked jobs. Queued jobs created before managed
mode lack the required authorization record. Drain or cancel them before
enabling managed mode. Running jobs remain subject to their established
execution and session deadlines. Legacy environment grants still take effect
at restart. Configure short provider token lifetimes and qualify the provider
account lifecycle before launch.

Managed installations can set `TESTLAB_IDENTITY_SESSION_REVOCATION=1` to
require a provider-validated session identifier. The API stores a digest of
the subject and session identifier. An authenticated `POST /identity/session/revoke`
with an empty JSON object revokes only the calling session. Replay is
idempotent. Refreshed tokens for the same session continue to be rejected and
separately authenticated sessions are unaffected. The dispatch gate rechecks
the retained session digest before queued work starts. Resolve legacy queued
jobs before enabling the mode. The setting is pinned in the API database.
The embedded account view can revoke TestLab access and then call Identity
sign-out. Ecosystem-wide session termination and account data retention require
separate Identity lifecycle and retention qualification.

Managed installations can enable TestLab data deletion requests with
`TESTLAB_ACCOUNT_DELETION_REQUESTS=1` and a grant for `account:erasure`.
The API requires an authenticated MFA session for requesting, checking, or
withdrawing the caller's own request. The request and any withdrawal survive
restart. Flutter presents the actual recorded status. A recorded request
remains pending until authorized retention review and evidence-backed
execution are implemented and qualified.

The durable database binds run IDs to tenants and applies a hard 60-request
per-minute tenant admission limit across restarts. Unknown or another tenant's
reports return 404. Pre-existing unowned reports are not exposed in Identity
mode. HTTP header/body/request/connection admission limits are also enforced.
These limits do not constitute a customer billing or metering implementation.

Identity-mode Node runs also use durable, transactional admission: at most 20
execution attempts per UTC day, 100 retained/reserved reports, and 128 MiB of
retained/reserved report bytes per tenant. Each attempt reserves the full 4 MiB
report ceiling before dispatch; acknowledged completion atomically binds the
report owner and adjusts to the actual stored byte count. Failed or uncertain
attempts retain their reservation, so a crash cannot reset quotas or silently
refund an execution. An operator must reconcile uncertain reservations against
the stopped worker and preserved evidence before any manual database correction.
No automatic deletion or quota reset is provided to bypass retention controls.
These conservative internal limits are not paid credits or subscription prices.

The existing host capacity gate checks memory, load and free disk on source,
report and snapshot filesystems before admission and during snapshot capture.
An unavailable measurement refuses work. Immutable snapshot intake is capped at
256 MiB per run by default, in addition to existing file/count limits. This is
bounded single-host admission, not distributed commercial storage accounting.

## Immutable trusted-project execution

Identity users may run only operator-approved **trusted** projects listed both
in their project grants and `TESTLAB_TRUSTED_PROJECTS`. Each configured profile
contains `project`, `revisionSha256`, and `image`. The image must be pinned as
`repository@sha256:<digest>`. `TESTLAB_SNAPSHOT_ROOT` is a private canonical
directory outside submitted sources. The revision digest is computed by
`sourceManifestDigest` over the exact sorted path/byte-count/content-hash
manifest, independently approved by the operator before enabling the profile.
It is a content manifest digest, not a Git commit SHA.

The existing HCIE source store captures every file, rejects unsupported or
excluded paths, materializes a read-only snapshot, checks the approved digest,
runs the pinned image, persists the exact revision in the report and removes
temporary input material. Request bodies cannot choose images, revisions,
commands, paths or isolation overrides. Docker is still restricted to trusted
code. Public hostile submissions remain unsupported; a VM boot fixture is not
a qualified arbitrary-code execution service. The original mobile and Testkube submit
routes remain operator-only. [Managed mobile](DEVICE_FARM_OPERATIONS.md)
has a separate opt-in queue for registered builds with project grants,
AAL2 and owner-scoped cancellation. It requires a persistent API index
and revocable sessions. Local HTTPS and signed fixture checks leave
physical-device, commercial and production-host acceptance open.

## Outstanding acceptance gates

| Priority | Remaining engineering or direct acceptance |
| --- | --- |
| P0 | Complete dedicated-worker/host containment and hostile-upload acceptance. The pinned VM Node execution, bounded input/output transport and named isolation/teardown qualification are engineered in [VM execution](VM_NODE_EXECUTION.md); public activation remains blocked pending the actual host and queue/reviewer boundaries. |
| P0 | Qualify the integrated [durable VM job workflow](DURABLE_VM_JOBS.md) on the intended separated worker/reviewer hosts. Tenant-bound admission, journal execution, cancellation, signed worker evidence and a separately executing reviewer are engineered; API/worker OS-account separation and production topology acceptance remain outstanding. Legacy local checksum reports do not become independent verdicts. |
| P0 | Qualify managed grant rollout on the intended Identity topology. [Metered durable VM execution](EXECUTION_CREDITS.md) covers simulated entitlement, prepaid reservations, usage settlement and refund accounting. Resolve interrupted holds independently and qualify provider reconciliation before commercial activation. |
| P0 | Qualify [encrypted backup/restoration](PROTECTED_BACKUPS.md), external evidence checkpoints, retention/deletion policy and recovery on the intended protected storage. Bounded encrypted/signed backups, WAL-safe snapshots, inactive restore and owner enrollment are engineered; actual key custody, cold copies and recovery acceptance remain operational gates. |
| P1 | Connect qualified browser, Flutter, API/database, security, accessibility and resilience collectors; do not advertise helper modules as complete adapters. |
| P1 | Execute signed Android/iOS builds on dedicated devices and macOS hosts; validate callbacks, key rotation, recovery and worker/reviewer separation. |
| P1 | Accept the intended HCIE private worker topology, quota volumes and analyzer manifest producer. Merged [PR #149](https://github.com/Anselm04/TrillionAI-TestLab/pull/149) hardens signed v2 dependency manifests and passes backend, Flutter, Docker and QEMU VM CI. Merged [PR #150](https://github.com/Anselm04/TrillionAI-TestLab/pull/150) passed [ext4 loopback capacity, ENOSPC pause/recovery and remount qualification on main](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/48459669139). Physical multi-host and intended-volume acceptance, approved production analyzer/manifest-producer binaries and protected signer custody remain open. See the [engineering register](ENGINEERING_COMPLETION_REGISTER.md) and [deferred acceptance register](DEFERRED_PRODUCTION_ACCEPTANCE_REGISTER.md). |
| P1 | Qualify configured Identity account/session/recovery flows and signed native callbacks. The client embeds the pinned shared Identity package; CI builds web, Android debug, iOS simulator and Linux from disposable scaffolding. These checks are not signed store releases or physical-device acceptance. |
| P1 | Execute AppForge's actual selected revision against mapped requirements; the existing checklist alone is not executed evidence. |
| P1 | Qualify the intended hosted deployment, TLS boundary, monitoring, incident response, migration/rollback and dependency update process. |

Passing CI establishes only the specific checked behavior. Physical hardware,
owner enrollment, configured shared accounts and actual production topology
need direct acceptance evidence; they must not be replaced by fabricated values.

## Flutter account configuration

The client defaults to the existing local operator dashboard. To build the
account-enabled product, set `TESTLAB_IDENTITY_ENABLED=true` and supply
`TESTLAB_IDENTITY_ORIGIN`, `TESTLAB_IDENTITY_PUBLISHABLE_KEY`,
`TESTLAB_API_ORIGIN`, `TESTLAB_VERIFICATION_URL` and `TESTLAB_RECOVERY_URL`
as Flutter `--dart-define` build values. Origins and callbacks must be exact
HTTPS addresses registered for the product. These are public configuration;
never embed service-role keys or confidential credentials. Invalid account
configuration displays an unavailable screen, without falling back to a shared
operator token. The shared Identity Flutter package is pinned to commit
`3c5e2525f841e54b057749475ef64093b96afa59`.

Identity owns registration, email verification, sign-in, password recovery,
TOTP verification and session rotation. The product clears its dashboard state
when session events occur, reads the current token for each request and pins
the API origin. TOTP-enrolled users must complete verification before entering
the dashboard. Server grants independently enforce MFA and product access.
No MFA factor or privileged product grant is invented by the client. Configure
and qualify native app/universal links and hosted callback routes for the
intended bundle/package identities before distribution.

## Browser viewport qualification

`createBrowserAccessibilityProfile` accepts an optional `viewport` with
integer CSS pixel `width` and `height` between 240 and 4096. Register a
separate profile for each size. Its contract binds the requested size,
selector declarations and keyboard journey. The collector sets desktop
layout metrics at scale one in the private Chromium session, checks
the actual dimensions before and after the journey, records document
overflow and identifies visible targets whose initial horizontal bounds
extend outside the available width. Each focused target must intersect the
current viewport before its outline can count. The independent browser factory
must reproduce the observation. A changed layout or missing measurement
cannot support a passing report. Comparisons require matching contracts.

Run `TESTLAB_CHROMIUM_BINARY=/absolute/path/to/chromium node --test backend/test/browser-accessibility-profile.test.js`
with a working browser sandbox. The local page uses a 480-pixel control.
At 320 × 640 the fixture reports two findings. At 1024 × 720 the same
control fits. These checks cover CSS layout and a declared keyboard
journey on that fixture. They leave touch input, visual occlusion, other
browser engines, customer navigation and WCAG conformance unqualified.
