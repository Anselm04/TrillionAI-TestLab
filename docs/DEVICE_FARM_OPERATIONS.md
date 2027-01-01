# Device farm operations

Configure TESTLAB_DEVICE_ALLOWLIST with dedicated Android serials and TESTLAB_DEVICE_DB with a protected local SQLite database path. The authenticated GET /device-farm endpoint returns only allowlisted device inventory and lease status. It does not register or allocate devices. The Flutter local dashboard can inspect the endpoint. Keep the API on loopback or behind an authenticated TLS boundary. Unconfigured or unavailable hardware is explicitly reported, not considered verified.

Use loadServiceKey for operator-provisioned Ed25519 key files on separate worker and reviewer service accounts. Private files must be owned by the service account and inaccessible to group and other users. Parent directories must be trusted. Never commit keys or accept paths from jobs. Key rotation, service transport and multi-host orchestration remain outstanding. No paid services are required.

## Reviewed operator submissions

The dashboard's inventory view remains observational. Local operators can
also load registered Android and iOS profiles via `GET /mobile-jobs/profiles`.
This requires both mobile permissions. The route exposes profile ID,
platform and three SHA-256 digests. It never accepts a client-supplied build,
shell command, device ID or file path. Inventory presence alone does not
authorize jobs. Identity sessions have no operator approval controls and
cannot call the operator profile catalog.

Select a profile, compare its build and flow digests with the approved
artifacts and explicitly queue the test. The dashboard sends `profileId`,
`definitionSha256` and a random 32-character lowercase hex `requestId` to
`POST /mobile-jobs`. The definition covers both digests, platform, profile
ID and both signing authorities. Retrying an uncertain request within the
same dashboard session reuses its ID. The durable operator queue returns the
original job, including a terminal cancellation, and refuses retargeting.
Existing operator scripts that supply only a profile ID do not have this
retry guarantee. Retain the mobile database during recovery.

A full queue (100 queued or running jobs) refuses new submissions while
allowing an exact replay. Save the job ID to inspect it after reconnecting.
Polling and cancellation check the same job, profile and definition.
`CANCEL_REQUESTED` means the outcome and cleanup are uncertain. Preserve
device quarantine until operator inspection. A reviewed receipt establishes
only the scoped execution observation. CI exercises loopback transport and
offline artifacts. No production rack or physical device is implied.

## Managed Identity enrollment

The managed queue is opt-in for approved, controlled builds. Retain the
rack and reviewer settings below. Use a new mobile queue file for this mode.
Its persisted mode blocks reopening it as an operator queue. Keep the rack,
queue, API, device lease and VM databases separate, including their SQLite
sidecars and supervisor locks. Stop both listeners before copying state.

1. Use [managed Identity grants](PRODUCTION_READINESS.md) with a private
   `TESTLAB_API_DB`, `TESTLAB_ACCESS_GRANTS_FILE`,
   `TESTLAB_IDENTITY_SESSION_REVOCATION=1` and `TESTLAB_MANAGED_MOBILE_JOBS=1`.
2. Add `tenantId` and `project` to each registered mobile profile. Use a
   unique profile ID. Register at most 500 profiles per tenant or 500 total
   in operator mode. The definition digest binds these fields, the build,
   flow, platform and signing authorities. Never accept a path or bearer
   supplied by a build as configuration.
3. Give the approved subject both `mobile:read` and `mobile:submit` in a
   grant for the same tenant and project. Require an active AAL2 session.
   The API advertises `supportsManagedMobileJobs` only when the caller
   can see at least one matching profile.
4. Inspect `GET /managed-mobile-jobs/profiles`. Confirm the digests before
   sending exactly `profileId`, `definitionSha256` and `requestId` to
   `POST /managed-mobile-jobs`. Reuse that request ID for a retry.
   Read `GET /managed-mobile-jobs/<id>` or send an empty JSON object to
   `POST /managed-mobile-jobs/<id>/cancel`. A different subject cannot
   read or cancel that job even with access to the same project.

After reconnecting, `GET /managed-mobile-jobs/recent/<definitionSha256>`
lists up to ten jobs for the same Identity subject and currently authorized
profile definition, newest first. The server rechecks each job and its
stored receipt before returning a reviewed result. It withholds the list
if the API owner index is incomplete. Retry the original submission with
the original request ID to repair an interrupted index update. Use the
exact job ID for older jobs. Profile rotation can hide historical jobs.
Retain their records for independent inspection.

The default limit is ten queued or running jobs per tenant across all
subjects and profiles. `TESTLAB_MOBILE_TENANT_LIMIT` accepts an integer
from 1 to 100. The global ceiling stays at 100. An exact retry remains
available when full. HTTP 429 refuses new work without creating a job.
Queue capacity does not authorize reuse of a quarantined device.

The single durable limit of 60 requests per minute per tenant still
applies. Managed mode stops ordinary requests at 48 to reserve capacity
for cancellations until 58 and session revocation until 60. Respect
`Retry-After` on rate-limited requests.

Both queue ownership and the API index must be durable before dispatch.
If admission loses its response, retry the same approval to recover its ID.
The scheduler checks grant scope, original session expiry, local revocation
and API ownership when polling and again after requesting a challenge.
A failed check blocks dispatch. A new session cannot reactivate expired
authority. Check for an uncertain lease and quarantine before resubmission.
A local revocation cannot physically stop an already dispatched device.

The HTTPS, private rack and reviewer integration test in
`backend/test/managed-mobile-api.test.js` uses a local Identity provider
fixture and signed offline artifacts. This path has no mobile credit
settlement or paid activation. Live Identity, physical devices, production
isolation, actual cleanup, credential custody and incident recovery still
require independent qualification.

## Durable queue and review

Deploy the API, rack workers and reviewer together. A worker configured for the old
challenge protocol cannot use this queue. Stop the previous coordinator before
opening its SQLite files. Use one active coordinator on a trusted host. Local and
managed modes use distinct queues and routes. Use the operator submission
example below only for a local queue.

* Set `TESTLAB_RACK_DB` and `TESTLAB_MOBILE_JOB_DB` to distinct absolute SQLite
  paths in canonical owner-only directories outside the workspace under test.
  Existing files must be single-link, private and owned by the API user.
* Set `TESTLAB_MOBILE_PROFILES` to an array of objects containing `id`, `platform`
  (`android` or `ios`), `buildSha256` and `flowSha256`. These lowercase digests
  must match the approved APK and compiled Maestro/Appium plan or the iOS
  artifact and XCTest plan. Supply `TESTLAB_RACK_HOSTS` as an array of
  `{host,token,devices}` registrations with `{id,platform}` device entries.
  Use separate random 32-byte tokens encoded as lowercase hex.
* Pin distinct Ed25519 public keys on the coordinator using absolute PEM paths
  in `TESTLAB_WORKER_PUBLIC_KEY` and `TESTLAB_REVIEWER_PUBLIC_KEY`. Each queue
  uses one worker signing identity and one reviewer identity. Keep private keys
  only in their respective services. Use `TESTLAB_SCHEDULER_TOKEN` on the
  coordinator and reviewer. Remove it from all workers. The worker uses its
  own rack token and `TESTLAB_REVIEW_WORKER_TOKEN` for the separate review
  endpoint. Use operator-managed authenticated encrypted tunnels outside the
  loopback host. The reviewer needs access to the preserved artifacts.
* Submit `{"profileId":"<registered id>"}` to `POST /mobile-jobs`. Poll
  `GET /mobile-jobs/<job id>`. Send `{}` to `POST /mobile-jobs/<job id>/cancel`.
  Queued work becomes `CANCELLED`. Active work becomes `CANCEL_REQUESTED`
  and loses its completion token immediately. This records intent only.
  Inspect the actual device, process termination and cleanup before maintenance.

An authenticated worker poll leaves queued jobs in place if the host has no
ready, approved devices. The rack lease connects a single worker claim and
fence to a device. The coordinator requests a reviewer challenge bound to the
job UUID, device, build and flow. A missing device, invalid claim, cancellation
or expired lease rejects the worker heartbeat and requests runtime abort.
The 10-second worker heartbeat refreshes the 30-second dispatch deadline.
It does not extend the five-minute rack lease. Expiration is evaluated on
coordinator access. Restart blocks running work and prevents replay of queued
work with changed or missing registered definitions.

Before accepting cleanup and returning hardware to service, the coordinator
requires the worker attestation and independent signed review for this exact
dispatch. Missing receipts and rejected cleanup quarantine leased hardware.
The queue rechecks stored signatures and context on read. Older reviewed rows
without a bound receipt are reported as blocked. Preserve the original database
for audit. A valid receipt establishes evidence acceptance at review time.
Checks for ongoing artifact availability, assertion-level correctness,
source-to-build provenance and physical host isolation remain separate.

Run `node --test test/mobile-*.test.js test/rack*.test.js` from `backend`.
The loopback tests use offline artifacts and ephemeral signing keys. They do
not establish emulator, simulator or physical hardware qualification.

A SQLite supervisor lock prevents a second local coordinator from declaring
the active queue interrupted. Keep the lock file alongside its database.
Appium uses a separate cleanup deadline (15 seconds by default), even after
an action reaches its deadline. The driver must return a null WebDriver value
for DELETE and a boolean for visibility checks. Missing acknowledgements and
malformed responses cannot support successful execution.
