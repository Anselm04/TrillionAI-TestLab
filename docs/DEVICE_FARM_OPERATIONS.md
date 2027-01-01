# Device farm operations

Configure TESTLAB_DEVICE_ALLOWLIST with dedicated Android serials and TESTLAB_DEVICE_DB with a protected local SQLite database path. The authenticated GET /device-farm endpoint returns only allowlisted device inventory and lease status. It does not register or allocate devices. The Flutter local dashboard can inspect the endpoint. Keep the API on loopback or behind an authenticated TLS boundary. Unconfigured or unavailable hardware is explicitly reported, not considered verified.

Use loadServiceKey for operator-provisioned Ed25519 key files on separate worker and reviewer service accounts. Private files must be owned by the service account and inaccessible to group and other users. Parent directories must be trusted. Never commit keys or accept paths from jobs. Key rotation, service transport and multi-host orchestration remain outstanding. No paid services are required.

The dashboard is read-only. CI includes Flutter analysis and mocked-HTTP widget fixtures, including Android/iOS inventory filtering, availability/quarantine counts, and clearing stale inventory after an unavailable refresh. These checks do not establish native platform builds, physical device execution or production readiness.

## Durable operator queue and review

Deploy the API, rack workers and reviewer together. A worker configured for the old
challenge protocol cannot use this queue. Stop the previous coordinator before
opening its SQLite files. Use one active coordinator on a trusted host. Only local
operator mode permits submission and cancellation. Identity customers still need
separate profile grants and tenancy qualification.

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
