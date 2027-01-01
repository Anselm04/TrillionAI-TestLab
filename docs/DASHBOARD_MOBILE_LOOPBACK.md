# Mobile queue dashboard integration

Run this check explicitly on Linux x86-64 with Node 22.13 or later and
Flutter 3.50.1 on PATH. Start at the repository root. Install dependencies
using the usual trusted package sources before running the loopback test.

```sh
npm ci --ignore-scripts --prefix backend
(cd frontend && flutter pub get)
node scripts/test-dashboard-mobile.mjs
```

The command builds the real TestLab Flutter debug bundle and runs
`frontend/integration/dashboard_mobile_test.dart` in the Flutter test VM.
It is outside the default widget suite. It uses the operator dashboard,
a direct HTTP client, the existing Node API and a fresh SQLite queue.
The harness checks that an incorrect token returns HTTP 401, then uses a
fresh token to load the only registered profile. It checks the displayed
build and flow digests, the submitted definition digest, the assigned job
ID and the queued state. It cancels the job, reads the terminal state
again and verifies that no further poll fires. After the API exits, the
runner independently checks for a single cancelled job with a matching
approval and definition, no device assignment, no review receipt and no
production or deployment authorization.

The fixture in `backend/test/fixtures/dashboard-mobile.mjs` hashes the
compiled Linux Flutter kernel and the Dart harness for the build and flow
fields of a controlled Android queue profile. These artifacts exercise
approval binding only. The rack has no devices and no worker. The test
does not install an APK or qualify Android, iOS, physical devices,
independent execution review, Identity or a production deployment.

The API and rack bind to ephemeral loopback ports. The runner creates
temporary keys and credentials, hands the dashboard a private file,
suppresses child output and removes the fixture on exit. No operator
configuration is required. If a phase fails, check the named phase,
the pinned Flutter SDK, package resolution and loopback availability.
Do not log the handoff file or request headers.
