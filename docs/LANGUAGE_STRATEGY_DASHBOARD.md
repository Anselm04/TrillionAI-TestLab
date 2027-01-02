# Language strategy dashboard

The existing Flutter dashboard now uses the backend's registered
language catalog and exact-revision verification strategy routes.
The operator selects a language, one of the eight supported goals, and
a 64-character source revision SHA-256. This is advisory source-linked
planning only. It does not start jobs, grant credits, authorize a plan,
install tools or assert product readiness. The client strictly checks
the returned language, goal, revision, stage sequence and disposition,
candidate identity and non-authorizing flags. An invalid or stale
response cannot be presented as a valid plan. A change of account or
local scope discards in-flight results.

LANG-01's existing bounded identification evidence now carries
an explicit partial planning profile identity, which was previously
missing although the underlying implementation already existed.
The backend strategy tests and pure Dart interoperability check
exercise all 47 registered languages and 376 actual backend goal
combinations. Flutter widget tests cover valid selection, no request
on malformed revision, refusal of unsafe response and stale scope.
The existing hosted Flutter job runs the actual backend/Dart contract
and widget tests.

The dashboard also respects the backend's direct Node execution
capability. The account view no longer presents the operator's arbitrary
workspace-run control when managed isolation or absent enrolled access
makes that route unavailable. An explicitly enrolled direct account
uses the approved project ID label; the API still independently checks
the exact project and permission before every request. The local
operator keeps the existing workspace workflow.

A separate authenticated read-only language-requirement endpoint exposes
one selected language's exact 50-cell registered trace. The dashboard
reconstructs status counts from those cells, rejects mismatched totals
or language and refuses any customer-run or production-ready claim.
The Dart contract check now includes all 2,350 existing registered
cells in addition to every advisory goal. No additional test execution
or access to another tenant is implied.

Local qualification now uses the exact Flutter 3.50.1 tag and pinned
Identity commit. The application lock file preserves the resolved
package versions and hosted artifact hashes; the pinned Flutter
test and platform-build workflows enforce it without upgrading
packages. The dashboard transport also limits response bodies and
applies the same wall-clock deadline across headers and streamed body
decoding. A stale account/origin response is refused for every API
view, not just mobile jobs. The pinned local Flutter analyzer reports
no errors or warnings and all 82 widget/unit tests passed.

The locally executed Flutter/Node loopback mobile integration also
queued, read, and cancelled a reviewed job before dispatch; no device
ran. This verifies the transport change against the existing actual
API, not physical rack or production readiness.
