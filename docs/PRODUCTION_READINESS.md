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
Permissions are `runs:read`, `runs:submit`, `mobile:read`, `mobile:submit`, and
`farm:read`. No account, grant, credential, MFA enrollment or approval is created
automatically. Grants come from trusted operator configuration, never client
input or user-editable account metadata. Email confirmation is required.

Every token is checked with the pinned provider's `/auth/v1/user` endpoint,
subject, issuer, audience, role, expiry and optional MFA assurance. Provider
outages fail closed. The product never accepts a Supabase service-role token
as a customer session. Provider access-token expiry still bounds provider
session revocation; this integration does not promise immediate global JWT
revocation. Product grant removal takes effect on API restart. Configure short
provider token lifetimes and requalify account lifecycle behavior before launch.

The durable database binds run IDs to tenants and applies a hard 60-request
per-minute tenant admission limit across restarts. Unknown or another tenant's
reports return 404. Pre-existing unowned reports are not exposed in Identity
mode. HTTP header/body/request/connection admission limits are also enforced.
These limits do not constitute a customer billing or metering implementation.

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
a qualified arbitrary-code execution service. Existing mobile/Testkube submit
routes remain operator-only until their profile grants and tenant evidence
ownership are integrated. Do not bypass these restrictions to launch.

## Outstanding acceptance gates

| Priority | Remaining engineering or direct acceptance |
| --- | --- |
| P0 | Complete hostile-repository VM execution, bounded input/output transport and independent isolation/teardown qualification. |
| P0 | Integrate durable execution, cancellation, signed independent evidence and tenant ownership as one customer workflow; local checksum reports are not signed independent verdicts. |
| P0 | Complete product access lifecycle, durable entitlement/usage accounting and hard per-customer worker/storage budgets before commercial activation. |
| P0 | Prove backup restoration, external evidence checkpoints, retention/deletion policy and recovery on the intended protected storage. |
| P1 | Connect qualified browser, Flutter, API/database, security, accessibility and resilience collectors; do not advertise helper modules as complete adapters. |
| P1 | Execute signed Android/iOS builds on dedicated devices and macOS hosts; validate callbacks, key rotation, recovery and worker/reviewer separation. |
| P1 | Qualify HCIE end to end on real large repositories, including incremental invalidation, distributed workers and measured resource/capacity bounds. Existing local durable modules must be reused. |
| P1 | Complete production Flutter builds and embedded Identity account/session/recovery flows. |
| P1 | Execute AppForge's actual selected revision against mapped requirements; the existing checklist alone is not executed evidence. |
| P1 | Qualify the intended hosted deployment, TLS boundary, monitoring, incident response, migration/rollback and dependency update process. |

Passing CI establishes only the specific checked behavior. Physical hardware,
owner enrollment, configured shared accounts and actual production topology
need direct acceptance evidence; they must not be replaced by fabricated values.
