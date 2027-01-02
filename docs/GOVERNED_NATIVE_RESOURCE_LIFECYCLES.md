# Governed native ABI and resource lifecycle suites

The fixed trusted cross-runtime ABI programs now include actual native
resource-lifecycle observations through Python, Dart, C# and Java JNI.
A private native handle counter models one resource, with actual managed
try/finally cleanup, exception cleanup, deliberately leaked counter,
stale handle and double release rejection, and wrong oracle control.
Only repository-owned immutable fixture code is executed. This is a
native synthetic resource/lease, never a real OS or customer resource
leak, network transaction, or general memory/lifetime proof.

A separately registered native trusted-runtime profile now independently
reproduces the full ABI and resource control suite for each of the four
runtimes (ten controls for Python, Dart, C#, nine for Java). It consumes
only the enrolled language and immutable fixed cases, not caller source.
The enrollment binds exact toolchain, revision, source/worker closure,
fixture suite/oracle, protected project, test/environment and reviewer
identities. Both distinct existing adapter-governance authorities sign
the exact manifest. The active trusted-fixture scope is evidence and
policy enrollment, not a grant to execute arbitrary source or proof of
physical worker isolation.

A separate reviewer process is provisioned with the exact enrollment and
its own protected Ed25519 key, independently reproduces all native
controls, and signs the exact report digest with context and active
manifest identity. The reviewer entry point is
`backend/tools/review-fixed-native-runtime.mjs` and accepts only context
and active manifest digest, from an owner-only configuration containing
the fixed enrollment and private reviewer key. Never commit real keys.

The existing project-bound DurableExecution journal verifies the receipt,
retains the actual report and refuses unavailable, mismatched, unsigned,
revoked or stale evidence. Fixed native runtime results participate in
whole-system reviewed property cycles with explicit
`TRUSTED_NATIVE_ABI_RESOURCE_FIXTURE` evidence kind,
`executedTrustedFixture: true`, `executedCustomerSource: false`.
Revalidation at the assessment boundary prevents cross-component
revocation from appearing as a current pass. Historical receipt and
runtime state are not rewritten. No universal whole-system assurance.

Local qualification used actual independent reviewer processes with
distinct disposable keys, real native ABI/resource observations, durable
journal reopen, revoked/tampered receipt controls and an actual scoped
whole-system Python/C fixture cycle with no duplicate work on review.
This is same-host, disposable qualification only; production independent
host and operational key custody are still separate.

Integrated backend regression: 1,520 passed, 78 gated, zero failed.
