# Native local dependency fault simulation

The fixed internal fixture launches actual Node, CPython, Java and Go
clients against a disposable HTTP loopback endpoint, with no live
provider, service URL, arbitrary source, credentials or external
network request. Eight independently specified controls exercise
a normal response, malformed JSON, wrong value type, stale revision,
upstream unavailability, refused redirect, body budget and deadline.
Each requires exactly one request and no unintended route. Java uses
the deliberately fixed JSON response grammar, not general JSON
conformance; the endpoint is controlled and the source, fixture and
native toolchain are pinned. Compiled fixture artifacts are checked
before and after use and bound to exact independent replay.

A dedicated registered native review suite has a separate profile,
authority-enrolled toolchain and project/revision, and distinct
reviewer process that recreates all synthetic requests independently.
Durable exact signed observations enter the scoped whole-system
property trace and are revalidated against revocation. Historical
receipts do not authorize new execution.

The finite local response policy relates forty reachable bounded
transitions for each of four actual native implementations to
observed response outcomes. The native Z3 and TLC solvers check the
declared invariant, with four known faulty alternatives (stale
acceptance, retry after failure, redirect follow and oversize
acceptance). Only the fixed stateless response space is modeled, not
general service fidelity or network reliability. Scoped LANG-16/17/40
only. No production readiness, payment, deployment or arbitrary
customer execution is authorized.

The Go compiler initially produced different executable digests from
two disposable temporary paths despite matching observed behavior.
The fixed module identity, private per-run cache, trimpath and
explicit build-ID removal make the actual independent builds byte
identical; the signed report does not discard this discrepancy.

The fixed .NET 8 C# client now independently exercises all eight
registered loopback cases. It is compiled with pinned Roslyn and the
exact framework/runtime inventory. The actual HttpClient refuses
redirects, disables proxies, uses one bounded cancellation token for
headers and body reads, and reads at most 1,025 bytes before classifying
oversized content. It validates exact JSON schema and declared revision,
and the fixture observes exactly one request. Independent signed replay
and the existing finite eight-action policy check retain the real
C# results, never contacting an external service or granting production
access.

The pinned PHP native client uses one strictly bounded local HTTP/1.0
socket request, no redirect following or retry, and a monotonic
deadline across header/body reads. It refuses oversized headers,
unadmitted transfer encoding and body bytes beyond the fixed limit.
The eight existing fault cases produce exact schema/revision,
unavailable, redirect and timeout classifications, independently
replayed and tied to the same finite formal policy. Its raw HTTP profile
is a fixed synthetic loopback fixture, not a general HTTP implementation.

The fixed C11 and C++17 native clients now connect only to the disposable
loopback fixture port using bounded POSIX sockets. Requests, header and
exact body lengths, response bytes and timeout are bounded; a redirect is
not followed. The synthetic server explicitly advertises its body length
for every non-timeout response. The native clients classify the exact
eight registered response controls, not an arbitrary HTTP or JSON
implementation. Independent signed replay pins the compiled executable
and one-request/zero-unexpected-request evidence. The same observed
response policy also supplies the finite 40-transition Z3/TLC model
and deliberate stale acceptance, retry, redirect and oversize
counterexamples. No external provider, customer source or production
network qualification is claimed.

The ninth client is a closed TypeScript HTTP contract, compiled to
CommonJS and syntax-checked before native Node execution. The fixed
client uses only the disposable loopback endpoint, caps response bytes,
refuses redirect following, and checks the timeout and all eight
response scenarios with a single observed request each. Its emitted
artifact digest is validated; independently signed review and finite
Z3/TLC witnesses remain scoped to the same local scenarios.
