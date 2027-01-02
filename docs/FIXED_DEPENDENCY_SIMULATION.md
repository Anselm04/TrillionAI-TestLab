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
