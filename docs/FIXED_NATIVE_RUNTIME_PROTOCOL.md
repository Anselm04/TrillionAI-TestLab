# Fixed native runtime resource protocol monitor

The native C11/C++17 fixture performs real private file open, one-byte
read, close and descriptor-release checks. Explicit guards refuse a read
before acquisition, duplicate open, duplicate close and read after close.
Cancellation releases the actual descriptor. The deliberately changed
trace omits the release event while still closing the native descriptor,
so the negative control does not leave a resource leak.

An independent bounded monitor reconstructs the resource lifecycle from
the full ordered operation/result trace, refusing incomplete, out-of-order,
unexpected or contradictory evidence. The expected missing-release
control must be rejected, and the six complete scenario traces must match.
Separate signed native replay binds the source, exact compiled artifact,
revision and trace; revocation invalidates stored evidence. This is
scoped trusted-fixture runtime verification, not arbitrary workload
instrumentation or production resource safety.

The same scoped resource protocol now runs in actual pinned Go and JDK
runtimes. Go checks the closed file handle rejects a subsequent metadata
query, and Java checks the actual FileChannel reports closed after release.
Both retain the exact seven independent monitor controls, the explicit
missing-release trace with actual cleanup, and signed independent replay.
The native resource-lifecycle observation supplies partial resource
analysis (LANG-10) as well as runtime testing and trace verification;
it does not establish general memory ownership.
