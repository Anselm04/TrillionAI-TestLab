# Fixed native virtual deadline and freestanding ARM artifact

The same repository-owned C11/C++17 deadline state machine is compiled
as an actual native host executable and separately as a freestanding
AArch64 ELF relocatable object. The ARM object's machine, text section,
global native state-machine symbol and absence of unresolved global
dependencies are checked; the object is never loaded or executed.

The host driver runs ten deterministic virtual ticks, two arrivals and
two completion events. An independent arithmetic oracle expects the
baseline to complete in two ticks and the delayed control in three ticks
with two missed deadlines. Actual host trace and exact host/ARM artifact
digests are independently signed and reproduced. The finite completed
outcome model is separately verified by pinned Z3 and TLC, with hidden
miss, false miss and incomplete-operation mutations producing
counterexamples. Virtual time is not wall-clock latency: no physical
embedded hardware, hard real-time scheduler, native customer workload or
production qualification is inferred.

The pinned CPython 3.12.8 profile runs the same fixed virtual tick
contract from a newly compiled checked-hash bytecode artifact and
reproduces the complete native host trace. It does not generate an ARM
object or execute an embedded Python runtime. The baseline and delayed
artifacts, independent arithmetic oracle, signed runtime review and
finite Z3/TLC model retain the same bounded virtual-time scope.

The same two-arrival virtual deadline fixture is now independently
compiled and executed through the pinned native Go and JVM toolchains.
Their host executable/classfile digests and complete observed trace
are signed and replayed against the arithmetic oracle; the finite
Z3/TLC completed-outcome model checks the same deliberate delayed
control. These host-only profiles produce no ARM object and make no
wall-clock or embedded-hardware acceptance claim.

JavaScript and TypeScript also execute the exact fixed ten-tick state
machine on pinned Node. TypeScript is closed type-checked and emitted
to CommonJS; its actual emitted artifact digest is bound to each
observed outcome. Both variants must match the independent tick and
latency oracle, and are included in the finite Z3 and TLC witness
checks. These virtual ticks are not physical real-time measurements.

Dart AOT ELF and a direct deterministic Roslyn managed executable
also run the fixed host-only virtual deadline state machine. The
two completed native artifacts distinguish the two-tick control
from delayed misses and agree with independently checked Z3/TLC
witnesses. No physical real-time, arbitrary managed code or deployment
claim follows.
