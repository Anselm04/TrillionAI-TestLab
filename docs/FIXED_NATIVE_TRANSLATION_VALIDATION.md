# Fixed native compiler transformation validation

For C, C++ and Go, the repository-owned finite integer computation is
compiled using unoptimized and optimized profiles. The actual executable
artifacts run all 256 ordered pairs in the complete declared [0,15] x
[0,15] domain. Native results must match the independent closed-form
BigInt oracle; artifact digests must differ between the baseline and
optimized builds. A deliberately changed optimized source produces
exactly one discrepancy at (7,11), demonstrating sensitivity to drift.
The computation uses bounded unsigned arithmetic and does not contain
undefined signed overflow. No arbitrary user source or input is admitted.

A separately registered authority-enrolled native fixture binds source,
configuration, compiler enrollment, project and revision. A distinct
reviewer independently compiles and reruns the full domain, with exact
artifact and output digests required for durable signed evidence.
Revocation follows the common native fixture assurance path.

This is scoped LANG-16/45 translation evidence for the specified finite
function and toolchain profiles only. It does not prove compiler
correctness, arbitrary program equivalence, all architectures or a full
runtime/supply-chain trust closure. No customer execution or production
deployment is authorized.

An additional pinned Z3 bit-vector query proves the declared unsigned
recurrence equivalent to its closed form on this domain and independently
finds satisfiable disagreement for the deliberate mutation. The proof
requires the exact validated native C observation digest and records the
known counterexample and both query digests. It proves the fixed model,
not compiler correctness; no arbitrary SMT-LIB is accepted.

## Independent commercial recovery correction in the same batch

The inactive sandbox reconciliation path formerly returned a review-required
status without inspecting structural journal pairing when the external
collector/reviewer keys were absent. A deliberately altered transaction
link in an authenticated backup's restored copy reproduced this false
local match. The read-only reconciliation now checks normalized stored
body, digest, scope, signature encoding, event/transaction links and
counts before reporting that review is required. Cryptographic authority
still requires both independent keys; a merely well-formed but invalid
signature cannot authorize settlement or deletion. The regression
covers a mismatched link, corrupt digest, invalid signature encoding,
and review-required on syntactically valid unverified signatures.
No real provider or money is involved.

The mixed whole-system property fixture requires both a numerical and a
translation component, each with its own signed native replay and
current authority manifest. Revoking either component leaves the
property unresolved and cannot be masked by the other passing fixture.
No additional customer execution or global whole-system pass is implied.

## CPython optimization profile

The fixed Python source now compiles as checked-hash CPython 3.12.8 bytecode
at optimization levels 0 and 2, using a pinned native runtime and library
inventory. A trusted native disassembly check confirms assertion and
docstring retention in the baseline and removal in the optimized form.
Only the just-produced, header-checked fixed bytecode is decoded and run.
Every one of the 256 fixed integer input pairs is observed in both
variants; the deliberately changed output at (7, 11) remains independently
detectable. The exact domain stays within unsigned 32-bit bounds, allowing
the separately pinned Z3 fixed recurrence check to verify the declared
closed form and identify the mutation. The signed runtime review replays
both artifact and observation identities; revocation invalidates the
stored report. None of these checks is general compiler correctness,
arbitrary Python source execution or production authorization.

## JVM interpreter versus actual level-4 native compilation

Pinned JDK21 compiles the exact repository-owned classfile. The baseline
runs with the interpreter only; the same classfile is independently
executed with the JIT in compile-only mode for the declared transform
method. Native JVM compilation diagnostics must confirm level-4
compilation of that method, while interpreter output must contain no
such compile event. Raw timing/compilation identifiers are not
represented as reproducible machine-code bytes.

The complete 256-input domain matches the independent closed-form
oracle in both modes. The deliberately changed source creates a different
classfile and exactly one output mismatch. Exact classfile, native mode,
result and scope are independently signed and replayed. The same bounded
Z3 recurrence model is checked for the actual Java signed integer domain
within safe bounds. This is scoped optimizer behavior, not a general
JIT correctness or architecture proof.

## V8 interpreter versus actual TurboFan optimization

The fixed JavaScript transform runs in independent Node processes: a
jitless baseline, a native optimizer process, and a deliberately modified
control. Native optimizer diagnostics must identify completed TurboFan
compilation of the exact transform; a deoptimization invalidates the
optimized observation. Both valid modes match all 256 independent bounded
integer oracle cases; the changed transform must differ at the declared
input. The pinned Z3 recurrence separately checks the bounded domain.
The signed runtime review binds source, toolchain and observed outcomes.
This does not establish arbitrary JavaScript correctness or permit
customer code execution.

The V8 native finite-domain values now use an exclusive, read-only,
bounded trace file distinct from the process diagnostic streams. The
independent reviewer observed sporadic malformed finite-domain rows
when diagnostics and runtime values shared the process output collector.
Separating them retains strict native optimizer diagnostics and exact
ordered 256-row validation. Six successive independent signed replay
checks and deliberate changed/truncated trace controls passed locally.
