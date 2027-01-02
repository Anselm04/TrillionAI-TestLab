# Fixed native concurrency and actual Go race detector

Actual Node worker threads, CPython threads, Java threads and Go
goroutines exercise two admitted synthetic workers. An atomic/guarded
increment preserves both updates. A deterministic barrier forces both
workers to read the same value before writing, producing one lost
logical update. Independent exact result labels require two completed
workers, two versus one final value and zero versus one lost update.
Fresh native toolchain execution and separate signed replay reproduce
those records and artifact digests. This is a logical concurrency fault;
it is not itself a native data-race detector or scheduler proof.

The separate Go fixture actually compiles a race-instrumented native
binary with pinned Go compile/link/asm/cgo executables, runtime race
object and admitted GNU compiler/linker identity. Its atomic control
must exit normally with value two. Deliberately unsynchronized writes
must trigger actual race runtime warning, source-bound diagnostic,
nonzero race-specific exit code 66 and final value one. The
binary is bit-reproducible across fresh private build roots; the
independent reviewer rebuilds and reruns both controls and signs the
exact normalized results. Random diagnostic addresses and goroutine
numbers are not evidence identity. This fixture provides actual race
detection only for the declared case, not general race freedom,
workload isolation or arbitrary customer code execution.

Both fixture classes remain revision/project/toolchain bound,
independently reviewable and revocable. Scoped LANG-11/16 only. No
production deployment, live provider or additional paid service.

## Closed integer abstract interpretation

Actual pinned TypeScript/JavaScript ASTs and the pinned CPython AST
frontend now support bounded submitted integer functions, with exact
source digests and declared safe-integer parameter intervals. The
closed interpreter uses abstract arithmetic transfer, conditional
interval refinement, conservative joins, bounded loop postfixed
points and widening. Potential unsafe integer overflow, coercion,
external calls, unknown names, unsupported control flow and unsupported
syntax anywhere in the closed function are refused. Python ASTs are
normalized only to the same closed integer semantics with exact
original statement attribution, preserving original symbol identities;
neither source nor its normalization is executed.

An independent concrete arithmetic test enumerates many fixed
parameter intervals, coefficients and branch boundaries; known
overflow, unsupported input and nonconverging/returnless behavior
do not become evidence of correctness. Output intervals are
overapproximations under the supplied safe-integer domain and do
not preserve floating-point coercion or signed-zero details.
Termination, general abstract interpretation and arbitrary code
correctness are not proved. Scoped LANG-33 for JS, TS and Python only.

### Independent symbolic interval validation

A separate loop-free branch compiler builds bounded SMT-LIB integer
formulas from the actual admitted JavaScript/TypeScript AST with
internally assigned symbols, never passing user-provided solver text.
The formula guards every intermediate arithmetic result under its
execution path and checks for a counterexample to the declared
safe-integer bounds. Pinned Z3 confirms unsatisfiability for the
observed interval and detects satisfiability for a deliberately
narrowed false interval. Unknown, timeout, a satisfiable violation,
loop syntax and unsupported source remain inconclusive. This is an
independent mathematical check for the admitted loop-free model, not
general source correctness or termination. Scoped LANG-17 for JS/TS.

### Submitted Go integer abstract semantics

The Go 1.27.5 parser and native type checker admit a bounded, closed
single-function int64 subset of actual submitted Go source: known
variables, integer arithmetic, assignment, simple branch and conditional
loop, final return. The normalizer resolves actual type-checked symbols,
refuses nested declarations, imports, type coercion, calls, unknown
names, unsigned and unsupported syntax, and maps each generated
statement to original byte positions (including UTF-8 comments).
The shared abstract interpreter checks declared safe-integer ranges,
joins and widening; this deliberately refuses possible JavaScript-safe
integer overflow even if the Go int64 range could hold it. The Go
source is never executed. A separate compiled fixed Go reference
enumerates the known finite branch case; this is not unrestricted
submitted-code execution, a termination proof or general Go semantics.
LANG-33 remains partial and only this admitted subset is recorded.

For the admitted loop-free Go normalization, a second pinned Z3
mathematical model verifies exactly the safe intermediate arithmetic
and proposed output interval, bound to the original source and
normalization digest. A deliberately too-narrow bound produces a
satisfiable violation and is refused. No arbitrary Go source proof,
loop verification or execution authorization follows; LANG-17 is
recorded as partial only.

### Product submission and independent sample review

A registered closed integer interval sample adapter now connects
JavaScript, TypeScript, Python and Go observations to the existing
protected sample assurance process. The exact enrolled adapter
configuration digest (language, native toolchain pin, parameter
intervals) is included in the signed definition; a changed range
cannot reuse the original attestation. The canonical observation
contains the output interval and bounded original-source statement
trace, with no source execution or general proof claim. Native
worker paths are operator-owned configuration, not submitted data.

The protected staged-intake selector independently reconstructs the
full submission manifest, selects only the explicitly approved
single component and enrolled interval profile, and refuses a
foreign tenant, altered nonselected file, missing authorization or
unsupported language. The existing role-separated workflow can
independently reproduce and sign the selected observation; the
coordinator does not treat the result as a completed customer
execution. Focused cryptographic review exercises all four
languages; the existing hosted OS-account fixture also enrolls the
TypeScript intake and Go worker observations. Real OS-account
qualification is recorded only after its exact hosted run passes.

A distinct trace registration for the closed interval adapter requires
an operator-enrolled expected output interval. Only independently
reproduced abstract intervals entirely within that expected range enter the
existing whole-system requirement trace as
`STATIC_REVIEWED_INTEGER_INTERVAL`, explicitly nonexecuted. An
unsupported or inconclusive source cannot contribute a reviewed pass
or a false reviewed finding: the registered property remains
unresolved. Reused signed evidence is revalidated before coverage
aggregation. A too-narrow bound is inconclusive rather than a false counterexample.
An interval observation without an enrolled expected bound cannot
be registered as a whole-system reviewed check, and no correctness
claim follows.

The native C11 and C++17 fixed profiles execute two actual POSIX threads
against an atomic counter. Both the passing atomic increment and the
deliberate lost-update control use atomic operations; a barrier ensures
that both loads occur before either store, so the negative control does
not introduce an undefined native data race. Both threads must join.
The exact executable, enrolled compiler arguments and loaded-library
component digests are bound to independent signed replay; runtime library
identity is checked before and after execution. This does not claim a
race-detector result, arbitrary concurrency correctness, isolation of
hostile source, or production-real-time qualification.

The separate finite completed-outcome model uses the two actual C/C++
thread observations as transition witnesses, checks the complete
six-transition reachable projection, and independently checks the
declared invariant with the pinned Z3 and TLC engines. Three mutations
(guarded update lost, lost update hidden, worker completion missing)
produce counterexamples and fail implementation comparison. This models
completed fixed outcomes rather than arbitrary interleavings or
scheduler behavior; no proof of native race freedom is inferred.
