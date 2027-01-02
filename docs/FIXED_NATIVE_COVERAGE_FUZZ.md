# Fixed native coverage-guided mutation and independent review

Five registered native language fixtures qualify bounded mutation
campaigns on the same small data-frame contract. The JavaScript worker
uses real V8 precise block coverage, deriving fixed statement-start
source positions from the innermost native range (including zero-count
blocks). CPython uses actual line tracing scoped to the decoder. C and
C++ use actual GCC/G++ instrumented executables and the pinned gcov
tool, clearing the coverage data before each case and collecting only
decoder line and branch counts. C/C++ artifact bytes are bound against
changes within each execution, not claimed equal across independent
builds or toolchains.

Two fixed seeds and a 96-case bound each drive unique synthetic input
bytes; each native campaign retains cases with newly observed coverage
and mutates that corpus with deletion, insertion, bit flips,
replacement, extension and optional checksum repair. The independent
declarative oracle evaluates all byte strings, including nine distinct
rejection outcomes and successful total and weighted observations. Native observations record exact input
hashes, result, actual coverage labels and new-coverage counts. The
controller recomputes all gains, rejects duplicate or changed seed
cases, verifies the oracle, and requires both outcomes, all eleven
observed statuses, and a minimum number of actual mutated cases.
Coverage gains are measured, not assumed for every mutation.

Reviewer enrollment pins the source/worker closure, native toolchain
and campaign configuration. A separate reviewer repeats the entire
campaign and signs the exact report digest; durable and whole-system
evidence is invalidated on revocation. The evidence records scoped
LANG-31 and LANG-32 only for JavaScript, Python, C, C++ and Go. There is no
customer source execution, arbitrary-input fuzzing, full branch
coverage, proof of program correctness, live deployment or production
readiness claim.

### Actual Go native coverage

The fifth registered native fixture compiles the same bounded data
contract with pinned Go's native coverage instrumentation. Each
unique fixed or mutated case executes the trusted instrumented
binary with a fresh private coverage directory. The pinned SDK's
compiled `covdata` tool converts the actual counter files; only
positive decoder block coordinates are retained, not the input
driver or runtime library. The controller uses those blocks to
retain the corpus, and an independent declarative oracle matches
all observations. The fixed executable and coverage-tool bytes
are checked for changes during the run. Separate signed replay
reproduces the campaign; no arbitrary source, input or complete
native branch coverage claim is made. Scoped LANG-31/32 now
includes Go.

The pinned JVM fixture uses explicit branch-hit instrumentation in the
fixed native decoder, not a general compiler-native coverage agent.
Both deterministic mutation campaigns run actual Java classfiles and
retain inputs using observed new branch hits; every positive and negative
case is evaluated by the independent declarative oracle. The exact
instrumented classfile digest and all 23 observed branch markers are
independently replayed and signed. This provides scoped Java coverage-led
test generation evidence, not arbitrary application branch coverage.

The TypeScript decoder is a repository-owned closed typed source,
checked with the pinned native compiler and emitted as CommonJS.
The existing fixed V8 campaign supervisor loads that exact artifact
and measures its actual V8 precise block coverage, not the supervisor's
source or an inferred TypeScript coverage map. Two 96-case campaigns
each observed 43 emitted-artifact positions and zero oracle mismatches
in the local controlled qualification. Source, emitted digest and
supervisor digest are bound to the enrolled toolchain, and the signed
review independently reproduces the campaigns. Scope remains fixed
generated data only, not arbitrary submitted-source fuzzing.
