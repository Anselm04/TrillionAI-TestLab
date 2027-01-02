# Fixed native coverage-guided mutation and independent review

Four registered native language fixtures qualify bounded mutation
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
declarative oracle evaluates all byte strings, including seven
rejection classes and empty/length/weight controls, and successful
total and weighted observations. Native observations record exact input
hashes, result, actual coverage labels and new-coverage counts. The
controller recomputes all gains, rejects duplicate or changed seed
cases, verifies the oracle, and requires both outcomes, all eleven
observed statuses, and a minimum number of actual mutated cases.
Coverage gains are measured, not assumed for every mutation.

Reviewer enrollment pins the source/worker closure, native toolchain
and campaign configuration. A separate reviewer repeats the entire
campaign and signs the exact report digest; durable and whole-system
evidence is invalidated on revocation. The evidence records scoped
LANG-31 and LANG-32 only for JavaScript, Python, C and C++. There is no
customer source execution, arbitrary-input fuzzing, full branch
coverage, proof of program correctness, live deployment or production
readiness claim.
