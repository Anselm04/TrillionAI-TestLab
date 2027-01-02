# Native C/C++ submitted include closure

For a bounded closed submitted manifest (64 files, 256 KiB), the pinned
Clang preprocessor independently enumerates the actual transitive
dependency set of each file using dependency-only mode and no system
include directories. The directly declared quoted include edges must
agree with the compiler's complete transitive set in two private,
independent source materializations. Each file is bound to its supplied
SHA-256 and the exact revision. Missing, duplicate, cyclic, external or
conditional includes, macro directives, alternative directive syntax
and unsafe paths are refused, not guessed.

A comparison observes both exact revisions and reverses both verified
graphs to identify the conservative recheck set. Removed headers and
removed direct edges therefore still invalidate their previous owners.
Independent signed sample review binds the manifest and native closure;
changed manifests cannot reuse old receipts. This is an advisory
incremental dependency observation only, not full semantic or proof
invalidation or authorization to reuse cached evidence. No submitted
source is executed, linked, or emitted as binary.
