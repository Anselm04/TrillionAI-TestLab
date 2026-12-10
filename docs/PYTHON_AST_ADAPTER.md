# Python AST adapter — CPython 3.12.8

**Status: parser implementation and CI qualification in progress; not production-qualified.**

## Pinned grammar and runtime

- Grammar source: CPython `v3.12.8/Grammar/python.gram`
- Runtime: CPython 3.12.8 only
- Parser: Python standard-library `ast` module
- Worker: `backend/tools/python-ast-worker.py`
- Node contract: `backend/src/python-ast-adapter.js`
- Grammar source and the corresponding PSF license are vendored under `backend/grammars/python/3.12.8/`

The worker reports SHA-256 digests for its own source, the vendored grammar, the Python executable, the linked Python library when present, and the combined runtime fingerprint. The Node adapter requires an operator-approved toolchain manifest and rejects digest or version drift.

## What is extracted

- AST top-level statement boundaries with UTF-8 byte offsets and line ranges
- Function, class, variable-binding and parameter declarations
- Syntactic name-read references
- Import declarations
- Syntax and encoding diagnostics
- Explicit parse coverage and truncation status

References and imports are deliberately marked unresolved. This adapter does not claim lexical binding resolution, dynamic dispatch resolution, package/environment import resolution, type inference, framework detection, control-flow graphs, data-flow analysis, macro expansion or generated-code mapping.

The source is parsed as data. The worker never imports or executes the submitted program. Only UTF-8 source is accepted in this first version.

## Bounded execution contract

The worker limits source input to 8 MiB, AST traversal to 200,000 nodes, symbols to 100,000, references to 200,000, imports to 50,000 and JSON output to 16 MiB. The Node adapter does not spawn Python on the coordinator host. It requires a trusted `execute` callback and accepts results only when the executor reports successful exit, bounded output, no timeout/truncation, and verified process cleanup.

The requested execution profile is Python `/usr/bin/python3 -I -S -B`, no network, read-only source, no secrets, 256 MiB memory, 10 CPU seconds and a 15-second wall-clock timeout. Those values are a contract for the trusted executor, not proof that an arbitrary callback enforces them.

## Qualification still required

1. Build a pinned CPython 3.12.8 guest image and record its immutable image digest.
2. Wire the adapter to the actual TestLab isolated VM execution and independent reviewer services.
3. Verify the parser worker and grammar digests against the signed toolchain manifest inside that guest.
4. Add adversarial parser fixtures, resource-exhaustion tests and cross-version rejection tests.
5. Qualify Unicode, decorators, async code, type parameters, comprehensions, imports, generated code and malformed/deeply nested input.
6. Extend semantic analysis only when separate tests justify the claim; unresolved evidence must remain visible.

The CI Python job tests the parser worker in an ephemeral runner. That does **not** qualify production VM isolation. Until the Python guest image and trusted executor are qualified, the adapter must remain unavailable to public production workloads.
