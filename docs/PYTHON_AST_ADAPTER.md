# Python AST adapter — CPython 3.12.8

**Status: parser implementation and isolated guest qualification being added; not production-qualified.**

## Pinned grammar and runtime

- Grammar source: CPython `v3.12.8/Grammar/python.gram`
- Runtime: CPython 3.12.8 only
- Parser: Python standard-library `ast` module
- Worker: `backend/tools/python-ast-worker.py`
- Node contract: `backend/src/python-ast-adapter.js`
- Grammar source and the corresponding PSF license are vendored under `backend/grammars/python/3.12.8/`

The worker reports SHA-256 digests for its own source, the vendored grammar, the Python executable, the linked Python library when present, and the combined runtime fingerprint. The Node adapter requires an operator-approved toolchain manifest and rejects digest or version drift. The AST parser is CPython's parser compiled into that exact, hash-pinned interpreter; the vendored `python.gram` is a fingerprinted upstream grammar reference, not a grammar file dynamically loaded by `ast.parse`.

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

The worker limits source input to 8 MiB, AST traversal to 200,000 nodes, symbols to 100,000, references to 200,000, imports to 50,000 and JSON output to 384 KiB. The Node adapter does not spawn Python on the coordinator host. It requires a trusted `execute` callback and accepts results only when the executor reports successful exit, bounded output, no timeout/truncation, and verified process cleanup.

The requested execution profile is Python `/usr/local/bin/python3 -I -S -B`, no network, a read-only ISO source mount, no secrets, UID/GID 1000, 256 MiB memory, 10 CPU seconds and a 15-second worker wall-clock timeout. The QEMU host process has a separate bounded timeout and must confirm process-group cleanup. The executor persists an integrity-checksummed TestLab execution report. The current `sealReport` checksum is not a cryptographic signature or proof of trusted execution.

## Isolated guest implementation

The staged VM implementation adds a CPython 3.12.8 Alpine guest, read-only source ISO, no virtual network device, an unprivileged parser child, CPU/memory/file/process limits, bounded serial output, QEMU process cleanup checks and durable execution reports. The build script resolves the Python base image to an immutable digest and records kernel, initrd, worker, grammar and runtime fingerprints. The end-to-end VM test feeds actual parser output into both the semantic evidence contract and grammar-aware HCIE chunk store.

The worker and reviewer sample accounts can each boot that guest for one immutable file. The coordinator does not start Python and does not hold the sample signing keys. Toolchain approval uses a separate public key. Per-run guest report identifiers are not part of the compared parse. A syntax error can be independently agreed without becoming a pass. Name resolution, type checking, semantic analysis, runtime verification and formal verification remain unperformed. The signed decision is `NOT_CERTIFICATION`.

The input ISO stores source bytes at a fixed path. A one-file manifest contains
the logical repository path, revision, byte count and source hash. The guest
recomputes the manifest digest and returns it in the execution receipt. The
execution report records the process outcome and parser outcome separately.

## Qualification still required

1. Complete the new QEMU Python guest build and end-to-end CI qualification on the pinned Ubuntu 24.04 runner.
2. Enroll the production signing authority and approve the intended guest manifest.
3. Enroll a production signing authority. The sample worker and reviewer re-parse in separate accounts with ephemeral test keys; that is not an owner signature.
4. Add adversarial parser fixtures, resource-exhaustion tests and cross-version rejection tests.
5. Qualify Unicode, decorators, async code, type parameters, comprehensions, imports, generated code and malformed/deeply nested input.
6. Extend semantic analysis only when separate tests justify the claim; unresolved evidence must remain visible.

The Python unit tests and VM integration test are qualification evidence, not a production certificate. Until the signed toolchain, independent reviewer and all required language adapters are accepted, the adapter must remain unavailable to public production workloads.

## Submitted module paths

`resolveSubmittedPythonImports` consumes the Python AST adapter results for one revision and a caller-selected source root. It matches absolute and relative module declarations against submitted Python files and regular packages, including each package initializer. Ambiguity, incomplete parser evidence, namespace packages and modules absent from the submitted set leave unresolved edges. Its observations cover module paths. Imported members, runtime import hooks and the installed environment remain unevaluated. The resolver behavior is `b19c4ef7f878a17044b88f6bd10f3e1edb506c79`. Backend job `backend-tests` in run [48946041420](https://github.com/Anselm04/TrillionAI-TestLab/actions/runs/48946041420) passed both fixtures. That run checked out `c348419ccfd91930f580daa5f272af3bde2a9254`, which does not change the resolver. It is not a QEMU guest and not catalog semantic analysis. LANG-08 stays open.

## Signed toolchain enrollment

Set `toolchainTrust` and `toolchainApproval` on the VM executor for enrolled use. An approval from `signPythonToolchainApproval` binds the approved guest image, kernel, initrd, parser, grammar and runtime hashes. The executor checks the enrolled operator public key and rejects changed, expired or revoked approvals. Deploy changes to the protected revoked-ID list before accepting further work. The pinned VM fixture exercises the signature check using a disposable test authority. Physical key custody and independent production enrollment remain distinct gates.

## Static test declaration candidates

`backend/src/python-test-discovery.js` projects CPython 3.12.8 AST reports into
a list of candidate declarations. Use `discoverReviewedPythonTests` with the
trusted isolated sample runtimes, observations and source buffers for a single
revision. The coordinator checks capacity, cancellation and the stored worker
and reviewer evidence for each input before projection. The lower-level
`discoverPythonTestDeclarations` accepts parser data directly and provides no
identity or attestation checks.

An explicit `import pytest` admits top-level `def test_…` functions in
`test_*.py` and `*_test.py`. In `test*.py`, an explicit `import unittest` or
`from unittest import TestCase` admits immediate `test…` methods on classes
with that single base. Both profiles allow simple import aliases. Results
include module names, paths, source hashes, half-open UTF-8 byte ranges and
one-based start and end lines. Function names and source text stay local.

The projection accepts up to 32 files of 1 MiB each and 4 MiB in total.
`SCANNED` covers only this syntax profile. A file with no recognized import
can have an empty candidate list even when a runner would collect tests.
Decorators, module-level reassignment, mixed frameworks in a module,
unmodeled class bodies and incomplete parser results yield `INCOMPLETE`.
More than 256 declarations yield `TRUNCATED`. Both outcomes withhold all
file results. Conflicting evidence, including changed source, revision,
scope or dependency identities, prevents an observation.

The pinned worker reproduces the stored fixtures in
`backend/test/python_ast_worker_test.py`. Separate-account replay and
altered-bundle rejection require the Python guest environment in
`backend/test/isolated-sample-assurance.test.js`. This profile leaves package
identity, dynamic collection, test execution and coverage unverified.

## Reviewed import declarations across submitted files

[reviewPythonImports](../backend/src/python-import-review.js) takes a
schema 3 semantic bundle, the coordinator's expected tenant, run,
revision, inventory, policy and bundle digests, a source store, normalized
parser observations, a configured replay adapter, reviewer ID, capacity
check, optional abort signal and a single selected source root. The
coordinator must select these inputs independently of the worker.

The reviewer requires 2 to 128 parsed Python files on one toolchain. It
rebuilds the combined index, verifies immutable objects and exact physical
locations, and supplies one bounded source buffer at a time for replay.
The review limits include 8 MiB per file, 128 MiB of source in total,
100,000 semantic records and 4,096 import declarations or imported
members. The adapter's smaller limits still apply. A failed check,
changed file, repeated report ID, stale revision, abort or capacity denial
returns INCOMPLETE with no members. A changed provider invalidates the
previous client observation even when the client bytes are identical.

For a successful review, inspect each member status separately. Imports
in separate statements have distinct ranges and dependency IDs. Aliases
in one grouped import share a range and ID. The zero-based memberIndex
records each position within the statement. The output
digest binds the canonical bundle, reviewer definition, selected root and
ordered results. Different replay IDs are kept separately for audit.
Only explicit top-level from-imports can identify a direct top-level
function or class candidate. Imports inside functions and conditional
blocks, missing modules, wildcard imports and ambiguous declarations
remain unresolved. The review does not bind a later name read, follow a
dynamic loader or establish runtime behavior.

Reproduce with Node 22 and CPython 3.12.8 after installing locked backend
dependencies. The second command parses controlled sources as data on
the host. The separate VM workflow uses guest reports and verifies cleanup.

```sh
node --test backend/test/python-import-review.test.js backend/test/semantic-source-review.test.js
node backend/test/python-semantic-source-e2e.mjs "$(command -v python3.12)"
```

A second instance of the same parser can reproduce its defects. Testing
uses one enrolled fixture authority and cannot establish separate
production operators or key custody.
