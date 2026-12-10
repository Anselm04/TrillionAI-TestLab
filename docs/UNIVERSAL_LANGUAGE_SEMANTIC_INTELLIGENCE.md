# Locked active engineering — Universal Programming Language Semantic Intelligence

Owner authorised 2026-12-08. Mandatory TestLab engineering milestone before engineering closure; not a new product. Preserve HCIE, Testkube, existing execution and evidence architecture. Finish and reconcile in-flight work first. No deployment or spending.

## Source audit baseline
Commit ce323d6fae4e6c351aa0891954a95c15ae7bb744. hcie-chunks.js uses byte/line boundaries, not grammar. hcie-map-worker.js and hcie-remote-worker.js accept injected analyzers; map observations primarily carry status and summary. hcie-incremental-reuse.js consumes dependency manifests rather than discovering semantics. adapters.js registers Node tests as implemented; Flutter, Python and web planned. hcie-distributed-run.test.js includes a bytes.toString() analyzer; large repository processing evidence is not semantic comprehension evidence. Preserve existing qualified infrastructure and reconcile newer code before implementing gaps.

## Staged implementation progress — 2026-12-08

These are open, stacked engineering pull requests. They are not merged into main and do not close the universal language milestone.

| Stage | Work | Evidence / remaining limit |
| --- | --- | --- |
| PR #144 | Deterministic language identification foundation | 47 language/technology identifiers; explicit ambiguity and conflict handling; backend, Flutter, Docker E2E and isolated VM CI passed. Identification does not parse grammar. |
| PR #145 | Revision-bound semantic evidence contract | Binds complete sealed HCIE inventory, source digests, analyzer/grammar/runtime digests, symbols, references and dependency edges; unresolved and unsupported coverage remains visible. Backend 441 tests, Flutter, Docker E2E and isolated VM CI passed. |
| PR #146 | Grammar-aware HCIE chunking | Consumes independently reviewed top-level AST boundaries; preserves exact byte ranges; bounded byte fallback is explicit; parser/runtime provenance blocks unsafe incremental reuse. Backend 449 tests, formal checks, Flutter and Docker E2E passed; isolated VM qualification was still running at last check. |
| PR #147 | First concrete grammar parser: CPython 3.12.8 | Vendored PEG grammar and PSF licence; bounded standard-library AST worker; UTF-8 byte ranges; declarations, syntactic references and imports; unresolved binding/imports are not guessed. Requires a pinned Python guest image and trusted isolated executor before production use. |
| PR #148 | Dedicated CPython 3.12.8 QEMU guest | Immutable base-image digest; read-only ISO source input; no network device; UID/GID 1000 parser process; CPU/memory/file/process limits; cleanup verification; persisted execution report; parser output fed into semantic evidence and grammar-aware HCIE chunking. QEMU end-to-end CI pending. |

The Python CI worker tests parse source as data and never execute the submitted program. The Node adapter refuses to spawn Python on the coordinator and requires an injected isolated executor with verified cleanup. PR #148 adds the dedicated Python guest profile and end-to-end QEMU test; that VM qualification must pass before the adapter can be treated as isolated-VM qualified. The toolchain manifest is not yet signed/enrolled and the independent production reviewer is not connected. Therefore Python parsing is not yet a production-qualified customer capability.

## Mandatory requirements
All items initially require reconciliation against current code; do not mark complete without executable evidence.

| ID | Requirement | Priority |
| --- | --- | --- |
| LANG-01 | Automatic language, dialect, version and framework identification | Critical |
| LANG-02 | Grammar-aware source parsing | Critical |
| LANG-03 | Abstract syntax trees with exact source ranges | Critical |
| LANG-04 | Native compiler and interpreter integration | Critical |
| LANG-05 | Type systems and semantic analysis | Critical |
| LANG-06 | Functions, symbols, references and scope resolution | Critical |
| LANG-07 | Control-flow and data-flow analysis | Critical |
| LANG-08 | Automatic dependency graph generation | Critical |
| LANG-09 | Cross-language interoperability analysis | Critical |
| LANG-10 | Memory, ownership and resource analysis | High |
| LANG-11 | Concurrency and asynchronous behaviour analysis | High |
| LANG-12 | Framework and library intelligence | High |
| LANG-13 | Language-specific vulnerability detection | Critical |
| LANG-14 | Specialised programming language AI agents | High |
| LANG-15 | Versioned authoritative programming language knowledge base | High |
| LANG-16 | Language-specific execution and testing adapters | Critical |
| LANG-17 | Implementation-linked mathematical verification | Critical |
| LANG-18 | Automatic toolchain selection | High |
| LANG-19 | Extensible language adapter architecture | Critical |
| LANG-20 | Independent semantic analysis qualification | Critical |
| LANG-21 | Structured semantic evidence and reporting | Critical |
| LANG-22 | Incremental semantic and proof invalidation | High |
| LANG-23 | Generated code, macros and metaprogramming analysis | High |
| LANG-24 | Compiler, runtime and architecture-specific behaviour | High |
| LANG-25 | Multi-language whole-system behaviour analysis | Critical |

## Coverage inventory
Initial qualification targets, not claims of support: C, C++, Rust, Assembly (architecture-specific), Zig, Ada; JavaScript, TypeScript, Dart, HTML, CSS, WebAssembly; Go, Java, Kotlin, C#, Scala, PHP, Ruby; Python, Julia, R, MATLAB, Shell, PowerShell; Swift, Objective-C; Haskell, Elixir, Erlang, OCaml, F#, Clojure; SQL (dialect-specific), GraphQL, Terraform, YAML, Dockerfile, Protocol Buffers; Solidity, Vyper, Lua, Fortran, COBOL, Verilog, VHDL. Distinguish programming, markup, configuration, query and hardware description languages. No fixed architectural maximum; versioned plugins for further languages, dialects and frameworks. Document any toolchain/licence/hardware constraints without claiming unsupported coverage.

## Implementation design
- Reuse HCIE immutable snapshots, durable workers, queues, quotas, reduction, evidence review and incremental invalidation. Add grammar-aware partitions, whole-file/module context and cross-partition symbol resolution; preserve byte-level fallback and exact coverage gaps.
- Evaluate pinned Tree-sitter grammars, compiler frontends/APIs, LLVM/Clang, language servers, native type checkers, control/data-flow and code property graphs. Parsing is not semantic analysis. Select native tools appropriate to each language, version, target and build configuration. Use licensed open-source tools where feasible; no paid access required for deterministic core.
- Candidate execution/analysis tooling: Cargo Test/Clippy/Miri/Kani/Verus; GCC/Clang/GoogleTest/sanitizers/CBMC; Pytest/Ruff/mypy/Hypothesis; Node Test/Jest/Vitest/ESLint/TypeScript compiler; Dart Analyzer/Flutter Test; Go Test/Vet/race detector; JUnit/Maven/Gradle/SpotBugs/Kotest/Detekt; XCTest/Swift Testing/SwiftLint; xUnit/NUnit/Roslyn; PHPUnit/PHPStan; RSpec/RuboCop; database-specific SQL checks; Foundry/Slither; Busted/Luacheck; ExUnit/Dialyzer; QuickCheck/Hspec; Bats/ShellCheck; Wasmtime. These are candidates requiring qualification, not mandatory purchases.
- Version authoritative specifications, grammar, compiler behaviour, type and memory models, concurrency, platform ABI, undefined/implementation-defined behaviour, known vulnerabilities, and framework rules. AI agents use retrieved specifications and compiler evidence; AI interpretation alone is never proof.
- Produce signed semantic dependency manifests from actual analysis. Track unresolved dynamic dispatch, reflection, generated sources, conditional compilation, macros, build flags, native FFI, RPC/API schemas, database migrations and cross-language contracts. Unknown dependencies prevent unsafe reuse.
- Extend structured evidence beyond summaries: source revision, exact range, language/version, toolchain digest, rules, assumptions, findings, graph references, coverage/omissions, independently reproduced evidence. Distinguish indexed, parsed, semantically analysed, executed, bounded verified and proven properties.
- Reconcile adapters.js and capability-registry.js with actually qualified runtime profiles; separate declared, available and executed capabilities. Integrate Flutter reporting and Audit export interfaces without modifying unrelated repositories.
- Integrate FV-01–FV-06, Z3, TLA+/TLC and suitable language-specific proof tools. Source-linked refinement evidence is required for implementation proofs; model proofs alone are insufficient. No universal correctness guarantees.
- All tools run with approved isolated execution, immutable inputs, no production secrets, default-deny egress, quotas, deadlines and independently verified cleanup. Never execute customer build scripts, macros or plugins outside approved containment. TestLab may compile disposable copies for testing, never modify submitted source, publish or deploy it.

## Acceptance and progression
For every language/version/capability, register exact supported features, tool versions and hashes, positive and deliberately faulty fixtures, syntax/type/semantic errors, dependency and cross-language fixtures, unsupported features, timeout/resource pressure, malformed input, independent replay and CI evidence. Test cross-language systems including Flutter, Node, Rust, C++, Python and PostgreSQL; trace defects across interfaces. Test changes to source, dependencies, compiler, configuration and specifications invalidate relevant cached results and proofs. Maintain separate source, semantics, runtime and proof coverage denominators. No false PASS for unsupported/unexecuted checks. No claim of all languages or complete understanding merely from indexing, parsing, AI summaries or green CI.

Reconcile LANG-01–50 in the engineering register, qualify in dependency order, preserve prior work, commit and merge independently qualified changes. Record physical/live acceptance separately. Do not close TestLab engineering with unresolved mandatory software requirements. No new product, live deployment or purchases. FV-07 remains later ecosystem qualification.

## Mandatory extended language and whole-system assurance (owner approved 2026-12-08)

LANG-26–LANG-50 are active engineering acceptance requirements wherever applicable, not a separate product or deferred optional expansion. Reconcile overlaps with LANG-01–25, FV-01–06 and existing testing controls; reuse existing qualified implementations. Record applicability and explicit unsupported cases, not blanket waivers.

| ID | Requirement | Minimum engineering and acceptance evidence |
| --- | --- | --- |
| LANG-26 | Binary and compiled software intelligence | Inspect supported executables, object files, shared libraries, bytecode, IR and stripped binaries; correlate with source where available; record incomplete recovery. |
| LANG-27 | Source-to-binary verification | Bind executable to exact source, dependencies, configuration, target and compiler; reject substituted artifacts using independently checked provenance or appropriate equivalence evidence. |
| LANG-28 | Reproducible build verification | Independently reproduce eligible builds in isolated environments; compare artifacts and explain nondeterminism; retain signed provenance. |
| LANG-29 | Specification completeness verification | Detect contradictory, ambiguous, missing and vacuous requirements; review assumptions and intended behaviour with independent authority; do not claim completeness automatically. |
| LANG-30 | Test oracle intelligence | Derive expected outcomes from approved requirements, validated reference implementations and invariants rather than copying the implementation under test; reject unsupported oracles. |
| LANG-31 | Differential testing | Compare independent implementations, compiler/runtime versions, architectures and optimisation levels; distinguish specified differences from defects. |
| LANG-32 | Coverage-guided fuzz testing | Bounded isolated input generation, path coverage, reproducible seeds, crash minimisation and independent replay; never use external targets without approval. |
| LANG-33 | Abstract interpretation | Conservative state, range, memory and behavioural analysis; explicitly record abstractions, soundness assumptions and unknown results. |
| LANG-34 | Advanced proof composition | Compose component properties only when interface assumptions and obligations are discharged; retain proof dependencies and independent checks. |
| LANG-35 | Temporal and liveness verification | Model eventual completion, deadlocks, starvation, fairness, progress and distributed behaviour; distinguish safety, bounded checks and liveness results. |
| LANG-36 | Numerical correctness verification | Check overflow, rounding, floating point, numerical stability, units, error bounds and algorithm accuracy against specified tolerances. |
| LANG-37 | Real-time and embedded software testing | Analyse timing, interrupts, scheduling, target architecture, firmware and hardware interactions; separate simulation from physical qualification. |
| LANG-38 | Compiler correctness and trusted computing base | Identify compiler, solver, checker, library, runtime and hardware trust assumptions; pin versions, review provenance and invalidate affected results on changes. |
| LANG-39 | Runtime verification | Monitor actual isolated execution against declared invariants; distinguish observed traces from universal guarantees. |
| LANG-40 | External dependency and environment simulation | Reproducible API, database, network, hardware and third-party fixtures with fault injection; record simulation fidelity and live acceptance gaps. |
| LANG-41 | Unknown and proprietary language onboarding | Controlled adapter registration for new languages, custom grammars, dialects and DSLs; explicit licensing, versioning, capability and qualification boundaries. |
| LANG-42 | Semantic intelligence self-calibration | Independent benchmark corpora, known defects, false-positive and false-negative measurements, regression and missed-feature evidence. |
| LANG-43 | Language adapter security and governance | Signed adapter manifests, pinned dependencies, limited permissions, isolation, independent qualification, revocation and rollback; reject unapproved adapters. |
| LANG-44 | Automatic verification strategy selection | Select static/dynamic testing, symbolic execution, model checking or theorem proving by property, language, tool support and resource budgets; explain selection and gaps. |
| LANG-45 | Compiler optimisation and transformation verification | Check eligible source/IR/machine-code transformations for semantic equivalence under stated assumptions; distinguish translation validation from proof of compiler correctness. |
| LANG-46 | Information-flow and privacy verification | Trace sensitive data across language boundaries, components, storage and external services; check authorised flows, leaks and relevant policy invariants. |
| LANG-47 | Test generation quality and independence | Independently specified oracles, mutation testing, known-fault fixtures and coverage calibration; detect generated tests that merely mirror implementation errors. |
| LANG-48 | Verification evidence lifecycle | Invalidate affected findings/proofs on source, specification, dependency, compiler, runtime, OS, hardware or assumption changes; preserve historical evidence and recheck. |
| LANG-49 | Language interoperability and interface correctness | Verify calling conventions, ABI, memory layout, serialization, encoding, ownership, schema compatibility and foreign function interfaces with cross-language fixtures. |
| LANG-50 | Whole-system assurance assessment | Trace each required property to components, dependencies, tests, proof evidence, assumptions, omissions and unresolved gaps; never aggregate partial evidence into a universal pass. |

### Candidate verification tooling
Evaluate appropriate pinned, licence-reviewed integrations: Z3, cvc5, TLA+/TLC, Isabelle/HOL, Lean, Rocq, Dafny, Kani, Verus, CBMC, Frama-C, SPARK, Why3, SPIN, nuXmv, UPPAAL, angr and Ghidra. These are candidates, not claims of installation or mandatory paid purchases. Select tools by supported language/property and verified suitability. Preserve existing seL4 proof assumptions. Independently check proof certificates where supported; document shared solver/checker trust assumptions.

### Extended qualification targets
Web, mobile, desktop, games, AI, robotics, security, operating systems, databases, distributed services, embedded firmware, financial systems, aerospace, automotive, industrial automation, blockchain, hardware description and scientific software. These are coverage objectives, not current guarantees. Regulated and safety-critical systems require domain-specific requirements, qualified tools and physical/external acceptance where applicable.

### Assurance distinctions and completion
Report source indexed, syntax validated, semantically analysed, compiled, named tests passed, bounded verification passed, property proven under assumptions, implementation-linked verified, and whole-system qualified as separate statuses with explicit scope and evidence. No universal correctness claims for arbitrary programs. Account for undecidability, incomplete specifications and unsupported features. Require independently reproduced positive and deliberately faulty cases, resource limits, failure handling and traceable evidence for each applicable requirement. Engineering closure requires a reconciled finite acceptance inventory with applicable LANG-01–50 and FV-01–06 implemented and qualified; new languages remain extensible, not an infinite completion condition. FV-07 remains later ecosystem qualification. Do not alter customer source, deploy, spend or change unrelated products.
