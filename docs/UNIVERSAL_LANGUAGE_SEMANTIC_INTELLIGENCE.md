# Locked active engineering — Universal Programming Language Semantic Intelligence

Owner authorised 2026-12-08. Mandatory TestLab engineering milestone before engineering closure; not a new product. Preserve HCIE, Testkube, existing execution and evidence architecture. Finish and reconcile in-flight work first. No deployment or spending.

## Executable trace reconciliation

The baseline at `512a29c` classified 182 cells as partial and 2,168 as unassessed. The trace at `5a77967` in `backend/src/language-requirement-trace.js` identifies the parser sources for all 47 registrations and adds scoped evidence for submitted script analysis, Go flow and imports, schema references, web resources, dependency impact, compiler comparisons, interpreter checks and native adapter registration. The 50 definitions yield 2,350 cells, with 239 partial, 2,111 unassessed and zero verified complete. No waivers apply. Added source and fixture links do not imply new execution results. The native profiles record adapter registration under LANG-19 and leave independent semantic qualification open under LANG-20.

At `5a77967`, across the 239 partial cells, 274 evidence entries link to 48 distinct implementation files and 57 fixture files. The regression checks each link and validates the definitions and source-review paths of all 50 language requirements against `docs/source-audit-inventory.json`. The audit's tracked file list is historical at `2387292`. It omits 45 of the currently linked files. File existence is checked against the tested checkout. The source and fixture links carry no additional qualification.

Run `node --test backend/test/language-requirement-trace.test.js` to check the matrix and evidence paths. From `backend`, use `node --input-type=module -e "import {languageRequirementTrace} from './src/language-requirement-trace.js'; console.log(JSON.stringify(languageRequirementTrace().summary))"` to inspect current status totals.

With Node 22.24.0, Buf 1.76.0 and C/C++ compiler diagnostics enabled, the focused language regression ran 90 tests in one process with 86 passes, zero failures and four configuration skips. The combined systems compiler job, Java and Rust diagnostics and the combined scripting interpreter job require additional host tools. The separate native grammar corpus passed 22 checks locally including all 20 fixture pairs. The separate-account run requires the privileged CI controller and remains unverified locally.

## Source audit baseline
Commit ce323d6fae4e6c351aa0891954a95c15ae7bb744. hcie-chunks.js uses byte/line boundaries, not grammar. hcie-map-worker.js and hcie-remote-worker.js accept injected analyzers; map observations primarily carry status and summary. hcie-incremental-reuse.js consumes dependency manifests rather than discovering semantics. adapters.js registers Node tests as implemented; Flutter, Python and web planned. hcie-distributed-run.test.js includes a bytes.toString() analyzer; large repository processing evidence is not semantic comprehension evidence. Preserve existing qualified infrastructure and reconcile newer code before implementing gaps.

## Staged implementation progress — 2026-12-10

PRs #144 through #148 are merged. They do not close the universal language milestone and they are not production qualification.

| Stage | Work | Evidence / remaining limit |
| --- | --- | --- |
| PR #144 | Deterministic language identification foundation | Merged. 47 language/technology identifiers; explicit ambiguity and conflict handling. Identification does not parse grammar. |
| PR #145 | Revision-bound semantic evidence contract | Merged before this checkpoint as PR #164's successor on main `848ee6c`. Unresolved coverage stays visible. This is not a parser. |
| PR #146 | Grammar-aware HCIE chunking | Merged at `848ee6caf654298399d05648d3c4de860da63cc4`. Byte fallback remains explicit. |
| PR #147 | First concrete grammar parser: CPython 3.12.8 | Merged. Vendored PEG grammar and PSF licence; bounded AST worker; exact byte ranges; unresolved bindings are not guessed. The worker parses source as data. |
| PR #148 | Dedicated CPython 3.12.8 QEMU guest | Merged. `isolated-python-ast-execution` succeeded on `bbb2688f0fc462fadd0eea339bdd3d3fa62e4301` in run `48524887727`. The toolchain manifest is not signed or enrolled, and there is no independent production parser reviewer. |

The catalog reports Python parsing as `PARTIAL` / `FIXTURE_QUALIFIED` and semantic analysis as `NOT_IMPLEMENTED`. A separate CPython 3.12.8 bounded-flow analyzer observes dynamic attributes, indirect calls, mutable stores, recursion, and single-file argument and return flow. It does not execute source, unfold recursion, follow imports, or provide whole-system assurance. Its catalog entry is fixture-qualified only for job `python-bounded-flow` run `48713122832` on `f161acdbda2106837c5be87aab848819711fc6b6`, fixture `backend/test/python_bounded_flow_test.py`. That pin is not a later evidence commit. It is not the pinned parser and not semantic analysis. A separate exception-syntax walk is fixture-qualified only for job `python-exception-flow` run `48714954909` on `f47819cbe9eca1bc7820cb8b920b4c6764c0ce12`, fixture `backend/test/python_exception_flow_test.py`. That pin is not a later evidence commit. A shared handler name is not a catch decision, and reachability stays `NOT_DECIDED`. A separate CPython 3.12.8 symbol-table classification is fixture-qualified only for job `python-ast-parser` run `48946041420` on checkout `c348419ccfd91930f580daa5f272af3bde2a9254`, which does not change worker `16231095bbaeb63344ff1f58f07332a0bbb63b75`. That classification is not read-to-definition binding and not a QEMU guest. Submitted regular-package module paths are fixture-qualified only for job `backend-tests` in the same run, behavior `b19c4ef7f878a17044b88f6bd10f3e1edb506c79`. Members and runtime imports stay unevaluated. Neither observation is catalog semantic analysis. LANG-06 and LANG-08 stay open. Same-scope `Name` loads are fixture-qualified only for job `python-same-scope-loads` run `48948986593` on behavior `c11c5be92644c6c028676dc7fa6e9e1a73ecddb3`. An unassigned parameter can be bound to its function. Reaching definitions stay `NOT_DECIDED`. That run is not a QEMU guest and not catalog semantic analysis. JavaScript execution profiles remain fixture-qualified. The bounded JavaScript declaration scan is fixture-qualified only for backend run `48533085600` on `a32f80038a541f2d4bbf58f75539922f3be060c3`; that run was not a QEMU guest. A separate TypeScript 6.0.3 `ScriptKind.JS` parser is fixture-qualified only for backend run `48540748491` on `73e28959617c3fbb7fdc92f81a20356d8145c2a5`. That parser is not the ECMA-262 specification text, not JSX, and not a QEMU guest. A pinned TypeScript 6.0.3 `createSourceFile` parser extracts syntactic declarations and module specifiers without type-checking, emitting or executing source. JSX and `.tsx` stay unsupported. That parser is fixture-qualified only for backend run `48536226365` on `38dd39f17933abf738cb8f414da27295c4a6ee29`, which was not a QEMU guest. A separate single-file check is fixture-qualified only for backend run `48541765034` on `3c134b88f7b73c27935a7bdf60536e30736eebd9`. It uses `noLib` and `noResolve`, omits global library diagnostics, and is not semantic analysis or a QEMU guest. TypeScript execution and every language's semantic analysis remain unqualified. No customer run is reported as executed by the catalog.

## Submitted dependency impact

`backend/src/submitted-dependency-impact.js` joins the bounded JavaScript/TypeScript declaration resolver, Python regular-package imports and Go package inputs against one revision's source inventory. It derives recheck candidates by following reverse dependencies in both revisions, so deleted files and replaced edges remain visible. Go source files within a package contribute mutual analysis inputs. Unparsed files, unknown dependencies and missing inputs keep the result partial. This graph does not grant HCIE cache reuse or establish runtime interoperability.

### Proto3 references and revision comparisons

`backend/src/protobuf-schema-analysis.js` records the field or RPC member span, resolved type name, kind and target declaration span for the supported Proto3 subset. A change in lexical binding can alter a field, map value or RPC type even when the source spelling stays the same. The comparison ignores pure range shifts, leaves compatibility undetermined and stays unresolved on duplicate declarations or disagreement between the declaration and span models.

`analyzeSubmittedDependencies` accepts `protobuf: {files}` with path, source and sourceSha256 for each schema under the enclosing revision. Direct edges preserve the public import chain for reverse impact checks. Missing weak imports, cycles and unverified declarations keep the schema set partial. These observations do not authorize incremental reuse, generate code or qualify wire compatibility.

Reproduce the descriptor, lexical shadowing and impact controls with the CI-pinned Buf 1.76.0 on PATH and `TESTLAB_PROTOBUF_REFERENCE=1 node --test backend/test/protobuf-schema-analysis.test.js backend/test/submitted-dependency-impact.test.js backend/test/web-static-dependencies.test.js`. Local Node 24.22.3 ran all 20 checks including Buf in a single test process. The independent comparison covers selected descriptors and field targets only.

## Mandatory requirements
All items initially require reconciliation against current code; do not mark complete without executable evidence.

Structural checks that do not close their requirements: specification contradictions, ambiguity and missing authority are recorded without a completeness or vacuity claim; an oracle copied from the implementation is rejected without treating an independent digest as established truth; supplied overflow, rounding, unit and tolerance observations are compared without a universal numerical proof; supplied sensitive flows fail when unauthorized and stay incomplete when the decision is unknown. Cross-language information flow is not assessed. These checks are not parsers, semantic analysis, or whole-system assurance.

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

Reconcile LANG-01–50 in the engineering register, implement and test in dependency order, preserve prior work, and merge changes with executable CI evidence. Track independent qualification on the frozen source revision and record physical/live acceptance separately. Do not close TestLab engineering with unresolved mandatory software requirements. No new product, live deployment or purchases. FV-07 remains later ecosystem qualification.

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


## Static test references in mixed submissions

The bounded submitted-program adapter now includes `symbols.testDiscovery`
in its analysis digest. The compiler host supplies the same in-memory syntax
trees and symbol table used for submitted bindings. Calls with direct named
imports, local renames, namespace members or the Node test default import
can identify test and suite declarations for `node:test`, `vitest`,
`@jest/globals`, `mocha` and `@playwright/test`. Counts describe syntax.
The recorded half-open UTF-8 ranges locate calls without exporting titles.
A known module name establishes neither package identity nor its version.
No tests run during this analysis.

A caller-supplied module substitution, type-only import, shadowed binding,
dynamic loader, chained modifier or optional call is outside this profile.
Unsupported files, duplicate import locals, JSX, binary text, invalid Unicode
and syntax errors remain unassessed. Incomplete or truncated discovery keeps
the mixed-program verdict unresolved. More than 256 matching
calls returns TRUNCATED with no partial list. This adds partial LANG-12
evidence for JavaScript and TypeScript only. After these additions there are
241 partial and 2,109 unassessed cells across 47 languages and 50 requirements.
All 2,350 remain applicable, with zero verified complete.

### Python static test declarations

[Python test discovery](PYTHON_AST_ADAPTER.md#static-test-declaration-candidates)
adds partial LANG-12 evidence for explicit pytest and unittest declarations.
It verifies import, scope and range evidence within a bounded syntax profile.
The trace now has 242 partial and 2,108 unassessed cells across 47 languages
and 50 requirements. All 2,350 remain applicable with zero verified complete.

### Go static test declarations

[Go test discovery](GO_SYNTAX_WORKER.md#static-test-discovery) adds
partial LANG-12 evidence for the `testing` import, candidate signatures
and the separate `TestMain` harness. Runtime collection and package
identity stay open. The matrix records 243 partial and 2,107 unassessed
cells across 47 languages and 50 requirements. All 2,350 remain
applicable and zero are verified complete.

### Source-bound Python semantic records

Python LANG-21 has partial implementation for a single-file index with
[immutable source location review and guest replay](SEMANTIC_EVIDENCE_CONTRACT.md).
The scope retains unresolved references and excludes general semantic
correctness, complete scope resolution and independently identified production
reviewers. No other language inherits this disposition through generic
range validation. This adds one partial cell for a total of 244 partial
and 2,106 unassessed across 2,350 applicable cells. None are fully verified.

### Reviewed Go semantic records

The [Go signed sample](GO_SYNTAX_WORKER.md) supplies partial LANG-21
evidence after replay against immutable source. It preserves declaration
ranges and reports eligible function and method symbols. Grouped
declarations retain only ranges. Import targets and call resolution
remain unverified. The signed-sample test uses distinct keys in a single
process. Separate production accounts require independent qualification.

After the Python and Go projections the trace has **245 partial and
2,105 unassessed** cells. All 2,350 remain applicable across 47 registered
languages and LANG-01 through LANG-50. Zero cells are fully verified.
