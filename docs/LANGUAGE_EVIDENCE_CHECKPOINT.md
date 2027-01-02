# Language evidence at the integrated source revision

## Native Swift typed AST intelligence (candidate)

[Actual Swift native typecheck and typed AST](SWIFT_CLOSED_AST.md) binds
parameters, local variables and direct calls with exact source coordinates.
Native type and unresolved-symbol errors and closed-source controls passed.
39 focused and 1,440 integrated actual-toolchain tests passed, 78 gated,
zero failed (1,518). Swift LANG-06 advances from missing to scoped partial;
candidate 863 partial, 84 missing, 1,403 unassessed, 947 assessed, zero
fully verified. No executable output or source execution.

## Native WebAssembly structured control-flow intelligence (candidate)

[Actual WABT assembled and V8-validated core control flow](WASM_CLOSED_CONTROL_FLOW.md)
resolves native binary block/loop/if frames, branch depths, loop back-edges,
conditional/fallthrough edges, function exit and actual byte offsets,
matched to admitted source instruction ranges. Native out-of-scope
branch and stack-validation failures passed; no instantiation or execution.
39 focused and 1,437 integrated actual-toolchain local tests passed,
78 gated, zero failed (1,515). WebAssembly LANG-07 moves from missing
to scoped partial, LANG-21 from unassessed to scoped partial. Candidate
862 partial, 85 missing, 1,403 unassessed, 947 assessed, zero fully
verified. No dynamic reachability claim.

## Closed HTML/CSS typed semantic and selector bindings (candidate)

[Actual parse5 and css-tree semantic binding](WEB_CLOSED_SEMANTIC_BINDINGS.md)
adds exact DOM/attribute domain and IDRef edges, positive property grammar
traces and source-bound compound/child/descendant selector-to-DOM matches.
The existing static syntax and dependency work is reused, not rebuilt.
Invalid attribute domains/IDRefs, CSS grammar and unmatched selectors
reported; external resources/scripts fail closed. 40 focused and 1,434
integrated real-toolchain local tests passed, 78 gated, zero failed
(1,512). HTML and CSS LANG-05/06 advance to scoped partial. Candidate
860 partial, 86 missing, 1,404 unassessed, 946 assessed, zero fully
verified; static evidence only, no browser computed style claim.

## Native Julia syntax and typed IR intelligence (candidate)

[Actual pinned JuliaSyntax and unoptimized typed IR](JULIA_CLOSED_IR.md)
verify exact source token positions, function/local slot types, native
direct call and arithmetic evidence and actual unresolved global
observations. Native admitted function definitions are not invoked.
39 focused trace/closure/strategy/native tests passed; integrated real
Julia/binutils/Clojure/PowerShell/R/Elixir/OTP/Clang/GHC/OCaml/Terraform/
Icarus/GHDL/COBOL/GNAT/Fortran/Zig/F#/SDK/GCC/Kotlin/Java/Go/solver:
1,430 passed, 78 gated, zero failed (1,508). Julia LANG-05/06 advance
from missing to scoped partial: 856 partial, 90 missing, 1,404
unassessed, 946 assessed, zero fully verified.

## Native GNU assembly relocatable symbol/operand intelligence (candidate)

[Actual GNU as, readelf and objdump](ASSEMBLY_CLOSED_RELOCATIONS.md)
verify relocatable object symbol type/size, native operand width, named
PC-relative relocations and their physical listing coordinates. Native
incompatible register-width diagnostics and system-call/external-symbol
admission controls passed. 39 focused trace/closure/strategy/native
tests passed; integrated actual GNU binutils/Clojure/PowerShell/R/Elixir/
OTP/Clang/GHC/OCaml/Terraform/Icarus/GHDL/COBOL/GNAT/Fortran/Zig/
F#/SDK/GCC/Kotlin/Java/Go/solver: 1,427 passed, 78 gated, zero failed
(1,505). Assembly LANG-05/06 move to scoped partial: 854 partial, 92
missing, 1,404 unassessed, 946 assessed, zero fully verified.

## Native Clojure JVM analyzer scope and type intelligence (candidate)

[Actual Clojure reader and JVM analyzer](CLOJURE_CLOSED_ANALYZER.md)
verify native stamped shadowing, local references, primitive-long tags
and arithmetic resolution with exact indexing-reader source coordinates.
Actual unresolved-var diagnostics and foreign/macro/reader evaluation
refusal passed. 39 focused trace/closure/strategy/native tests passed;
integrated real Clojure/PowerShell/R/Elixir/OTP/Clang/GHC/OCaml/
Terraform/Icarus/GHDL/COBOL/GNAT/Fortran/Zig/F#/SDK/GCC/Kotlin/
Java/Go/solver regression: 1,424 passed, 78 gated, zero failed (1,502).
Clojure LANG-05/06 advance from missing to scoped partial: candidate
852 partial, 94 missing, 1,404 unassessed, 946 assessed, zero
fully verified.

## Native PowerShell static scope and type intelligence (candidate)

[Actual native PowerShell compiler analysis](POWERSHELL_CLOSED_ANALYSIS.md)
verifies source-bound scoped tuple slots, typed parameter/local
constraints and actual native integer AST inference with runtime permissions
None. Native unresolved scope and malformed parser diagnostics passed.
39 focused trace/closure/strategy/native tests; integrated actual
PowerShell/R/Elixir/OTP/Clang/GHC/OCaml/Terraform/Icarus/GHDL/COBOL/
GNAT/Fortran/Zig/F#/SDK/GCC/Kotlin/Java/Go/solver regression: 1,421
passed, 78 gated, zero failed (1,499). PowerShell LANG-05/06 advance
from missing to scoped partial: candidate 850 partial, 96 missing,
1,404 unassessed, 946 assessed, zero fully verified.

## Native R lexical scope and bytecode intelligence (candidate)

[Actual R parser, codetools and bytecode compiler](R_CLOSED_BYTECODE.md)
verify native source tokens, local bindings, lexical free-variable detection
and GETVAR/SETVAR/GETFUN symbol counts for closed function closures
without invoking body code. Actual R 4.3.3 and 4.5.0 controls passed.
39 focused trace/closure/strategy/native tests passed; integrated actual
R/Elixir/OTP/Clang/GHC/OCaml/Terraform/Icarus/GHDL/COBOL/GNAT/Fortran/
Zig/F#/SDK/GCC/Kotlin/Java/Go/solver: 1,418 passed, 78 gated, zero
failed (1,496). R LANG-06 advances to scoped partial, LANG-05 remains
missing. Candidate 848 partial, 98 missing, 1,404 unassessed, 946
assessed, zero fully verified.

## Native Elixir quoted and backend compiler intelligence (candidate)

[Actual Elixir quoted parser and backend abstract code](ELIXIR_CLOSED_COMPILER.md)
bind distinct scoped variables and local calls, with exact native parser
positions and checked backend stamps. Actual 1.14/OTP25 and 1.18/OTP27
positive/undefined-variable controls passed. Legacy backend lines are
matched to native parser columns without invented backend positions.
39 focused trace/closure/strategy/native tests passed; integrated actual
Elixir/OTP/Clang/GHC/OCaml/Terraform/Icarus/GHDL/COBOL/GNAT/Fortran/
Zig/F#/SDK/GCC/Kotlin/Java/Go/solver: 1,415 passed, 78 gated, zero
failed (1,493). Elixir LANG-06 advances to scoped partial; LANG-05
remains missing. Candidate 847 partial, 99 missing, 1,404 unassessed,
946 assessed, zero fully verified.

## Native Erlang Core compiler scope intelligence (candidate)

[Actual Erlang parser, lint and Core compiler](ERLANG_CLOSED_COMPILER.md)
bind scoped clause variables, direct local calls and physical token
ranges; native declared integer spec syntax is not inferred type checking.
Actual OTP 25 and 27 controls pass, including native unbound variable
rejection and foreign/transform/recursive admission refusal. 39 focused
trace/closure/strategy/native tests passed; integrated real OTP/Clang/
GHC/OCaml/Terraform/Icarus/GHDL/COBOL/GNAT/Fortran/Zig/F#/SDK/GCC/
Kotlin/Java/Go/solver regression: 1,412 passed, 78 gated, zero failed
(1,490). Erlang LANG-06 advances to scoped partial while LANG-05 stays
missing. Candidate 846 partial, 100 missing, 1,404 unassessed, 946
assessed, zero fully verified.

## Native Objective-C semantic AST intelligence (candidate)

[Actual Clang Objective-C semantic AST](OBJECTIVE_C_CLOSED_AST.md) links
class interface and implementation, native typed parameter declarations
and scoped references, and static class receiver/selector to its unique
admitted declaration. Native wrong scalar return and unknown selector/
class/header admission controls passed. 39 focused trace/closure/strategy/
native tests passed. Integrated actual Clang/GHC/OCaml/Terraform/Icarus/
GHDL/COBOL/GNAT/Fortran/Zig/F#/SDK/GCC/Kotlin/Java/Go/solver regression:
1,409 passed, 78 gated, zero failed (1,487). Objective-C LANG-06 advances
from missing to scoped partial: candidate 845 partial, 101 missing,
1,404 unassessed, 946 assessed, zero fully verified.

## Native GHC renamer/typechecker intelligence (candidate)

[Actual GHC renamer and native typechecker](HASKELL_CLOSED_RENAMER.md)
bind closed integer function signatures, distinct parameter scopes,
local declarations, direct calls and exact physical source ranges.
Native wrong scalar type diagnostics and unknown/import/recursion
refusal passed on actual 9.4.7 and 9.6.6. 39 focused trace/closure/
strategy/native tests passed. Integrated actual GHC/OCaml/Terraform/
Icarus/GHDL/COBOL/GNAT/Fortran/Zig/F#/SDK/GCC/Kotlin/Java/Go/solver
regression: 1,406 passed, 78 gated, zero failed (1,484). Haskell
LANG-06 advances from missing to scoped partial: candidate 844 partial,
102 missing, 1,404 unassessed, 946 assessed, zero fully verified.

## Native OCaml typedtree intelligence (candidate)

[Actual OCaml stamped typedtree](OCAML_CLOSED_TYPEDTREE.md) binds
closed integer functions, scoped parameters, locals, direct calls and
physical source ranges to native identities, with actual inferred
function signatures, wrong scalar type diagnostics and unknown/foreign
mechanism refusal. Both actual 4.14.1 and 5.3.0 passed native controls;
39 focused trace/closure/strategy/native tests passed. Integrated real
OCaml/Terraform/Icarus/GHDL/COBOL/GNAT/Fortran/Zig/F#/SDK/GCC/Kotlin/
Java/Go/solver regression: 1,403 passed, 78 gated, zero failed (1,481).
OCaml LANG-06 advances from missing to scoped partial: candidate 843
partial, 103 missing, 1,404 unassessed, 946 assessed of 2,350, zero
fully verified.

## Native provider-free Terraform dependency intelligence (candidate)

[Actual pinned Terraform 1.13.5 graph and plan](TERRAFORM_CLOSED_DEPENDENCIES.md)
verify native variable/local/output reference edges, exact source ranges,
planned numeric output values/types and actual invalid variable default
diagnostics. No resource, provider, external reference, apply or
provisioning. 39 focused trace/closure/strategy/native tests passed.
Integrated real Terraform/Icarus/GHDL/COBOL/GNAT/Fortran/Zig/F#/
SDK/GCC/Kotlin/Java/Go/solver regression: 1,400 passed, 78 gated, zero
failed (1,478). Terraform LANG-06 advances from missing to scoped
partial: candidate 842 partial, 104 missing, 1,404 unassessed, 946
assessed of 2,350, zero fully verified.

## Native Icarus Verilog/SystemVerilog packed-net intelligence (candidate)

[Actual Icarus null-target native elaboration](HDL_CLOSED_NETLIST.md)
verifies scoped packed-net width, signedness, direction and native
ADD/BUFFER connectivity matched to source ranges. Native SystemVerilog
unresolved multiple-driver diagnostics and outside/unknown-name refusal
passed. 32 focused native/trace and 36 targeted closure/strategy/trace
checks passed. Integrated real Icarus/GHDL/COBOL/GNAT/Fortran/Zig/F#/
SDK/GCC/Kotlin/Java/Go/solver regression: 1,397 passed, 78 gated, zero
failed (1,475). Both HDL LANG-05/06 advance from missing to scoped
partial: candidate 841 partial, 105 missing, 1,404 unassessed, 946
assessed of 2,350, zero fully verified.

## Native GHDL VHDL scalar type and binding intelligence (candidate)

[Actual GHDL compiler semantic XML](VHDL_CLOSED_SEMANTICS.md) binds
entity ports, function parameters, actual calls and native reference
identities with scalar types and exact physical source spans. Native
incompatible argument errors and foreign dependency controls passed.
31 focused tests passed; integrated real GHDL/COBOL/GNAT/Fortran/Zig/F#/
SDK/GCC/Kotlin/Java/Go/solver regression: 1,393 passed, 78 gated, zero
failed (1,471). VHDL LANG-06 advances from missing to scoped partial;
candidate 837 partial, 109 missing, 1,404 unassessed, 946 assessed of
2,350, zero fully verified.

## Native COBOL compiler field/type and reference intelligence (candidate)

[Actual native GnuCOBOL symbol/xref listing](COBOL_NATIVE_SYMBOLS.md)
binds compiler numeric/alphanumeric category, picture and storage width,
actual source-line references and write markers, with exact source
token ranges and native procedure labels. Real wrong numeric category
compiler errors and unknown/foreign admission controls passed. Thirty-one
focused native/trace tests passed. Integrated actual COBOL/GNAT/Fortran/
Zig/F#/SDK/GCC/Kotlin/Java/Go/solver regression: 1,390 passed, 78 gated,
zero failed (1,468). COBOL LANG-05/06 move from missing
to scoped partial. Candidate 836 partial, 110 missing, 1,404 unassessed,
946 assessed, zero fully verified.

## Native Ada compiler cross-reference intelligence (candidate)

[Actual GNAT check-only ALI cross references](ADA_CLOSED_XREF.md) bind
closed nested functions, typed parameters and local/root objects, direct
call events and read/write references with exact ASCII/UTF-8 source ranges.
Actual integer and long-integer type metadata, incompatible argument
diagnostics and foreign/unknown call rejection passed. Thirty-one focused
native/trace tests passed. Integrated real GNAT/Fortran/Zig/F#/SDK/
GCC/Kotlin/Java/Go/solver regression: 1,387 passed, 78 gated, zero
failed (1,465). Ada LANG-06 moves from missing to scoped
partial. Candidate 834 partial, 112 missing, 1,404 unassessed, 946
assessed of 2,350, zero fully verified.

## Native Fortran submitted namespace intelligence (candidate)

[Actual GNU Fortran original frontend namespace](FORTRAN_CLOSED_SYMBOLS.md)
records real integer/real procedure, parameter, result and local symbol
types, direct procedure calls and scoped assignment references. Native
incompatible argument diagnostics retain source coordinates. Explicit
closed module grammar refuses foreign dependencies and unregistered
mechanisms. Thirty-one focused native/trace tests passed. Integrated real
Fortran/Zig/F#/SDK/GCC/Kotlin/Java/Go/solver regression: 1,384 passed,
78 gated, zero failed (1,462); previous local storage exhaustion corrected
without weakening existing backup tests. Fortran LANG-06
moves from missing to scoped partial; candidate 833 partial, 113 missing,
1,404 unassessed, 946 assessed of 2,350, zero fully verified.

## Native Zig compiler symbol and type observations (candidate)

[Actual pinned Zig LLVM IR](ZIG_CLOSED_IR.md) confirms scalar ABI
parameter/result types, native function targets, retained debug locals
and actual declaration/call coordinates under a fixed target. Closed
grammar refuses imports/compile-time mechanisms and missing declarations;
native type errors remain separate and optimized-away evidence partial.
Thirty-one actual focused Zig/trace tests passed. Local real Zig/F#/SDK/
GCC/Kotlin/Java/Go/solver regression: 1,381 passed, 78 gated, zero failed
(1,459). Zig LANG-06 moves from
missing to scoped partial. Candidate 832 partial, 114 missing, 1,404
unassessed, 946 assessed of 2,350, zero fully verified.

## F# native ordered multi-file semantics (candidate)

[Actual FSharp Compiler Service](FSHARP_CLOSED_SEMANTICS.md) checks
explicit ordered submitted scalar files and attributes real compiler
symbol definitions/references, inferred value types, function signatures
and source ranges. Cross-file function reference edges, bad argument
and wrong-order diagnostics, and outside-member refusal are native
controls. Existing fixed FSI runtime fixtures are not substituted for
the semantic worker. F# LANG-06 advances from missing to scoped partial. Integrated real
.NET/FSharp/SDK/GCC/Kotlin/Java/Go/solver regression: 1,378 passed,
78 gated, zero failed (1,456). Candidate 831 partial, 115 missing, 1,404 unassessed; 946 assessed and
zero fully verified.

## Python language-specific security observations (candidate)

[Actual native CPython shell/dynamic-code attribution](PYTHON_SECURITY_INTELLIGENCE.md)
uses compiler validation, AST and native symbol table to bind enrolled
standard-library module/import aliases and builtin calls, with bounded
parameter/local provenance and exact UTF-8 spans. Shadowed/unknown
targets and nested/conditional scopes remain partial. Literal non-shell
argument list is a negative control, not a security guarantee. Four actual
pinned CPython security tests, six existing coroutine tests and 28 trace
tests passed. Integrated real SDK/GCC/Kotlin/Java/Go/solver regression:
1,375 passed, 78 gated, zero failed (1,453). Candidate 830 partial, 116 missing, 1,404 unassessed, 946
assessed of 2,350; zero fully verified language-wide cells.

## JavaScript/TypeScript language-specific security observations (candidate)

[Actual native script dynamic-code attribution](SCRIPT_SECURITY_INTELLIGENCE.md)
reuses the pinned compiler and closed library/host, identifies actual
native eval and Function constructor declarations and records bounded
parameter/const string data-flow with physical UTF-8 call/argument spans.
Shadowed functions, aliases, unknown calls, branching and native compiler
type errors remain distinct. Registered independent sample review binds
source and compiler. Thirty-eight focused security/async/trace tests
passed. Integrated actual SDK/GCC/Kotlin/Java/Go/solver regression:
1,374 passed, 78 gated, zero failed (1,452). Candidate 829 partial, 116 missing, 1,405 unassessed, 945
assessed of 2,350; zero fully verified.

## Native C/C++ memory and vulnerability observations (candidate)

[Actual GCC native analyzer](NATIVE_MEMORY_ANALYZER.md) binds the C and
C++ compiler drivers, frontends and assembler, and captures compiler
allocation/leak/double-free/use-after-free/null dereference findings with
exact source positions and event paths. Known clean fixtures, compiler
rejections, unknown warnings and findings stay distinct. The registered
worker/reviewer adapter binds immutable source, compiler and report;
actual independent hosted roles remain pending. Thirty-four focused
native/trace tests passed. Integrated real GCC/Kotlin/Java/Go/SDK/solver
regression: 1,369 passed, 78 gated, zero failed (1,447). Candidate 827 partial, 116 missing, 1,407
unassessed, 943 assessed of 2,350, zero fully verified.

## Kotlin compiler IR intelligence (candidate)

[Native Kotlin closed pre-lowering IR](KOTLIN_CLOSED_IR.md) uses the
actual official checksum-verified Kotlin 2.2.21 compiler and enrolled
JDK for submitted multi-file scalar overload targets, nullable types,
inferred locals, actual variable references and cross-file call edges.
Actual nullability and missing provider errors are retained with native
source diagnostic coordinates; IR source spans are not synthesized.
Thirty native/trace focused tests passed. Integrated actual Kotlin, Java,
Go, SDK and solver regression: 1,362 passed, 78 gated, zero failed
(1,440 tests). Kotlin LANG-06 advances from
missing to scoped partial; existing type/dependency/reporting rows are
broadened. Candidate 823 partial, 116 missing, 1,411 unassessed,
939 assessed of 2,350, zero fully verified.

## Broader Java submitted multi-file semantics (candidate)

[Native javac closed semantics](JAVA_CLOSED_SEMANTICS.md) supersede the
fixed-fixture-only scope for scoped submitted static scalar analysis.
Actual JDK native overload attribution, inference, symbol references,
widening, exact physical ranges and cross-file dependency edges were
qualified on a checksum-verified Temurin 21 JDK. Invalid arguments and
missing provider were rejected by the real compiler; outside calls,
members, imports and admission errors fail closed. Thirty focused
compiler/trace tests passed. Local actual Java/Go/SDK/solver regression:
1,359 passed, 78 gated, zero failed (1,437). The existing Java cells LANG-05/06/08/21
remain partial but substantially widen; trace totals remain 822 partial,
117 missing, 1,411 unassessed, 939 assessed; zero verified language-wide.

## Dart Future intelligence (candidate)

[Actual native Dart Future lint observations](DART_FUTURE_INTELLIGENCE.md)
use the pinned analyzer and SDK asynchronous library inventory, verified
direct call and declaration ranges, and native unawaited/discarded Future
diagnostics. No lint absence is treated as proof. Actual negative type
and unsupported external/suppression controls passed; existing scalar
analysis also passed. 33 focused Dart and trace tests passed. Local actual
Go/SDK/solver integration: 1,356 passed, 78 gated, zero failed (1,434).
Candidate
822 partial, 117 missing, 1,411 unassessed, 939 assessed of 2,350; zero
fully verified. Exact hosted qualification pending.

## C# Task intelligence (candidate)

[Actual pinned Roslyn Task observations](CSHARP_ASYNC_INTELLIGENCE.md)
bind Task and Task<T> to the framework reference, direct submitted targets
and exact ASCII/UTF-8 ranges. Compiler errors, CS4014 warning, forwarding,
awaited/floating/local consumption and external/conditional refusal were
tested using actual SDK. The previous scalar semantics tests remain green.
Integrated real Go/SDK/solver regression: 1,353 passed, 78 gated, zero
failed (1,431 tests). Candidate 821 partial, 117 missing, 1,412 unassessed,
938 assessed; zero fully verified. Exact hosted qualification pending.

## Go typed concurrency (candidate)

[Native Go channel observations](GO_CHANNEL_INTELLIGENCE.md) use the actual
checksum-verified Go 1.27.5 toolchain and go/types compiler checker for
channel directions and types, make/send/receive/close, select, direct
goroutine declarations and exact physical source ranges. Invalid channel
operations and unresolved indirect launches remain negative/partial.
All 28 native Go tests passed, as did 29 focused JavaScript adapter and
trace tests on the built pinned worker. Integrated local real Go, SDK and
solver regression: 1,350 passed, 78 gated, zero failed (1,428 tests).
Independent hosted role
qualification remains pending. Candidate 820 partial, 117 missing,
1,413 unassessed, 937 assessed of 2,350; zero fully verified.

## Python coroutine intelligence (candidate)

[Native CPython coroutine observations](PYTHON_ASYNC_INTELLIGENCE.md) use
the pinned actual interpreter compiler and symbol table, directly compare
Python's transfer of an unawaited coroutine with a fixed trusted runtime
fixture, and distinguish unresolved scope/consumption. Six tests passed on
actual CPython 3.12.8; existing scalar suite five passed. Integrated local
actual SDK/solver regression: 1,346 passed, 80 gated, zero failed (1,426).
JavaScript/TypeScript
empty promise observation is now explicitly partial. CI requalification
remains pending. Candidate 819 partial, 117 missing, 1,414 unassessed,
936 assessed of 2,350; zero fully verified.

## Language intelligence focus (candidate)

[JavaScript/TypeScript asynchronous observations](TYPESCRIPT_ASYNC_SEMANTICS.md)
use the actual pinned compiler and library to attribute direct promise
calls and their consumption, including floating calls and bounded aggregate
joining. Exact source spans, negative type controls, conditional-consumption
refusal and the revision-bound registered independent sample adapter are
covered. Separate-account hosted review remains pending. LANG-11 scope is
partial for JavaScript and TypeScript; no runtime scheduling or race proof.

Candidate 818 partial, 117 missing, 1,415 unassessed, 935 assessed of 2,350;
zero fully verified language-wide cells. Integrated local actual SDK and
solver regression: 1,345 passed, 80 environment-gated skips, zero failures
(1,425 tests). Six focused asynchronous tests passed.

## Fifth integrated four-track follow-on (candidate)

Actual C and Rust compiler-generated aggregate layout evidence checks native
size, alignment, offsets and field widths; fixed bidirectional calls
exercise the same matched aggregate interface and mismatched layout is
blocked before launch. No arbitrary FFI guarantee. [Signed language adapter
governance](LANGUAGE_ADAPTER_GOVERNANCE.md) now has tested bounded custody,
two distinct signatures, exact declared pins, monotonic generation,
revocation/rollback refusal and tamper checks across every registered
language; LANG-43 becomes scoped partial, not physical tool isolation.

[Formal proof composition](FORMAL_PROOF_COMPOSITION.md) discharges actual
finite projection and invariant-entailment obligations using independently
signed and current dependency-linked component witnesses and combined
SQLite target transition observations. Real Z3/TLC reject overclaim and
initial/transition mismatch; TLC initial-state violation diagnostic fixed.
[Whole-system dependency review](WHOLE_SYSTEM_DEPENDENCY_REVIEW.md) verifies
canonical before/after manifests and prioritizes actual reverse and
declared cross-component dependencies without dropping canonical checks
or permitting stale cache reuse. [Account retention](ACCOUNT_RETENTION.md)
now can bind reviewed database inventory to exact authenticated protected
backup manifest, preventing mixed-store evidence. No actual erasure,
physical retention acceptance, payment activation or deployment.

Candidate 816 partial, 117 missing, 1,417 unassessed, 933 assessed of 2,350;
zero fully verified language-wide cells. Continue substantive source
engineering; qualified fixtures and signed metadata do not close entire
language requirements. Actual integrated local Dart/.NET/Solidity/Vyper and Z3/TLC regression: 1,339 passed, 80 environment-gated skips, zero failures (1,419 tests). Actual GCC/rustc ABI and trace/governance controls separately passed all 32 focused cases.

## Fourth integrated four-track follow-on (candidate)

Actual enrolled rustc metadata mode checks closed submitted no-std source
for move, borrow and lifetime errors, distinguishing ordinary compiler
type errors and retaining exact guarded source spans. LANG-10 is partial,
not a universal ownership or memory/resource proof. The authenticated
read-only strategy API now exposes the goal-specific strategy without
execution, credit reservation or authorization. Exact successful hosted
Dart, C#, Solidity/Vyper and shared strategy fixture job links are recorded.

[Cancelled dispatch](FORMAL_CANCELLED_DISPATCH.md) adds 42 actual SQLite
worker/reviewer, cancellation and late receipt transitions with independent
Z3/TLC counterexamples; reviewed late charges settle once without exposing
a late test PASS. [Formal custody revalidation](WHOLE_SYSTEM_FORMAL_CUSTODY_REVALIDATION.md)
re-checks protected formal evidence after asynchronous runtime review,
retains known negative findings and prevents stale positive closure.
[Reviewed mobile cancellation](REVIEWED_MOBILE_CANCELLATION.md) uses the
consumed signed offline rack maintenance receipt to confirm only cancellation
with an exact fenced queue record. Preserves earlier results, does not
alter current hardware lease, charge or authorize a test pass. Existing
Flutter workflow must qualify the new status UI; local Flutter unavailable.

Candidate 767 partial, 117 missing, 1,466 unassessed, 884 assessed of 2,350,
zero fully verified language-wide cells. No live payment or production launch. Integrated local actual Dart, Roslyn, Solidity, Vyper, Z3 and TLC regression: 1,328 passed, 79 environment skips, 0 failures (1,407 tests). Actual Rust ownership and trace controls separately passed all 27 focused cases; Flutter source parsed with the Dart formatter, hosted Flutter widget/build qualification remains required.

## Third integrated four-track assurance follow-on (candidate)

Actual native Dart analysis-server navigation, hover and error results now
attribute closed bounded multi-file submitted scalar declarations, direct
calls, inferred static types, source ranges and relative-import dependency
edges. No package fetch, external members, customer compile or execution.
[Automatic verification strategy selection](LANGUAGE_VERIFICATION_STRATEGY.md)
uses actual language requirement evidence to select eight goal-specific
strategies across all 47 registered languages; unassessed/missing stages
remain gaps, historical fixtures require fresh qualification, and no
execution authorization or proof-cache reuse is granted.

[Managed grant generation](FORMAL_MANAGED_GRANT_GENERATION.md) observes 25
actual protected-policy/SQLite transitions through metered dispatcher
behavior; stale/conflicting policy denies, exact restoration and independent
authorized tenant remain operational. Real Z3 and TLC refute three faulty
models. [Signed formal cycles](WHOLE_SYSTEM_SIGNED_FORMAL_CYCLES.md) binds
formal receipts to exact project, component and durable runtime cycle,
refusing legacy/wrong-scope evidence as scoped proof. [Rack admission
readiness](RACK_ADMISSION_READINESS.md) repairs allowlist starvation and
requires fresh authenticated host/device inventory, preserving fences and
quarantining uncertain state. No live external settlement, deployment,
physical qualification or arbitrary hostile execution.

Candidate 766 partial, 117 missing, 1,467 unassessed, 883 assessed of 2,350.
Zero language-wide full verification claims. Actual integrated local Dart and .NET SDK, Solidity/Vyper, Z3 and TLC suite: 1,319 passed, 78 environment skips, zero failures (1,397 tests). See [active engineering checkpoint](ENGINEERING_LIVE_CHECKPOINT.md).

## Integrated closed submitted source and four-track assurance follow-on

C# now has actual pinned Roslyn semantic attribution for a closed bounded
multi-file submitted source subset: scalar declaration and reference
bindings, inferred locals, overload selection, argument conversion, typed
compiler diagnostics and direct cross-file dependencies. The trusted
helper alone is built offline, and submitted source is never emitted,
loaded or executed. Unsupported syntax, framework member access, path and
budget violations fail closed. No general C# runtime or language-wide claim.

[Entitlement dispatch proof](FORMAL_ENTITLEMENT_DISPATCH.md) checks 44
actual metered SQLite state transitions for expiry, generation lowering
and stale renewal; Z3 and TLC refute intentional variants. [Scoped retest
verification](WHOLE_SYSTEM_SCOPED_RETEST.md) authenticates project/tenant,
registered component/test binding and distinct durable cycles for genuine
HTTP/SQLite retesting. [Offline rack maintenance](OFFLINE_RACK_MAINTENANCE.md)
requires protected inactive stores, independent signed observations,
one-time fence-bound challenges and fresh inventory before reuse;
no real physical stop or reset is claimed.

Candidate 718 partial, 118 missing, 1,514 unassessed, 836 assessed of
2,350. Zero language-wide cells fully verified. No deployment or payment
activation; intended isolated hardware/provider acceptance remains open.
Actual local SDK Roslyn, Solidity/Vyper, Z3 and digest-verified TLC full
regression: 1,301 passed, 78 environment-gated skips, zero failures (1,379
tests). Hosted exact qualification remains separate.

## Four-workstream integrated follow-on (candidate)

The previously qualified numeric Wasm signature, pinned CPython scalar and
rustc MIR jobs now have exact successful hosted job links. New Solidity
compiler AST observations bind actual scalar overload and declaration
identifiers, types and source spans. The candidate moves LANG-06 for
Solidity to partial; the actual pinned Vyper annotated AST also attributes scalar internal calls and declaration/type references, moving Vyper LANG-06 to partial. No arbitrary customer execution or full language claim.

In parallel, [formal proof dependency invalidation](FORMAL_DEPENDENCY_INVALIDATION.md)
prioritizes captured reverse dependencies and retires every old-revision
link. [Scalable coverage replay](HCIE_SCALABLE_COVERAGE_REPLAY.md) bounds
memory with canonical coordinate traversal and paged evidence, tested with
10,001 leaves and independent 1,025-task loops. [Provider lifecycle reconciliation](PROVIDER_LIFECYCLE_RECONCILIATION.md)
extends signed credit-only comparisons to normalized renewal/entitlement
history and verifies exact restored SQLite ledger records. No live payment,
physical-scale acceptance or unsupported product-completion claim.

Candidate 717 partial, 119 missing, 1,514 unassessed, 836 assessed of
2,350; zero fully verified language-wide cells.
Integrated local suite with actual pinned Solidity/Vyper and Z3 tools: 1,280
passed, 84 environment-gated skips, zero failures (1,364 tests). Hosted
qualification, independently operated physical topology and other requirement
cells remain open.

## Rust compiler MIR type observation (candidate)

Use already enrolled rustc compiler and driver digests to compile only fixed
trusted two-function scalar source to MIR, without a runnable binary. Observe
ordered numeric parameter/result types and actual direct-call terminator,
including i32/i64 variants, exact artifact digest, replay, and confirmed
compiler E0308 rejection. Unknown MIR shape or missing type evidence fails
closed. Local parser and negative tests pass; actual compiler is CI-gated.
LANG-05 and existing LANG-06 gain partial evidence, not generalized Rust
semantic analysis. No submitted source or execution.

## Closed scalar Python type checks (candidate)

Add CPython AST static checking of annotated assignments and terminal
function returns with closed scalar parameter types, literal/name expressions,
bounded scalar arithmetic and explicit numeric widening. Each verdict has
an exact UTF-8 expression range; unsupported calls, imports, control flow,
shadowing, redefinitions and unknown statements return no partial checks.
No submitted source or annotations executed. Local CPython 3.12.16 pure
analysis tests pass; the executable worker requires 3.12.8 exactly and
its protocol refuses other versions. The existing hosted pinned 3.12.8
job must qualify the worker. LANG-05 gains partial evidence, not general
Python typing or production qualification. Candidate 714 partial, 122
missing, 1,514 unassessed, 836 assessed, zero fully verified.

## Deeper core WebAssembly function signature semantics (candidate)

Decode numeric function type vectors and map function indices to import and
export signatures on already WABT/V8-validated module bytes. The separate
comparison preserves the previous name/kind API; checks ordered parameter and
result vectors, imported-function reexports, and multi-results. Unsupported
reference/proposal types, non-function imports, absent providers, invalid
modules and limits fail closed. The public adapter never instantiates an
input. Independent V8 link success and mismatch rejection use only trusted
test-authored fixture modules. LANG-05, LANG-06 and LANG-20 gain scoped
partial evidence; no general semantic qualification.

All five final configuration/EVM runtime fixtures have passed their actual
hosted core jobs on #434 head 72b8ea57444bf30b95f7c576ab6eece116198386,
run 53262293275 (30 successful jobs). The exact Terraform, local EVM,
Docker and YAML fixture job IDs are now linked in the trace, and VM
qualification is separate. Candidate 713 partial, 123 missing, 1,514
unassessed, 836 assessed of 2,350, zero fully verified. No arbitrary customer
execution or public launch claim.

## Final registered format runtime/interpretation coverage (candidate)

Add actual fixed closed-schema YAML interpretation, provider-free Terraform
local plan/output (never apply), scratch-only Dockerfile COPY/build inspection
(no started container), and Solidity/Vyper compiler bytecode executed in an
in-memory EVM with synthetic accounts only, no real blockchain or RPC. The
trusted fixture IDs bind source, observed tools, alternative output, incorrect
oracle and rejection controls. No arbitrary input, deployment, charge or
customer execution. Native tools are required in hosted CI; local YAML alone
does not qualify the other four. Terraform archive and solc binary pinned to
official release digests; Vyper and EVM package versions observed with their
installed distribution list, not a claim of complete dependency custody.

Candidate counts: 710 partial, 126 missing, 1,514 unassessed, 836 assessed
of 2,350, zero fully verified. LANG-04/16 partial implementations now cover
47/47 registered IDs; LANG-05 26/47, LANG-06 18/47. Configuration formats are
interpreted as configuration rather than general executables. Published
managed and specialized native fixture jobs are linked by their exact
successful job IDs; cell status remains partial. Next: actual deeper type and
binding analysis, dependencies, isolation, evidence and remaining matrix cells.

## Specialized compiler and numerical runtime follow-on (candidate)

Fixed trusted scalar execution profiles added for Zig, Kotlin, Julia, Swift,
Objective-C (actual GNU Objective-C class-message dispatch) and a MATLAB-
compatible GNU Octave numeric subset. Zig/Kotlin official distribution
archives are checksum-pinned per their published releases; Julia SDK version
is pinned, Swift and Objective-C observe installed compiler and local runtime.
The exact source, compiler/kernel observation, output oracle and negative
syntax/type controls are retained. Octave is not a proprietary MATLAB
qualification. No customer source, remote dependencies, deployment or
paid runner; actual hosted compiler/runtime qualification is required.

The managed Dart candidate was repaired after hosted evidence showed the
old DartDev JIT snapshot filename no longer exists in the current SDK.
Enrollment now pins the observed AOT launcher snapshot and runtime, or the
legacy JIT layout, rather than bypassing the compiler pin.

Candidate accounting: 692 partial, 139 missing, 1,519 unassessed, all 2,350
applicable, 0 fully verified. LANG-04 and LANG-16 scopes now have partial
source implementations for 42/47 IDs, including not-yet-qualified candidate
profiles; LANG-05 for 23 and LANG-06 for 18. The remaining runtime gaps are
Terraform, YAML, Dockerfile, Solidity and Vyper. YAML/Dockerfile have prior
declared schema/context semantics; do not call them fully executable
application languages. General semantic coverage, customer-safe isolated
execution, dependencies, proofs and independent qualification remain open.

## Managed SDK and runtime coverage (candidate)

Register Scala using the existing digest-verified Scala 3.3.8 distribution,
Dart from the existing pinned Flutter SDK, C# and F# using the fixed free
.NET 8.0.408 SDK with a closed local-only restore, and fixed PowerShell and
Clojure runtime fixtures. The source, observed tool binaries and version,
compiler/runtime artifacts, alternate result and independently incorrect
oracle are bound. Actual static type rejections are tested where applicable.
No customer source, remote dependency restoration, paid resources or deployment.
The public standard runner must execute all new fixtures; local tool absence
is not qualification.

The previous native eleven-language matrix has actual successful compiled,
functional and hardware job evidence, and prior #428–#430 scoped native
runtime and data schema jobs are now explicitly linked in the trace.
Candidate accounting is **670 partial, 155 missing, 1,525 unassessed**, all
2,350 applicable, zero fully verified. LANG-04/16 scoped partial evidence:
36/47 IDs, including not-yet-qualified candidate runtimes. LANG-05: 19;
LANG-06: 18. Deeper types, bindings, independent execution and remaining
toolchain gaps are open. Remaining LANG-16 gaps include Zig, Kotlin, Julia,
MATLAB-compatible numerical behavior, Swift, Objective-C, Terraform, YAML,
Dockerfile, Solidity and Vyper. Data/configuration and hardware languages
require meaningful semantic and applicable execution evidence, not a fake
general executable claim.

## Additional native toolchains and HDL simulation (candidate)

The next source batch registers eleven individual language execution profiles:
Fortran (gfortran), Ada (GNAT), COBOL (GnuCOBOL), Haskell (GHC), OCaml,
R (Rscript), Elixir, Erlang, Verilog and SystemVerilog (Icarus), and VHDL
(GHDL). The actual installed tools are observed by binary digest and version;
fixed scalar fixtures use a changed arithmetic result, wrong independent
oracle, malformed source, and explicit static type-error controls for Fortran,
Ada, Haskell, OCaml and VHDL. Native build/interpreter and HDL simulation
sessions run only registered source on the disposable existing CI runner;
no submitted customer source, external execution, hardware or synthesis
qualification. Local tool absence does not establish fixture qualification:
the standard public CI matrix must actually execute every enrolled case.

The candidate trace records 649 partial, 170 missing and 1,531 unassessed
cells out of 2,350; zero fully verified. LANG-04/16 each have partial
implementation evidence for 30/47 IDs (including unqualified new candidate
profiles), LANG-05 for 16 and LANG-06 for 18. These are not language
completion percentages or release approval. Continue remaining toolchains,
then deeper types/bindings, dependency and independently isolated execution
across all applicable cases.

## Data and configuration semantics follow-on

The candidate adds actual protobufjs fixed wire encode/decode with independently
specified field bytes, proto3 default omission, wrong wire oracle, invalid
value and malformed bytes. It adds closed declared YAML configuration type and
field checks with UTF-8 bindings and no alias expansion, and binds exact local
Dockerfile COPY file operands to caller-declared immutable context digests,
explicitly withholding unresolved glob, stage, ADD and directory behavior.
YAML and Dockerfile are not treated as executable application languages:
no configuration application, arbitrary container builds, external schemas,
remote service, filesystem or deployment qualification is asserted. Preserve
existing proto3 and configuration parser/candidate evidence, recompute the
full matrix with the existing trace script and qualify the exact source tree.

## 2027-01-02 language execution coverage — active priority

The owner directed full language understanding and execution coverage. This
candidate extends the actual runtime layer, not just detection or source
classification:

- C, C++ and GNU x86-64 assembly: static, no-library fixed scalar ELF
  build and execution with exact source, linker and compiler pins; both
  branch outcomes, incorrect result oracle and rejected invalid source.
- Java, Rust and POSIX shell: operator-installed pinned compiler/interpreter
  launches or builds only fixed sources. Actual Java and shell passed locally;
  Rust must qualify with the pinned hosted compiler.
- TypeScript, WebAssembly, SQL and GraphQL: real checker/emitter and Node,
  import-free WABT/V8, disposable SQLite query, and local GraphQL resolver;
  alternate inputs, invalid input and incorrect independent oracle.
- Go and HTML/CSS: reconciled already tested pinned Go discovery and type
  binding, and sandboxed Chromium declaration/CSS/keyboard observations. No
  duplicate engine or fixture was introduced; exact prior job IDs retained.

Current executable candidate counts: 605 partial, 202 missing registered
capabilities, 1,543 unassessed across 2,350 applicable combinations, zero fully
verified. LANG-04 and LANG-16 have scoped partial evidence for 18/47
language IDs, LANG-05 for 10/47 and LANG-06 for 16/47. These figures are
not percentages of language completeness; fixture scope is deliberately
limited and hosted qualification remains required.

Next priority: remaining eligible compiled/interpreted toolchains (Dart,
Kotlin, Scala, C#, Zig, Ada, Swift, numerical, functional and hardware languages)
and configuration/schema interpretation with actual tools where applicable.
Reuse existing source and positive/negative compiler fixtures, preserve all
50 requirements, then deepen types, symbols, dependency resolution, runtime
and independent isolation evidence across each supported language. Customer
programs may never execute on the host fixture runner.

## 2027-01-02 source-reconciled accounting

The exact merged #427 tree recorded 561 partial, 228 missing registered
capabilities and 1,561 unassessed cells, all 2,350 applicable. The integrated
four-workstream candidate adds fixed native PHP/Ruby/Lua runtime observations,
without displacing prior syntax and type evidence. Recompute the candidate
counts from `node scripts/testlab-language-trace.mjs`; scoped fixture evidence
is not a fully verified requirement. No customer arbitrary execution or
independent production-host acceptance is implied.

## Fixed C/C++ interface linkage

The existing native build profile now enrolls both compiler drivers, frontends,
assemblers and the GNU linker. It compiles a fixed shared C declaration and
C++ caller, links the observed objects without libraries, and inspects the
resulting ELF without launching it. An incompatible declaration, absent
export and missing C linkage are separately exercised as compiler/linker
rejections. Two clean fixture builds reproduce signed artifact bytes; a
substituted artifact or unenrolled toolchain is rejected. This is not runtime
ABI, arbitrary FFI, or intended-host qualification. LANG-09 and LANG-49 gain
partial evidence for C and C++ only.

The current candidate counts **556 partial, 233 missing registered
capabilities, 1,561 unassessed; all 2,350 applicable, zero fully verified**.
The counts in the following sections are historical snapshots.

## Scoped native build replay follow-on

11 existing unassessed rows now have partial evidence: C/C++ LANG-26, 27, 28
and 38 use the new fixed-object compile and signed replay profile; Go LANG-27,
28 and 38 use the existing actual Go build and signed receipt fixture. The
local GNU C/C++ tests compare `readelf`, reproduce object bytes twice, reject
wrong pins, invalid fixtures, cancellation, substitution and changed input
scope. This is only a fixture-scoped observation, not arbitrary compilation,
full semantic correspondence, independent host qualification or release.

The candidate executable trace counts **552 partial, 233 missing registered
capabilities, 1,565 unassessed; all 2,350 applicable, zero fully verified**.
All earlier scoped rows and the separate acceptance gates remain.

## Reconciled candidate accounting — PR #408

The bounded parser additions and structured syntactic evidence are retained.
The four common governance/assurance components (LANG-18, LANG-41, LANG-48
and LANG-50) observe only a limited behavior and are **partial**, not full
implementations. A missing requirement-specific registered parser, compiler,
type, symbol, flow, dependency, execution or independent-review capability is
`NOT_IMPLEMENTED` in the enrolled catalog: ordinary engineering remains. A
generic missing-evidence reason is `UNASSESSED` until the actual language,
source and fixture scope have been reconciled. Neither reason establishes an
external blocker. Language kind alone does not waive memory/resource or
embedded/timing requirements; all cells stay applicable pending justified
case-specific evidence. Physical/provider acceptance remains separate.

Reproduced from the candidate using Node 24.24.0 and the installed pinned
backend dependencies, including the red/green trace regression:

| Status | Cells |
| --- | ---: |
| Partial evidence | 541 |
| Missing registered capability | 233 |
| Unassessed | 1,576 |
| Implemented, not independently verified | 0 |
| Fully implemented and verified | 0 |
| Not applicable | 0 |
| Externally blocked | 0 |
| Total applicable | 2,350 |

All 353 previously partial candidate rows retain their exact evidence and
scope. The 188 newly partial rows are reclassified from narrowly implemented
common components, not newly qualified languages. This is not a completion
percentage or an assertion that all 233 requirements lack any reusable code.
Their required registered capabilities are absent; reconcile shared source
against each before implementation. See the generated trace and the
remaining source/independent/production acceptance registers.

The tables below are historical observations of the previous integrated
revision, not the current candidate counts.

## Additional Python review evidence after PR #406

At [the clean review implementation](https://github.com/Anselm04/TrillionAI-TestLab/commit/516a794e5e1f3e26af52764821e5205c5b4db3c2)
the unfiltered trace SHA-256 was
`41e9474fb6a14a603f4c5c524bb200af30ce3a620e21df196784ddd7c66e6346`.
Compared with the tables below, all 2,350 statuses and all prior
references were unchanged. A new [Python reviewer](../backend/src/python-import-review.js)
adds one reference each to LANG-06, LANG-08 and LANG-21. This gives
283 references, 54 distinct implementation files and 65 fixture files.
All three cells remain partial. See the [adapter limits](PYTHON_AST_ADAPTER.md).

## Source evidence after PR #405

[Reviewed revision](https://github.com/Anselm04/TrillionAI-TestLab/commit/f258eae4d0df9e62b46630593a6f0da416050c94)
`f258eae4d0df9e62b46630593a6f0da416050c94` contains 47 unique language registrations
and the 50 ordered [LANG requirements](UNIVERSAL_LANGUAGE_SEMANTIC_INTELLIGENCE.md).
All 2,350 cells apply. **245 have partial evidence, 2,105 are unassessed
and zero are fully verified.** No cell is exempt or counted as complete.

For each language, the table lists the numeric suffix of every partial
LANG requirement. All other numbers from 01 through 50 in that row
are unassessed. Each partial cell has at least one evidence reference.
The 280 references cover 53 distinct implementation files and 64
fixture files. All cited paths were tracked, nonempty regular files at
this revision. File presence alone cannot establish semantic correctness,
complete negative coverage or execution on a customer submission.

| Language ID | Partial LANG numbers | Partial | Unassessed |
| --- | --- | ---: | ---: |
| `c` | 01, 02, 04, 07, 08, 31 | 6 | 44 |
| `cpp` | 01, 02, 04, 07, 08, 31 | 6 | 44 |
| `rust` | 01, 02, 04, 07, 08, 31 | 6 | 44 |
| `assembly` | 01, 02, 03, 07, 08 | 5 | 45 |
| `zig` | 01, 02, 03, 07, 08 | 5 | 45 |
| `ada` | 01, 02, 03, 07, 08 | 5 | 45 |
| `javascript` | 01, 02, 04, 05, 06, 07, 08, 09, 12, 16, 21, 22 | 12 | 38 |
| `typescript` | 01, 02, 05, 06, 07, 08, 09, 12, 21, 22 | 10 | 40 |
| `dart` | 01, 02, 03, 07, 08 | 5 | 45 |
| `html` | 01, 02, 03, 08, 22 | 5 | 45 |
| `css` | 01, 02, 03, 08, 22 | 5 | 45 |
| `webassembly` | 01, 02, 26 | 3 | 47 |
| `go` | 01, 02, 05, 07, 08, 12, 21, 22 | 8 | 42 |
| `java` | 01, 02, 04, 07, 08, 31 | 6 | 44 |
| `kotlin` | 01, 02, 03, 07, 08 | 5 | 45 |
| `csharp` | 01, 02, 03, 07, 08 | 5 | 45 |
| `scala` | 01, 02, 03, 05, 06, 07, 08, 31 | 8 | 42 |
| `php` | 01, 02, 04, 07, 08 | 5 | 45 |
| `ruby` | 01, 02, 04, 07, 08 | 5 | 45 |
| `python` | 01, 02, 03, 04, 06, 07, 08, 12, 16, 21, 22, 39, 47 | 13 | 37 |
| `julia` | 01, 02, 03, 19 | 4 | 46 |
| `r` | 01, 02, 03, 19 | 4 | 46 |
| `matlab` | 01, 02, 03, 19 | 4 | 46 |
| `shell` | 01, 02, 07, 08 | 4 | 46 |
| `powershell` | 01, 02, 03, 19 | 4 | 46 |
| `swift` | 01, 02, 03, 19 | 4 | 46 |
| `objective-c` | 01, 02, 03, 19 | 4 | 46 |
| `haskell` | 01, 02, 03, 19 | 4 | 46 |
| `elixir` | 01, 02, 03, 19 | 4 | 46 |
| `erlang` | 01, 02, 03, 19 | 4 | 46 |
| `ocaml` | 01, 02, 03, 19 | 4 | 46 |
| `fsharp` | 01, 02, 03, 19 | 4 | 46 |
| `clojure` | 01, 02, 03, 19 | 4 | 46 |
| `sql` | 01, 02, 05, 07, 08 | 5 | 45 |
| `graphql` | 01, 02, 03, 05, 07, 08 | 6 | 44 |
| `terraform` | 01, 02, 03, 19 | 4 | 46 |
| `yaml` | 01, 02, 03 | 3 | 47 |
| `dockerfile` | 01, 02, 03 | 3 | 47 |
| `protobuf` | 01, 02, 03, 05, 06, 08, 21, 22, 31, 49 | 10 | 40 |
| `solidity` | 01, 02, 03, 19 | 4 | 46 |
| `vyper` | 01, 02, 03, 07, 19 | 5 | 45 |
| `lua` | 01, 02, 04, 07, 08 | 5 | 45 |
| `fortran` | 01, 02, 03, 19 | 4 | 46 |
| `cobol` | 01, 02, 03, 19 | 4 | 46 |
| `verilog` | 01, 02, 03, 19 | 4 | 46 |
| `vhdl` | 01, 02, 03, 19 | 4 | 46 |
| `systemverilog` | 01, 02, 03, 19 | 4 | 46 |

## Coverage by requirement

| Requirement | Registered scope | Partial | Unassessed |
| --- | --- | ---: | ---: |
| LANG-01 | Automatic language, dialect, version and framework identification | 47 | 0 |
| LANG-02 | Grammar-aware source parsing | 47 | 0 |
| LANG-03 | Abstract syntax trees with exact source ranges | 34 | 13 |
| LANG-04 | Native compiler and interpreter integration | 9 | 38 |
| LANG-05 | Type systems and semantic analysis | 7 | 40 |
| LANG-06 | Functions, symbols, references and scope resolution | 5 | 42 |
| LANG-07 | Control-flow and data-flow analysis | 22 | 25 |
| LANG-08 | Automatic dependency graph generation | 24 | 23 |
| LANG-09 | Cross-language interoperability analysis | 2 | 45 |
| LANG-10 | Memory, ownership and resource analysis | 0 | 47 |
| LANG-11 | Concurrency and asynchronous behaviour analysis | 0 | 47 |
| LANG-12 | Framework and library intelligence | 4 | 43 |
| LANG-13 | Language-specific vulnerability detection | 0 | 47 |
| LANG-14 | Specialised programming language AI agents | 0 | 47 |
| LANG-15 | Versioned authoritative programming language knowledge base | 0 | 47 |
| LANG-16 | Language-specific execution and testing adapters | 2 | 45 |
| LANG-17 | Implementation-linked mathematical verification | 0 | 47 |
| LANG-18 | Automatic toolchain selection | 0 | 47 |
| LANG-19 | Extensible language adapter architecture | 20 | 27 |
| LANG-20 | Independent semantic analysis qualification | 0 | 47 |
| LANG-21 | Structured semantic evidence and reporting | 5 | 42 |
| LANG-22 | Incremental semantic and proof invalidation | 7 | 40 |
| LANG-23 | Generated code, macros and metaprogramming analysis | 0 | 47 |
| LANG-24 | Compiler, runtime and architecture-specific behaviour | 0 | 47 |
| LANG-25 | Multi-language whole-system behaviour analysis | 0 | 47 |
| LANG-26 | Binary and compiled software intelligence | 1 | 46 |
| LANG-27 | Source-to-binary verification | 0 | 47 |
| LANG-28 | Reproducible build verification | 0 | 47 |
| LANG-29 | Specification completeness verification | 0 | 47 |
| LANG-30 | Test oracle intelligence | 0 | 47 |
| LANG-31 | Differential testing | 6 | 41 |
| LANG-32 | Coverage-guided fuzz testing | 0 | 47 |
| LANG-33 | Abstract interpretation | 0 | 47 |
| LANG-34 | Advanced proof composition | 0 | 47 |
| LANG-35 | Temporal and liveness verification | 0 | 47 |
| LANG-36 | Numerical correctness verification | 0 | 47 |
| LANG-37 | Real-time and embedded software testing | 0 | 47 |
| LANG-38 | Compiler correctness and trusted computing base | 0 | 47 |
| LANG-39 | Runtime verification | 1 | 46 |
| LANG-40 | External dependency and environment simulation | 0 | 47 |
| LANG-41 | Unknown and proprietary language onboarding | 0 | 47 |
| LANG-42 | Semantic intelligence self-calibration | 0 | 47 |
| LANG-43 | Language adapter security and governance | 0 | 47 |
| LANG-44 | Automatic verification strategy selection | 0 | 47 |
| LANG-45 | Compiler optimisation and transformation verification | 0 | 47 |
| LANG-46 | Information-flow and privacy verification | 0 | 47 |
| LANG-47 | Test generation quality and independence | 1 | 46 |
| LANG-48 | Verification evidence lifecycle | 0 | 47 |
| LANG-49 | Language interoperability and interface correctness | 1 | 46 |
| LANG-50 | Whole-system assurance assessment | 0 | 47 |

## Reproduce the observations

From a clean checkout of the linked source revision, use Node 22.24.0
and the installed backend dependencies. The JSON includes each exact
scope, implementation path and fixture reference. Supplying a language
ID narrows the output without changing classifications.

```sh
node --test backend/test/language-requirement-trace.test.js
node scripts/testlab-language-trace.mjs > /tmp/testlab-language-trace.json
sha256sum /tmp/testlab-language-trace.json
node scripts/testlab-language-trace.mjs python
```

The unfiltered JSON digest at the linked revision was
`818cf2ba52c4b53c709b3524366f3aad3ceea5755af340c58b97fd69d753b0b9`. A new commit changes
the embedded source revision even when no classifications change.
Regenerate the trace when accepting further engineering.

The trace CLI now includes the committed Git tree ID, tracks both
modified tracked files and untracked checkout content, checks checkout
identity before and after collection, and explicitly states that no
qualification is inferred. Untracked new source cannot masquerade as
a clean committed trace. A clean checkout identity is still not
independent qualification.

Native C/C++ framework manifest coverage now records bounded literal
vcpkg, Conan and CMake declarations, including unpinned dependencies,
version constraints, conditional and override context. Literal angle
header candidates bind to the nearest unambiguous native project
manifest. No compiler external header is opened, no package is installed
or resolved, and no framework runtime is qualified. Raw strings,
multiline comment ambiguity and generated include directives are not
promoted to active references.

An exact source review reconciled two already implemented scoped
capabilities without rebuilding them: the actual native Go-to-CPython
JSON packet transport also supplies cross-language interoperability
evidence (LANG-09); the existing native coverage-guided mutation drivers
and independently expressed declarative oracle supply scoped test
generation/independence evidence (LANG-47). Existing fixture and trace
tests cover the additional correctly attributed criteria. Neither
mapping marks a criterion fully qualified or authorizes arbitrary
customer execution.
