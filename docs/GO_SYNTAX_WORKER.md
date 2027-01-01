# Go syntax worker

The standalone worker in `backend/tools/go-syntax` uses the Go 1.27.5 standard-library parser. Build it with `GO111MODULE=off GOENV=off GOTOOLCHAIN=local go build .` from that directory after installing the pinned toolchain.

Supply one version 1 JSON request on standard input with `path`, `revisionSha256`, `sourceSha256` and `sourceBase64`. The path is a submitted repository-relative `.go` file. The worker checks the digest and UTF-8 source, and reports package name, import declarations and exact top-level declaration ranges. Offsets are UTF-8 byte offsets with exclusive end positions. Reported line numbers come from the physical source.

The worker parses source as data and uses no project module resolution. The current syntax contract covers one file. Submitted type checking is a separate mode: `go/types` checks only the files inside the submitted module, on target `gc/amd64`, and does not read a module cache. That mode can be replayed by the isolated sample worker and reviewer. Types outside the module stay unresolved. Build selection stays `NOT_EVALUATED`. Source is not executed. Catalog semantic analysis and public workload qualification remain separate. A signed decision for that check is not a product release.

`GET /languages` reports Go parsing and submitted type checking as `FIXTURE_QUALIFIED` and `PARTIAL`. Both profiles cite CI job `go-syntax-parser`, run `50224154888`, revision `821c33cdc6f53b6dbe664437da9dc102ed90bbdf`. That run is not a QEMU guest. Catalog `semanticAnalysis` stays `NOT_IMPLEMENTED`, and neither profile uses a run status other than `NOT_EXECUTED`.

The `--control-flow` mode records syntactic successors for named functions, methods and function literals in that one file. A function literal is a separate region reached by a `LITERAL` edge from the expression that contains it. The literal body is not inlined into the enclosing function. Each region lists its `defer` statements in LIFO source order. The list includes a defer that is not on every path. It does not decide which calls run, and it does not model panic, recover or goroutine scheduling. `goto`, a label on any statement other than a loop, switch or select, and fallthrough in a type switch clear the graph. Source is not executed. This is not catalog semantic analysis.

One immutable single-file sample can also be registered in the execution journal, parsed again by a separate reviewer invocation, and given a signed internal release decision for that sample only. The decision stays `NOT_CERTIFICATION`, with source unexecuted, semantic analysis unimplemented, catalog run status `NOT_EXECUTED`, and both production readiness and deployment authorization false. It is not a product release.

## Static test discovery

Run the pinned worker with `--test-discovery` and the version 1 source request
above. This opt-in mode uses the same parser and request, source, AST and
output limits. The outer status describes parsing. A parsed file includes
`testDiscovery` and omits the normal package and declaration inventory.
The standard syntax profile and its signed sample format remain unchanged.

The mode recognizes a direct `testing` import, including an explicit alias,
and top-level functions with Go's Unicode name boundary for `Test`,
`Benchmark` and `Fuzz`. Each candidate needs a body, one pointer parameter
qualified by the imported name (`T`, `B` or `F` respectively), no type
parameters and no return values. `TestMain(*testing.M)` has a separate
harness range. `TestMain(*testing.T)` is a test candidate. The ranges
cover the import specification or entire function, with zero-based,
half-open UTF-8 byte offsets and one-based physical lines. Source text and
function names are excluded.

- `SCANNED` describes a syntax-only inventory in file order.
- `NOT_ASSESSED` covers names outside the visible `*_test.go` profile.
- `INCOMPLETE` withholds the inventory for unmodeled signatures, conflicting
  declarations, ambiguous or dot imports, cgo and example declarations.
- `TRUNCATED` withholds the inventory above 256 candidates.

The worker does not execute source or resolve package identities. For
ordinary imports it uses the last path segment as a conservative check
for possible conflicts with the `testing` qualifier. Build constraints,
package-wide declarations, example output, subtests, runtime collection
and coverage remain unassessed. The signed syntax verifier does not issue
a discovery decision.

Run the following from `backend/tools/go-syntax` with Go 1.27.5 to compare
the static declarations against the repository's controlled fixture.

```sh
export GO111MODULE=off GOENV=off GOTOOLCHAIN=local
go test -v .
go test -list=. ./testdata/discovery
go test -v ./testdata/discovery
```

The fixture lists `TestΔ`, `BenchmarkLength` and `FuzzLength`. Only the
controlled fixture is run by these commands. The existing Node integration
suite in `backend/test/go-parser-imports-e2e.mjs` checks the worker output,
tampered input, deterministic replay and signature mismatch handling.

## Reviewed Go declaration evidence (partial LANG-21)

`backend/src/go-semantic-evidence.js` exports `reviewGoSemanticEvidence` for a
single approved `go-1.27.5-syntax-sample`. The coordinator supplies the
original durable observation and signed review bundle, distinct enrolled
public keys, an approved replay callback and toolchain digests. It must also
supply the original run, profile, definition, tenant, policy, revision and
sealed inventory digest independently of the report. Supply the retained
`expected.bundleSha256` on subsequent reviews to detect a changed projection.
The original Go signatures cover the sample and version. The tenant, policy
and binary identities rely on the coordinator's separate enrollment.

A successful projection requires one indexed immutable HCIE object, a
passed observation, an accepted independently reproduced parse, matching
worker, parser and runtime digests and a fresh untruncated matching replay.
Physical lines start at one. Byte offsets are zero-based, half-open UTF-8
ranges over the original LF or CRLF bytes, unaffected by Go line directives.
The one MiB sample limit and ASCII identifier constraints of the signed
profile still apply. The source reviewer checks immutable object identity
and the symbol ranges against those bytes.

The v2 bundle contains whole-declaration ranges for named functions and
methods. Export visibility reflects identifier spelling only. Package
initializers, blank identifiers and import, type, constant and variable
groups retain their signed ranges in the separate declarations list.
Each distinct Go import path produces one unresolved v2 dependency.
For example, `import (a "fmt"; b "fmt")` contributes two occurrences to
`importOccurrenceCount` and one path to `uniqueImportPathCount`. The signed
report preserves both path occurrences in order, and replay rejects a missing
occurrence even if the dependency set is identical. The syntax profile
does not record aliases or resolve their bindings.

The scope excludes reference binding, type
resolution, build selection, execution and any claim of complete semantic
coverage. The wrapper reports the signed decision and report digests
alongside the bundle for retention with the original receipt.

Run the controlled integration fixture from the repository root using
Node 22 and Go 1.27.5. The fixture measures the worker and the local
`go/parser` and `runtime` archives. It registers a durable sample, verifies
the stored decision, replays the parse against HCIE and rejects altered
receipts, sources, toolchain pins, scope, ranges, imports and truncation.
The keys and review callback run in the test process. Production isolation
of the reviewer remains unqualified by this fixture.

```sh
export GO111MODULE=off GOENV=off GOTOOLCHAIN=local
worker_dir="$(mktemp -d)"
(cd backend/tools/go-syntax && go build -o "$worker_dir/go-syntax" .)
node backend/test/go-parser-imports-e2e.mjs "$worker_dir/go-syntax" "$(command -v go)"
```
