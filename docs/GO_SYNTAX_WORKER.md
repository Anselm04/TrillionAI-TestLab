# Go syntax worker

The standalone worker in `backend/tools/go-syntax` uses the Go 1.27.5 standard-library parser. Build it with `GO111MODULE=off GOENV=off GOTOOLCHAIN=local go build .` from that directory after installing the pinned toolchain.

Supply one version 1 JSON request on standard input with `path`, `revisionSha256`, `sourceSha256` and `sourceBase64`. The path is a submitted repository-relative `.go` file. The worker checks the digest and UTF-8 source, and reports package name, import declarations and exact top-level declaration ranges. Offsets are UTF-8 byte offsets with exclusive end positions. Reported line numbers come from the physical source.

The worker parses source as data and uses no project module resolution. The current syntax contract covers one file. Submitted type checking is a separate mode: `go/types` checks only the files inside the submitted module, on target `gc/amd64`, and does not read a module cache. That mode can be replayed by the isolated sample worker and reviewer. Types outside the module stay unresolved. Build selection stays `NOT_EVALUATED`. Source is not executed. Catalog semantic analysis and public workload qualification remain separate. A signed decision for that check is not a product release.

`GET /languages` reports Go parsing and submitted type checking as `FIXTURE_QUALIFIED` and `PARTIAL`. Both profiles cite CI job `go-syntax-parser`, run `50224154888`, revision `821c33cdc6f53b6dbe664437da9dc102ed90bbdf`. That run is not a QEMU guest. Catalog `semanticAnalysis` stays `NOT_IMPLEMENTED`, and neither profile uses a run status other than `NOT_EXECUTED`.

One immutable single-file sample can also be registered in the execution journal, parsed again by a separate reviewer invocation, and given a signed internal release decision for that sample only. The decision stays `NOT_CERTIFICATION`, with source unexecuted, semantic analysis unimplemented, catalog run status `NOT_EXECUTED`, and both production readiness and deployment authorization false. It is not a product release.
