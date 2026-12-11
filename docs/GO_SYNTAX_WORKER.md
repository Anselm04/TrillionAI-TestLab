# Go syntax worker

The standalone worker in `backend/tools/go-syntax` uses the Go 1.27.5 standard-library parser. Build it with `GO111MODULE=off GOENV=off GOTOOLCHAIN=local go build .` from that directory after installing the pinned toolchain.

Supply one version 1 JSON request on standard input with `path`, `revisionSha256`, `sourceSha256` and `sourceBase64`. The path is a submitted repository-relative `.go` file. The worker checks the digest and UTF-8 source, and reports package name, import declarations and exact top-level declaration ranges. Offsets are UTF-8 byte offsets with exclusive end positions. Reported line numbers come from the physical source.

The worker parses source as data and uses no project module resolution. The current contract covers single-file syntax. Types, dependencies, runtime behavior and isolated public workload qualification are separate work.
