# Go native typed API security review

The protected Go 1.27.5 parser and type checker now resolve a bounded
single-file source subset against a small, explicit trusted API-signature
catalog. No host package import, module cache, build, generated plugin,
compiler directive, cgo or customer-source execution is admitted.
The catalog is intentionally restricted to selected signatures for
`os/exec.Command`, `os.ReadFile`, `net/http.Get`,
`database/sql.DB.Query`, `crypto/md5.Sum` and `crypto/sha1.Sum`;
it is not a complete Go standard-library semantic model.
Native type resolution distinguishes import aliases and local shadowing,
and native constant evaluation distinguishes literal/constant arguments
from values requiring review.

The report identifies review surfaces, not confirmed exploits:
a dynamic executable name or shell command argument, a dynamic SQL text
argument, a dynamic outbound URL or file path, a weak-digest API use,
or an indirect enrolled API reference whose eventual call is unresolved.
Exact original source byte ranges and API/rule identities are retained.
A static SQL argument with a separate parameter does not receive the
dynamic SQL finding within this narrow scope; no SQL-safety theorem is
claimed. A weak digest may be acceptable in non-security contexts.
Unsupported imports, compiler directives, type errors and excessive
evidence remain blocked or unresolved rather than passing.

The registered worker binary and complete trusted Go worker source
inventory are pinned. Protected independently signed sample replay
binds the exact revision, source SHA-256, toolchain and observed findings.
Successful review means consistent observations only, never
vulnerability-free certification. Actual native tests cover the
typed aliases, shadowing, dynamic surfaces, indirect references,
unsupported source, type errors and signed replay. The hosted
separate-account sample is required before further qualification.
LANG-13 advances to partial only for this demonstrated Go profile.
