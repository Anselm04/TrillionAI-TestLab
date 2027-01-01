# Language identification foundation

The LANG-01 detector in `backend/src/language-intelligence.js` combines registered
suffixes, special filenames, optional declared language, selected shebangs and
WebAssembly magic. A contradiction returns `CONFLICT` with no chosen language.
C/C++ headers and Objective-C/MATLAB `.m` files remain ambiguous even with a
matching declaration. The extensionless fixtures for MATLAB and Objective-C rely
on declared metadata. SQL dialect and assembly architecture still need context.

The input limit is 64 MiB. The detector hashes the complete byte sequence. For
non-WebAssembly input it checks every byte for invalid UTF-8 and NULs, including
tails beyond the first 8 KiB. Either condition yields `UNIDENTIFIED` and
`NON_TEXT`, even with a declared language. Ill-formed JavaScript strings are
rejected before conversion can replace unpaired surrogates. Only two complete
initial lines of at most 514 bytes each are inspected for directives.

## Scope of evidence

- An interpreter basename or a simple `env` or `env -S` command identifies a
  script family. Deno, Bun, env assignments and unrecognized launchers supply no
  interpreter evidence. Numeric Python, Ruby, Lua and PHP executable suffixes
  record a requested interpreter version. The installed runtime remains unknown.
- Explicit bash, dash and zsh shebangs record a shell dialect. Generic sh leaves
  the dialect open. A complete initial Protocol Buffers syntax declaration
  records proto2 or proto3 for an already identified schema. Parser coverage
  remains separately scoped.
- A leading YAML 1.1 or 1.2 directive followed immediately by a document start
  marker records the first document's declared version. Later documents and
  grammar conformance remain unassessed.
- A complete WebAssembly core v1 header records the binary format version.
  Structural module validation and execution remain separate.

Run `node --test backend/test/language-intelligence.test.js` from the repository
root. The 66 local Node 22.24.0 checks include a positive sample, conflicting
evidence and a NUL control for each of the 47 registrations. A separate boundary
check used a 64 MiB TypeScript input and changed its last byte from a space to
0xff and then NUL. Only the space-ending sample was identified. These checks
leave framework identification, broader dialect and version coverage, semantic
analysis and independent product qualification open.

Authenticated `GET /languages` also exposes a versioned `coverage` object for
each recognized language. Coverage schema version 2 separates execution
profiles from parsing profiles. JavaScript has partial execution coverage through the Docker and QEMU Node.js 22
test profiles and a fixture-qualified bounded declaration scan. That scan is
not an ECMAScript grammar and does not parse TypeScript or JSX. Its recorded
evidence is a runner unit test rather than a QEMU guest run.
TypeScript has a separate fixture-qualified TypeScript 6.0.3 parse-only
profile. That profile does not type-check, emit, execute source, or accept
JSX. Its evidence is backend run `48536226365` on
`38dd39f17933abf738cb8f414da27295c4a6ee29` and main run `48536905488` on
`9940cd962e9e7f2e4d6e2cea19179f79fe9d9ef0`. Neither run is a QEMU guest.
Python has fixture-qualified CPython 3.12.8 syntactic parsing, including the
recorded QEMU guest, and no execution profile. That parsing is not semantic
analysis: bindings are not resolved and customer source is not executed.
Fixture qualification applies only to the recorded CI revision, workflow and
fixtures. Consult the executable language catalog for other scoped parser profiles.
An unlisted language stays `UNSUPPORTED`.
Every entry starts `NOT_EXECUTED` for a customer run, regardless of fixture
qualification. The endpoint does not initialize or test the local toolchains.

Run `node --test test/language-capabilities.test.js` from `backend` to check
the coverage declarations. CI's Docker end-to-end test exercises the
authenticated endpoint. The [VM qualification](VM_NODE_EXECUTION.md) documents
the actual fixture limits and external acceptance gates.
