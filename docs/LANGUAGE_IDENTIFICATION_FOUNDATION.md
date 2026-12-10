# Language identification foundation

This module is the first executable increment for LANG-01. It provides deterministic
file-extension, special-filename, shebang and WebAssembly magic identification across
the initial language inventory. Ambiguous suffixes such as C/C++ headers and
Objective-C/MATLAB `.m` files remain explicitly unresolved. SQL dialect and
assembly architecture are not inferred without build or project context.
Shebang detection examines the interpreter token and leaves multi-language
Deno and Bun invocations unresolved by interpreter alone. Extension and shebang
signals are based on a bounded UTF-8 prefix rather than parsing the full file.

It deliberately does **not** claim grammar parsing, language-version detection,
framework detection, symbol resolution or semantic understanding. Those remain
separate LANG requirements and must be backed by pinned toolchains, parser/compiler
adapters and independently replayed fixtures.

Run:

```bash
cd backend
node --test test/language-intelligence.test.js
```

The catalog is an identification vocabulary, not a statement that every listed
language has a qualified parser, compiler, test runner or semantic analyzer.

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
fixtures. Every other language, and any unlisted language, is `UNSUPPORTED`.
Every entry starts `NOT_EXECUTED` for a customer run, regardless of fixture
qualification. The endpoint does not initialize or test the local toolchains.

Run `node --test test/language-capabilities.test.js` from `backend` to check
the coverage declarations. CI's Docker end-to-end test exercises the
authenticated endpoint. The [VM qualification](VM_NODE_EXECUTION.md) documents
the actual fixture limits and external acceptance gates.
