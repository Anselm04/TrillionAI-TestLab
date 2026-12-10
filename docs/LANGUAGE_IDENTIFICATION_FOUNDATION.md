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
each recognized language. The execution registry records platform, toolchains,
prerequisites, scope limits, and the observed revision, CI run, workflow and
fixture paths for each declared profile. JavaScript has partial execution
coverage through the Docker and QEMU Node.js 22 test profiles. Python has a
separate grammar-backed parse profile for pinned CPython 3.12.8. That profile
parses submitted source as data inside the recorded QEMU guest. It does not
execute a Python program, and catalog-level semantic analysis stays
`NOT_IMPLEMENTED`. Fixture qualification applies only to the recorded CI
environments. Every other language, and every unlisted language, stays
`UNSUPPORTED`. Every entry starts `NOT_EXECUTED` for a customer run, regardless
of fixture qualification. The endpoint does not initialize or test the local
toolchains.

Run `node --test test/language-capabilities.test.js` from `backend` to check
the coverage declarations. CI's Docker end-to-end test exercises the
authenticated endpoint. The [VM qualification](VM_NODE_EXECUTION.md) documents
the actual fixture limits and external acceptance gates.
