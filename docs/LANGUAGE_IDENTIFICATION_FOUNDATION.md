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
