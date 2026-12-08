# Grammar-aware HCIE chunking

This extension consumes independently reviewed parser output and selects chunk
boundaries at ordered, non-overlapping top-level syntax-node ends. It preserves
exact byte and line accounting and retains bounded byte fallback for oversized
syntax nodes, large unparsed gaps, and files without grammar boundaries.

Parser evidence is bound to the immutable revision, source path and source digest,
language/version, analyzer digest and grammar digest. A distinct verifier must
accept the exact parser-evidence digest before chunking proceeds. Each stored
chunk carries the parser evidence digest, grammar identity, partition mode and
reviewer identity, so a later grammar or parser change cannot silently reuse a
byte-identical chunk as if its analysis context were unchanged.

This module does not implement a parser or prove that the parser is correct.
Parser outputs remain subject to language-specific fixtures, independent
qualification and toolchain provenance. Byte fallback is explicit, not a claim
of grammar-aware coverage.

Run:

```bash
cd backend
node --test test/hcie-grammar-chunks.test.js
```
