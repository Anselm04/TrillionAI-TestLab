# Grammar-aware HCIE chunking

This extension consumes independently reviewed parser output and selects chunk
boundaries at ordered, non-overlapping top-level syntax-node ends. It preserves
exact byte and line accounting and retains bounded byte fallback for oversized
syntax nodes, large unparsed gaps, and files without grammar boundaries. A
forward cursor advances through reviewed syntax boundaries once as chunks are
read, and the configured chunk count limit applies to both partition modes.

Parser evidence is bound to the immutable revision, source path and source digest,
language/version, analyzer digest and grammar digest. A distinct verifier must
accept the exact parser-evidence digest before chunking proceeds. Chunk
descriptors use the source, parser metadata, and reviewer identity captured
for that review, including across capacity checks. Each stored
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

## Reviewed native syntax

Use `createReviewedNativeGrammarEvidence` with an accepted stored native syntax observation and its exact source bytes. It projects the direct children of the parser root into byte and line boundaries, uses the approved toolchain fingerprint for grammar identity, and revalidates the stored worker and reviewer evidence before partitioning. Source substitutions, changed boundaries and syntax failures cannot be used as reviewed grammar boundaries.

The hosted fixture exercises Julia and Vyper from parser collection and independent reproduction through sealed chunk indexing and SQLite reopen. The projection provides partition boundaries and keeps the existing source accounting, resource checks and byte fallback. It records no program behavior or test verdict.
