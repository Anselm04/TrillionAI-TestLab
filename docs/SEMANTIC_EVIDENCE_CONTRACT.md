# Semantic evidence contract

This is a data-integrity contract for future grammar-aware parsers and language
analyzers. It is not a parser, compiler, proof engine or independent authenticator.

The bundle recomputes and verifies the exact sealed HCIE inventory digest, then
requires one parser-status record for every indexed source file. It binds those
records to the tenant, run, immutable revision and policy, and to source-file
digests, analyzer version and digest, and grammar version and digest. It retains source byte and line ranges, symbols,
references, dependency edges, and explicit unresolved/ambiguous states.

Coverage denominators are derived from the complete sealed source inventory. Pending,
unreadable, excluded and inventory-unsupported files remain visible separately;
indexed files without a qualified parser remain visible as parser-unsupported.
An oversized file excluded from capture retains its observed byte count in the
inventory. A semantic dependency edge must come from a successfully or partially
parsed file. A resolved edge can still point to an indexed file whose own parser
coverage is unavailable. Dynamic dispatch, external dependencies, and other
unresolved edges remain visible.

Schema version 2 adds parser runtime digests, visibility provenance and requested
modules on unresolved imports. An attempted parser can report its fingerprints
when it rejects an unsupported encoding. The result remains unsupported and
cannot contribute semantic observations. Version 1 bundles retain their
original canonical representation and remain verifiable.

The digest is deterministic and order-independent. It detects modification of the
canonical bundle but does not establish who produced it; a separately enrolled
signer and independent reviewer are still required. A parser output is not proof
of semantic correctness. Capabilities are declarations in the evidence bundle,
not automatic qualification of a parser.

Run:

```bash
cd backend
node --test test/semantic-evidence.test.js
```
