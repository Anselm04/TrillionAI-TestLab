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

## Rechecking preserved physical source locations

`reviewSemanticSources` in `backend/src/semantic-source-review.js` requires
an HCIE source store, a canonical semantic bundle and a separately retained
scope. Pin `tenantId`, `runId`, `revisionSha256`, `policySha256`,
`inventoryDigest` and `bundleSha256` before accepting input. Reading these
values solely from an untrusted bundle would provide no authentication.
The verifier reads content-addressed source objects and checks identity,
immutable ownership, digest, byte count, UTF-8 boundaries, physical
lines and scope containment. It refuses inconsistent locations, cyclical
scope links, cancellation, capacity loss and changed files. Use the
default bounded review for up to 4,096 files and 100,000 records with
16 MiB per object and 128 MiB total. Partition larger submissions into
separately scoped inventories without omitting undiscovered work.

`SOURCE_RANGES_VERIFIED` only confirms the described source locations.
Unavailable or partial inventory produces `INCOMPLETE` or an error.
Unresolved names remain unresolved, and language-specific normalization
can require additional adapters. A generic declaration check requires a
literal name within the first 8,192 bytes. Python additionally checks
the worker's stable IDs and declaration and reference spelling.

`createPythonSemanticReplay` in `backend/src/python-semantic-replay.js`
enrolls a single-file CPython adapter supplied by the trusted coordinator.
The HCIE review callback requires a second report ID, matching normalized
grammar evidence, an identical semantic bundle and an immutable source
review before accepting the proposed partition. The worker fixture uses
a new QEMU invocation with the same approved analyzer. Repetition detects
disagreement but cannot detect a shared parser defect or establish
separate service identities. Production acceptance requires independent
reviewer custody and policy enrollment.

Run the following checks from the repository root with Node 22 and
CPython 3.12.8. The Python script argument is the interpreter path.

```sh
node --test backend/test/semantic-source-review.test.js backend/test/python-semantic-replay.test.js
node backend/test/python-semantic-source-e2e.mjs /absolute/path/to/python3.12
```

The CPU-only fixtures verify retained bytes, non-ASCII offsets and
negative line evidence. The VM workflow separately executes
`backend/test/python-ast-vm-e2e.mjs` on the approved guest image.

## Schema 3 for CPython import declarations

Pass `schemaVersion: 3` explicitly to `createSemanticEvidenceBundle` and
supply the unchanged arrays from the pinned Python AST adapter. Automatic
version selection and the canonical version 1 and 2 digests remain unchanged.
A version 2 edge cannot establish which member, alias or occurrence was
observed. Rebuild version 3 from the original worker records or a fresh
approved observation.

Version 3 binds each `PYTHON_IMPORT` from `testlab-python-ast` to its
indexed path and source digest, requested module, unresolved reason,
half-open UTF-8 byte range and inclusive physical lines. The worker ID is
SHA-256 of the UTF-8 compact JSON array
`[fromPath,"PYTHON_IMPORT",requested,startByte,endByte]`.
Repeated statements at different offsets have distinct identities.
Conflicting or duplicate IDs fail validation. This also rejects repeated
copies of one module within a single plain import when the worker emits
identical IDs. A from-import retains its ordered `importedMembers` array
of `{name, alias}` records, with null for an absent alias. The worker
caps this list at 4,096 and represents a wildcard as one unaliased member.
Plain imports carry one edge per module and no separate alias field.
The source digest binds the original statement bytes.

`reviewSemanticSources` verifies these IDs during canonical reconstruction
and compares each reported statement with the preserved source. Checks
cover UTF-8 boundaries, CR, LF and CRLF line positions, module spelling,
member order, aliases, continuations and shared plain-import spans.
The version 3 response counts the checked edges in `verifiedPythonImports`.
A successful location check leaves each import unresolved. The check
cannot discover omitted statements, establish the enclosing syntax of
an apparent declaration, infer names bound by plain import aliases or
prove runtime resolution. Compare the full output with an enrolled
parser replay before using it as grammar evidence.

Run both the legacy digest tests and the version 3 source checks with Node 22.

```sh
node --test backend/test/semantic-evidence.test.js backend/test/semantic-source-review.test.js
```
