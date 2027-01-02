# Fixed CPython checked-hash bytecode provenance

This fixed synthetic fixture is compiled (never executed or imported) with
pinned CPython 3.12.8, isolated/no-site mode, optimization level zero and
checked-hash pyc invalidation. The source file name embedded in the code
objects is fixed. The worker accepts only the exact repository-owned
fixture and a fresh destination within the private role process's temporary
directory. Only the just-built artifact is deserialized, never arbitrary
customer-provided marshal/pyc bytes.

Native disassembly projects code object identity, instruction boundaries,
opcodes, conditional and backward branches, exception table regions and
source line/column anchors. The archived projection must match a separate
in-memory compile of the same exact source. Two clean directory builds must
produce the same bytes. The Node boundary independently checks the pyc
header, pinned CPython magic and expected source hash, and computes artifact
and payload SHA-256; the source SHA-256 is separately bound because
Python's cache invalidation hash is not a cryptographic source attestation.
The binary and enrolled library/helper identities are rechecked. Independent
signed replay binds exact source, revision, toolchain, artifact and projection.

Malformed headers, altered fixed source, missing branches and exception
controls, and inconsistent observations are refused. This is fixed-source
evidence, not general source/bytecode equivalence, an arbitrary bytecode
verifier, an execution claim or an intended-host qualification. Python
LANG-26, LANG-27 and LANG-28 remain partial.
