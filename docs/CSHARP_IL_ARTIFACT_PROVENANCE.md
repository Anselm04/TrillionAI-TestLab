# Fixed C# deterministic managed IL and portable PDB

The actual pinned Roslyn compiler directly compiles the immutable fixed
C# 12 source to a PE32 managed library and portable PDB, with deterministic
compilation and private path mapping. Two clean build directories reproduce
both artifacts byte for byte. The fixed library is never loaded or executed.

A separately compiled repository-owned metadata reader uses PEReader and
MetadataReader to inspect three fixed methods and their IL instruction
boundaries, branch targets, direct call and exception region, and portable
PDB sequence points. It validates that the PDB identity matches the PE code
view identity and that source paths map to the fixed source. The independent
Node-side PE parser checks the CLR metadata root, section bounds and raw RVA
mapping, rehashes the IL bytes, and compares each native method digest.
The portable PDB header and exact digest are independently bound. The
compiler, source, helper, artifacts and native report are rechecked.

Malformed PE and PDB headers, a genuine PDB produced for different source,
and altered fixed source are rejected. The signed reviewer independently
repeats the observation, and the registered static evidence kind can be
used only for its declared whole-system artifact check. No CLR type
verification, general compiler/source equivalence, arbitrary assembly
execution or live host qualification is claimed. LANG-26, LANG-27 and
LANG-28 remain partial.
