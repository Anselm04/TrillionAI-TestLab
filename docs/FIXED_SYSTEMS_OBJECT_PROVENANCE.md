# Fixed Zig and Fortran object provenance

This adapter compiles only two exact, repository-owned synthetic functions
for each language. It identifies the enrolled native compiler and fixed
arguments, uses private per-build directories, and compares the complete
relocatable ELF64 bytes from two independent compiler invocations.
Fortran additionally binds the selected assembler and normalizes the
private source path; Zig uses private local and global caches.

The bounded native artifact decoder checks two exact global function
symbols, their executable section ranges, and their byte digests. An
independent GNU readelf symbol projection must agree. The artifact
and projection digests participate in signed worker/reviewer replay.
Malformed section or symbol metadata, wrong toolchain identity, substituted
source, changed revision or inconsistent reproduction cannot be accepted.

This advances only scoped LANG-26, LANG-27 and LANG-28 evidence.
It does not claim DWARF source-line reconstruction, arbitrary source
equivalence, instruction interpretation, linking, execution of objects,
independent production hosts, or general language qualification.
