# Native cross-platform object intelligence

The admitted Clang SDK actually compiles a fixed C and C++ source for
four targets: AMD64 and ARM64 Windows COFF relocatable objects and
x86_64 and ARM64 Apple Mach-O relocatable objects. The bounded binary
decoder independently checks each target's headers, section and symbol
tables and native external-call relocation, rejects out-of-bound
metadata, invalid symbol indices and corrupt or truncated objects.
Exact source identity and compilation settings bind the two native
defined functions and external dependency relocation.

Actual initial Windows COFF output included a changing timestamp
despite SOURCE_DATE_EPOCH. The compiler's declared /Brepro profile
sets the timestamp to zero and two independent fresh builds reproduced
exact bytes. All four targets now independently reproduce byte
identity in a separate signed static reviewer process, bound to the
exact authority, project, revision, compiler and fixture. The
immutable fixture manifest is distinct from the original native
semantic adapter; revocation is independently checked.

This is object-level static evidence, scoped LANG-24/26/27 for C
and C++. It does not yet parse/qualify PE executables, Mach-O
executables or arbitrary binary dialects, prove linked program
semantics, execute the code on Windows or Apple hardware, or imply
physical target or production qualification.

## Fixed native cross-target binary intelligence

Pinned Clang compiled C and C++ freestanding source into four real
relocatable Windows COFF and Apple Mach-O objects (x64/ARM64). The
bounded parser inspects defined function symbols, native code sections
and external call relocation; independently signed replay reproduces
every object byte. Windows builds explicitly zero nondeterministic
timestamps with the compiler's reproducible-build mode.

Pinned Go compiled a fixed dependency-free module into real Windows
PE32+ and Darwin Mach-O executable images for x64/ARM64. The bounded
parser validates file and virtual bounds, maps executable entry points
to file-backed code, distinguishes nonloaded DWARF data, and permits the
observed x86-64 initial thread state only in its exact registered form.
Fresh independent builds reproduced all four exact artifact hashes and
sealed them in a revocable static review. Altered evidence, unconfirmed
tools, malformed headers and wrong target observations are rejected.
No binaries were executed on these targets, no signature was verified,
and no actual hardware, deployment, or arbitrary source equivalence
claim is made. LANG-24/26/27 remain partial.
