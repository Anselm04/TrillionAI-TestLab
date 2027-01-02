# Fixed Kotlin and Scala JVM classfile provenance

The enrolled native Kotlin 2.2.21 and Scala 3.3.8 compiler distributions
compile their exact independently defined fixed source files to JVM 17
classfiles, with only enrolled standard library dependencies and no added
plugins. The Scala source root is mapped to the private build directory,
and both compiler invocations use relative source names. No class is
loaded or executed.

The bounded classfile decoder checks the expected fixed class,
constructor, branch and defined direct call, method descriptors and
instruction/branch/source line ranges. JDK 21 javap independently
disassembles the actual classfile and its closed opcode projection must
match. Two clean directories reproduce exact classfile bytes and the
compiler metadata output: Kotlin module metadata or Scala TASTy.
Those metadata artifacts are **opaque digests**, not language-specific
metadata interpretation claims. The output inventory is pinned and
rechecked. Signed independent rerun binds exact source, revision, native
compiler, classfile, auxiliary metadata and disassembly projection.

Malformed instructions, wrong source identity, substituted fixture
bytes and invalid toolchain identities are rejected. No general JVM
verification, arbitrary source/classfile equivalence, execution or
intended-host qualification is asserted. LANG-26, LANG-27 and LANG-28
remain partial for Kotlin and Scala.
