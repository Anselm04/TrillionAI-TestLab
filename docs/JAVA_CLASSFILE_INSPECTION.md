# Bounded Java classfile structure and fixed compilation provenance

The backend Java classfile inspector reads bytes without loading or executing
classes. It accepts classfile major versions 52–65 with minor version zero,
within fixed byte, pool, method, instruction, branch and debugging budgets.
It checks constant-pool reference categories, descriptors, instruction lengths,
switch padding and branch boundaries, exception regions, and source line
anchors. Unsupported bytecode, malformed structure and exhausted budgets are
rejected. Unknown attributes are counted, not semantically interpreted.

The fixed JDK 21 qualification compiles the exact embedded Fixture.java in
two independently created private directories with annotation processing
disabled, an empty class/source path and source/line debug metadata. Native
javap independently exposes method signatures, instruction offsets and
opcodes, branch targets, exception regions and line anchors. Its projection
must match the byte parser. The two classfiles and their projections must
match exactly; source, toolchain and artifact pins are rechecked. A separate
signed sample reviewer reruns the fixed observation and binds the report
digest to the same source, revision and toolchain. These are scoped local
observations, not independent intended-host qualification.

The implementation does **not** run the JVM type verifier, load code, resolve
the complete linkage graph, reconstruct all source, certify arbitrary customer
compilation, or assert the meaning of StackMapTable, bootstrap methods,
annotations or other unparsed attributes. No class is executed. LANG-26,
LANG-27 and LANG-28 remain partial for Java.

Reference: [Java Virtual Machine Specification, Java SE 21, Chapter 4](https://docs.oracle.com/javase/specs/jvms/se21/html/jvms-4.html).
