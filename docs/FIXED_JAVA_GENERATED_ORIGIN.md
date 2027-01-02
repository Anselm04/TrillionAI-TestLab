# Fixed Java generated source origin

The pinned JDK compiler Trees attribute one exact repository-owned
original literal and the emitted direct helper call. A trusted bounded
source generator preserves the literal's byte origin separately from
the newly generated helper method's source range. Native executable
elements must resolve the generated call to that exact helper and its
long return type; a shifted origin is rejected. The emitted class
compiles with annotation processing disabled and JDK17 target classfile.
Native javap confirms the generated helper invocation instruction.

Two private compiler runs reproduce the exact generated classfile and
native disassembly. Signed independent sample replay binds source,
revision, native toolchain, source range projection and artifact.
The generated class is never loaded or executed. The profile contributes
scoped Java LANG-23 evidence only, without interpreting arbitrary
generators, annotation processors or customer executable source.
