# Fixed Go generated source origin

A trusted pinned Go helper parses one exact repository-owned source,
identifies an integer constant by native AST byte range and generates a
direct replacement call plus synthetic helper function. Native go/types
must attribute the generated call to the actual helper declaration
with int64 result. Original and emitted byte ranges are distinguished
from the generated-only helper range. A deliberately shifted origin
must not identify the original literal.

Two independent private materializations build exact trusted generator
executables and native Go object bytes from the generated source.
The generated object is never loaded or executed. Exact source,
toolchain, projection and object digest are bound to independent signed
sample review and the separate-account static whole-system trace.
This is scoped Go LANG-23 evidence, not arbitrary go:generate,
user-supplied generator execution, imported generated-code semantics
or production qualification.
