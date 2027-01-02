# Java native revision dependency impact

The existing pinned closed javac analysis already attributes actual static
method declarations, references, exact source ranges, call targets and
argument types in submitted scalar Java files. This reviewer reuses that
native evidence rather than rebuilding another compiler adapter. Each
revision must independently reproduce the exact compiler observation;
per-file source and semantic hashes include the resolved target method
signature, and each observed cross-file call becomes a dependency edge.

Comparing two different native-qualified revisions reverses both graphs
to produce a conservative recheck set. Changes to a callee, overload
resolution and removed source or references propagate to affected callers;
an unresolved compiler observation blocks confirmation. Independent signed
manifest review binds the native result and refuses cache authorization.
This is scoped advisory dependency impact, not a complete Java classpath,
dynamic-dispatch or source proof, nor permission to reuse old evidence.
