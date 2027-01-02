# Native closed submitted Java semantics

The previous Java compiler binding probe was limited to three known scalar
fixtures. This separate bounded multi-file capability accepts explicit
submitted ASCII Java files, verifies their exact revision and source hashes
and attributes them using the actual pinned JDK javac compiler, with no
classpath, sourcepath, imports or annotation processors.

Actual method symbols bind submitted static scalar overloads and direct
cross-file calls. Native parameter/return and inferred local types, exact
physical declaration/reference/call ranges and argument parameter type
widening are captured. Cross-file call dependency edges are derived from
the actual compiler bindings. Compiler diagnostics for incompatible
arguments and absent submitted provider are preserved; external methods,
members, imports, unsupported syntax and source admission mismatches do
not produce positive observations.

Only the trusted helper is source-launched; submitted source is never
generated or executed. No full Java language coverage, arbitrary packages,
runtime behavior or independent production qualification is claimed.
LANG-05/06/08/21 already had scoped Java partial evidence; their scope is
now materially broader, not a new completed cell.
