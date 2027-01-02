# Fixed CPython generated AST origin

For one exact synthetic source expression, pinned CPython 3.12.8 replaces
a constant with a generated helper call. The AST transformation records
the original constant range, clones it to the new call, and deliberately
places the generated helper outside the original source line domain.
The native compiled code's global call position must equal the exact
original span. The emitted source is independently reparsed and compiled;
its new name span and normalized native instruction shapes must match
the actual generated AST. A shifted-origin mutation preserves instruction
shape but must be detected as incorrect provenance.

Two private clean runs reproduce the origin report and generated-code
digests; the isolated sample adapter binds the source, revision and pinned
toolchain to signed worker/reviewer evidence. The separate-account
whole-system check reports scoped static generated AST evidence, not
trusted execution. This covers part of Python LANG-23 only. The fixed
source is never executed; arbitrary generators, macros, source maps,
runtime behavior, hostile submissions and production hosts are unqualified.
