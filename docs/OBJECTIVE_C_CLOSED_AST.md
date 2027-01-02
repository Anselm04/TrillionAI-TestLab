# Native Objective-C semantic AST observations

The enrolled Clang compiler syntax-checks a closed root-class interface
and implementation, one two-integer class method and one scalar wrapper
with a static class receiver. Actual native interface/implementation IDs
establish class linkage and matching selector/signature evidence. Native
parameter references are tied to their actual declaration IDs and precise
physical source ranges, including same-named parameters in separate
scopes. A native class receiver and selector identify the unique admitted
method declaration as a static candidate, not a dynamic dispatch proof.

The actual compiler and primary linked LLVM/Clang artifacts are
fingerprinted. Native incompatible scalar return diagnostics retain
source positions. Unknown selectors/classes, external headers, foreign
source, runtime operations and unadmitted syntax fail closed. No
compilation output, runtime execution or general language proof.
