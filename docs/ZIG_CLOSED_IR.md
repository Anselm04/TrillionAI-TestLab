# Closed native Zig LLVM IR intelligence

The enrolled official Zig 0.15.2 compiler produces LLVM IR and actual debug
metadata for a bounded submitted single file of typed scalar exported and
non-inlined functions. A closed source grammar permits only scalar
parameters/returns, immutable locals, arithmetic and declared direct
functions, refusing undefined calls, recursion, imports, compile-time
builtins and arbitrary source shapes. The fixed x86_64-linux-gnu target,
native argument/return types, direct LLVM target symbols, local debug types
and actual debug declaration/call coordinates are cross-checked against
the source inventory. Native compiler type errors are retained separately.

Temporary cache paths, including Zig generated builtin cache identity,
are normalized in the IR digest, while source identity and compiler pins
remain exact. Optimized-away observations remain partial. No binary is
emitted, no submitted code is executed, no exact AST spans are fabricated,
and there is no claim about universal Zig semantics or runtime safety.
LANG-06 advances from missing to scoped partial for Zig, existing type and
reporting evidence is broadened.
