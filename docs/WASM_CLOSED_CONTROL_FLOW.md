# Native WebAssembly structured control-flow observations

Actual pinned WABT compiles a closed numeric WAT function and the native
V8 engine validates its bytes without instantiation. The bounded binary
decoder observes actual instruction byte positions, nested block/loop/if
frames and branch-depth destinations. It derives static conditional,
branch and fallthrough edges, including loop back-edges, block exits and
function exit, and matches the native instruction sequence back to each
admitted WAT instruction source range.

Native out-of-scope branch and stack-validation diagnostics are retained.
Imports, arbitrary calls, memory and unsupported instructions fail
admission. No module execution, dynamic reachability, termination proof
or universal WebAssembly qualification is claimed.
