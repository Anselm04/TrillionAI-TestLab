# Native closed dynamic-language semantic observations

Four new static native profiles add deliberately scoped evidence for
previously missing language type/binding rows.

- **PHP:** actual PHP OPcache `opcache_compile_file` and pre-optimizer
  native opcode dump establish compiled function identities, actual RECV
  parameter and ASSIGN local registers, integer/float operands and
  VERIFY_RETURN_TYPE checks, tied to exact closed declaration and operand
  ranges. Native void-return rejection is a control. No body invocation or
  generic dynamic type inference.
- **Ruby:** RubyVM native AST establishes the function lexical table,
  LASGN/LVAR source coordinates, native literal Integer, Float, String and
  Boolean node kinds and actual operator references. Native syntax errors
  are distinct from admission refusal. No Ruby body evaluation.
- **Lua:** luac compile-only listing establishes lexical register identities
  and lifetimes, LOADI and boolean load opcodes, actual F/S constant-table
  tags, arithmetic operand and return register bindings. No chunk execution
  or general runtime type proof.
- **MATLAB-compatible:** GNU Octave native parsing and function-handle
  metadata establish actual resolved source file and input/output arity for
  a closed function, with native syntax rejection. No function invocation,
  inferred variable type or proprietary MATLAB claim. LANG-05 stays missing.

The pinned runtime registration includes the interpreter/compiler, native
OPcache extension where used, actual linked shared-library bytes, version,
and registered local environment. Native positive and negative observations
must reproduce on exact source, revision and toolchain; arbitrary outside
commands, calls and source are refused. The existing signed independent
review registry includes these four fixed profiles, taking the total
registered fixed scopes to 32. Static evidence only.

Actual local Debian native versions PHP 8.4.27, Ruby 3.3.8, Lua 5.4.7 and
GNU Octave 9.4.0 were used. The closed fixture and trace tests, distinct
reviewer worker processes, malformed source and changed pin controls pass.
This is not production host or general dynamic semantics qualification.

The final integrated actual-toolchain suite passed 1,495 tests, 78 gated,
zero failed (1,573), including all 32 fixed independent review scopes.
Four previously missing type/binding cells become scoped partial; strict
trace 867 partial, 80 missing, 1,403 unassessed, zero fully verified.
