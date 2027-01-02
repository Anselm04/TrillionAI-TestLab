# Fixed native numerical contracts

The admitted Node, CPython, Java and Go toolchains perform eleven fixed
operations. The independent integer/rational oracle uses bounded BigInt
arithmetic, exact binary64 decoding and round-to-nearest ties-to-even.
It derives the finite expected bit patterns without using floating-point
arithmetic, including a squared-midpoint check for sqrt(2).
The fixture also checks overflow, negative zero, division by zero,
NaN/domain behavior, precision loss and exact integer preservation.
Python's explicit exceptions are not classified as numerical mismatches.

The registered numerical suite binds the oracle, source and exact
native toolchain to the authorized project and revision. An independent
reviewer reproduces observations and compiled artifact digests before
a signed receipt is admitted to whole-system assurance. Revocation
continues to apply. This is scoped evidence for LANG-16/30/31/36,
not an arbitrary numerical-program proof, not a general floating-point
conformance suite, and not a customer execution or production release.

The TypeScript profile uses a closed typed numerical and binary-buffer
contract, checked by the pinned TypeScript compiler before emitting
CommonJS. Node then executes the exact emitted artifact and reports
all eleven operations. The same independent rational/binary64 oracle
checks rounding, precision losses, exceptional values and exact bigint
arithmetic. The artifact digest and separate signed replay are required;
no arbitrary submitted numerical program is qualified.

Dart and C# now run the same eleven independent binary64 and exact
integer controls on actual Dart AOT ELF and deterministic Roslyn
managed executables. Their artifact identities are bound to the
pinned compiler/runtime inventory and separately replayed. Dart uses
two unsigned 32-bit words to report floating-point encodings; .NET uses
its native raw-bit conversion. No arbitrary source execution is added.
