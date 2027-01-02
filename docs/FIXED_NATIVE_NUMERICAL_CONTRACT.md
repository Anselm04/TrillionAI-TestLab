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
