# Native cross-language ABI fixtures

Four actual native fixed interop contracts extend cross-language evidence.
These use repository-owned immutable synthetic programs only, not arbitrary
uploaded code or production FFI.

## Shared C aggregate: Python, Dart and C#

A pinned native C compiler builds one fixed position-independent shared
library without external application dependencies. C reports the native
aggregate size, alignment, field offsets and widths. Python ctypes and
C# native marshaling independently report their actual corresponding
layout. Dart reports real aggregate size and field widths, then reads
the native static field sentinels; it does not claim separate Dart
offset/alignment introspection.

Only after the compatible representation is confirmed does the runtime
make the actual by-value aggregate call. The native-to-managed field
sentinels and managed-to-native return value are checked against an
independent fixed oracle. Deliberate field order/width drift refuses the
by-value invocation; an actual missing export is detected before any
runtime launch. A deliberately incorrect oracle remains a failed
observation. The actual native library, exact source and current toolchain
are pinned and rechecked. C# compilation uses deterministic Roslyn output
with canonical source path remapping; managed assembly and runtime config
bytes are also checked. Positive evidence reproduces across separate
fixture executions.

## Java JNI

Actual javac emits the JNI header and primitive descriptor `(IJ)J`.
The native C compiler consumes that header with the actual preprocessor
dependency inventory pinned. The native shared-object export is inspected
before the JVM attempts the fixed call. A deliberately mismatched native
header signature is actually rejected by GCC, a missing JNI export
prevents invocation, and the wrong runtime oracle is visibly failed.
The generated class/header and source/library digests are retained.

These are scoped Linux x64 ABI and fixed invocation observations only.
They do not establish arbitrary struct packing, all FFI methods,
thread safety, full language interoperability, production isolation,
or live product readiness. No customer-source execution or deployment.

Qualification: all five focused ABI/trace tests passed, including repeat
actual fixture execution and exact deterministic native/managed evidence.
Integrated actual-toolchain regression: 1,510 pass, 78 gated, zero failed
(1,588).
