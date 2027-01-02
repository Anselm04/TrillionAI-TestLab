# Fixed cross-runtime protobuf wire contract

Native protoc 3.21.x generates the same fixed schema in Python and Java.
The locked protobufjs implementation independently encodes and decodes
fixed messages. Native generated implementations are actually compiled
and run, with exact byte and decoded-value comparison across all three.
The independent byte oracle is checked for two messages. Deliberate
int32/sint32 schema drift, an incorrect byte oracle and a truncated
varint are independently rejected or identified as mismatches. The
replayed report includes exact native toolchain, generated source and
wire digests, and distinct expected and observed values.

A dedicated governed trusted runtime profile binds the five fixed
cases, toolchain, source and worker, protected project and revision.
Two authorized manifest signatures and a different independent reviewer
signature are required for durable journal admission and whole-system
revalidation. The scope has its own `TRUSTED_NATIVE_WIRE_FIXTURE` evidence
kind. The reviewer executes only immutable built-in fixtures, never
submitted source or external services.

This is bounded interoperability evidence, not universal protobuf
compatibility or a claim that schema evolution, unknown fields,
networking, all runtimes or production infrastructure are qualified.

Integrated regression with actual enrolled toolchains: 1,523 passed, 78 gated, zero failed.
