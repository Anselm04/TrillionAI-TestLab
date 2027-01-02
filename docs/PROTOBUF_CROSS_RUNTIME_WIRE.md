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

## Fixed data-flow and implementation-linked verification

Each actual producer (Node protobufjs, native generated Python and
Java) now records exact field tag, length prefix and payload boundaries
and the independently specified raw-value oracle, including repeated
fields. The decoder rejects unknown or mismatched tags, duplicate
singular fields, noncanonical varints, malformed UTF-8, truncated
lengths and incomplete fixed messages. The generated native schema
drift shows the changed raw delta value in its exact wire payload.
This is bounded declarative payload data-flow, not arbitrary schema
control-flow, and does not execute submitted code.

A finite registered Boolean model links the known field-flow cases
to 24 actual reachable decoder transition witnesses. Z3 and TLC check
the invariant and three deliberately incorrect policy variants. The
scope is the fixed fixture state space, not all possible input bytes.

The source audit also reconciles LANG-19 with the existing 47 enrolled
fixed native semantic adapters and their common registration and
signed-review boundary. No unrestricted plugin installation or
universal completion is claimed.

Integrated qualification: 1,552 passed, 78 gated, zero failures.
