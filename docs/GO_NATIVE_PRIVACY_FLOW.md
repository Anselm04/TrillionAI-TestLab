# Native Go declared information-flow observation

The pinned Go parser and go/types worker traces the exact declared
sensitive parameters of one admitted entry function. Source is never
executed or compiled as a customer program. Imports, non-string source
types, mutable bindings, control flow, indirect calls and recursion are
refused. Within the reachable closed scope the worker resolves local
parameters, new immutable bindings, string literals, concatenation and
direct user-defined calls by their native symbol identities. It records
the exact declared sink, argument and byte-span trail with public,
authorized-sensitive or unauthorized-sensitive classification. Sink
bodies are treated as declared observation boundaries, not verified
external authorization or general privacy guarantees.

The operator policy is bound separately to the toolchain identity and
source revision. The protected adapter accepts an independently
reproduced signed leak as a finding, not as passing evidence. Native
negative controls refuse mutation, conditional control flow, recursion,
goroutines, unresolved calls and changed toolchain identity. No external
services, arbitrary source execution or production claims are made.

## Actual fixed compiled Go to CPython boundary

A separate repository-owned native fixture compiles one Go executable
with the declared sink implementation replaced by a fixed local JSON
emitter. The transformation and exact source, dependency toolchain,
artifact and packet digests are bound to the observation. The pinned Go
type checker attributes the source parameter and the actual CPython AST
worker independently classifies the receiver sink. A distinct local
native process transfers only a fixed synthetic public or sensitive
value. The four cases exercise unauthorized sensitive disclosure,
explicitly authorized sensitive disclosure and public data with or without
authorization. The independent runtime reviewer reruns the actual
compilation and observations; revoked evidence cannot satisfy the
durable report. This is a limited synthetic boundary, not a claim to
general program information-flow coverage or external-service safety.

The separate finite model covers all four combinations of declared
sensitive/public source and allowed/denied destination policy. It
compares the actual native transport classes against the policy
invariant (leak exactly when sensitive and unauthorized, allowed exactly
when sensitive and authorized, and public exactly when not sensitive).
The independently checked implementation transition witnesses and
solver counterexamples for hiding a leak, ignoring authorization, or
classifying public data as a leak apply only to this fixed finite
model. They do not prove arbitrary programs or policies.
