# Governed native semantic fixture review

This private operator workflow connects actual static language adapters to the
existing persistent execution queue and signed adapter governance. It does
not add a public endpoint, permit uploads, dispatch customer source, or
grant production/deployment permission.

The registry has fixed repository-owned fixtures for assembly, Clojure,
Elixir, Erlang, Haskell, Julia, Objective-C, OCaml, PowerShell, R, Swift,
HTML, CSS and WebAssembly. Each uses its exact existing native observation
implementation and language trace profile. The source is selected by a
registered language ID; no arbitrary source, path or command is accepted.

## Enrollment and review

1. The operator prepares an enrollment with an exact revision SHA-256,
   project/tenant scope, generation and pinned Ed25519 reviewer public key.
   The resulting manifest binds the fixture digest, expected observation,
   reviewer key, native toolchain identity, adapter bytes, backend source
   and worker closure and package lock. Both distinct governance authorities
   must sign the exact manifest using existing adapter governance.
2. The independent reviewer is provisioned with the exact enrollment and
   its own Ed25519 signing key in an owner-only JSON file, in an owner-only
   directory, outside submitted sources. The controller does not need the
   reviewer private key. The reviewer entry point
   `node backend/tools/review-fixed-semantic-fixture.mjs /absolute/private/reviewer.json`
   consumes only a bounded JSON request with `context` and
   `manifestSha256` on stdin. The file fields are `enrollment` and
   `privateKeyPem`. Never commit the key or this file.
3. Register `createGovernedSemanticFixtureProfile` with the existing
   `DurableExecution` project journal and a separately trusted review
   transport. Only an exact enrolled revision, active signed manifest and
   current pins may run. A native positive or explicit native rejection must
   carry exact source and toolchain binding; unavailable/incomplete evidence
   is blocked, never passed. The reviewer re-enrolls against its own fixed
   source and toolchain and independently reproduces the full evidence.
4. The signed receipt binds the execution context, project scope, manifest,
   fixture and reviewer identity, native status and full report digest.
   The controller verifies it and the active generation before persisting.
   Review mismatch, cancellation, key mismatch, changed enrollment and
   revocation fail closed. Stored evidence remains subject to current
   pin and manifest verification after reopening the journal. This is a
   verified fixed observation, not a certification of an entire language.

Actual local qualification passed all 17 focused tests and 1,457 integrated
real-toolchain tests, 78 gated, zero failed (1,535). Independently replayed
all 14 fixed profiles in
separate reviewer processes and reopened each durable journal. Additional
controls rejected no enrollment, wrong revision, tampered evidence,
revocation while reviewing, injected source and wrong reviewer key.
These are separate-process, same-host tests with disposable keys only.
Independent production OS/host custody and the intended live topology
remain unqualified. No readiness classification is promoted by this batch.

## Expanded native fixture registry

The same governed review path now supports 28 fixed profiles. Added actual
Ada, Fortran, COBOL, VHDL, Verilog, SystemVerilog, provider-free Terraform,
Zig, Rust ownership, C#, Dart, Java, Kotlin and F# adapters. Single-file and
ordered/multi-file native manifests bind every exact path, source digest and
byte count; F# preserves the real compiler file order. HDL language mode is
explicit and Terraform apply/provision remains prohibited.

Native Rust metadata initially differed between private scratch directories.
The actual compiler is now given a canonical source-path remap; local
configuration records the remap policy rather than the temporary directory.
Raw metadata hashes now reproduce without suppressing or replacing native
evidence. Existing ownership rejection tests and separate-process independent
review both passed.

All 28 scopes were exercised locally. The 31-case suite had 30 passes and
one Rust gate initially; actual Rust and ownership focused tests then passed
2/2. Final integrated qualification included all 28, 1,486 passes, 78 gated,
zero failed (1,564), without upgrading the language matrix to full support.
