# Implementation-linked finite semantic governance and review models

The two registered finite Boolean models check TestLab's own signed fixed
native semantic adapter lifecycle. They are not a proof of arbitrary submitted
code or a production authorization.

- **Semantic adapter governance.** Four reachable states and seven action
  choices cover initial enrollment, exact idempotent replay, revocation,
  genuinely changed replacement, attempted resurrection, a wrong signing
  authority, conflicting generations and database reopen. The independently
  replayable implementation projection creates an actual private SQLite
  governance store, signs real Ed25519 envelopes, uses the native HTML
  fixture enrollment, and inspects all 28 reachable model/action witnesses.
  Three faulty policies (revocation fail-open, resurrection and unsigned
  enrollment) produce counterexamples and mismatch the actual implementation.
- **Semantic independent review.** Eight reachable states and six action
  choices cover one registered native WebAssembly fixture, durable queue
  admission, genuine independent replay, forged signature, correctly signed
  receipt for a different run, revocation and restart. The projection uses
  actual WABT/V8 native evidence, actual separate reviewer signing authority
  and the durable SQLite journal, checks 48 reachable model/action
  witnesses, and revalidates historical receipts after revocation. Three
  faulty policies (forged receipt accepted, cross-run receipt accepted and
  revoked evidence still current) produce counterexamples and mismatch the
  implementation. These model witnesses use same-host, distinct-key replay;
  the separate-process executable reviewer is qualified independently by
  the governed fixture integration.

Both use the registered Z3 and TLC adapters, exact implementation-source
and projection digests, and independent Boolean reachability. The governance
model also produces independently signed worker/reviewer formal receipts and
demonstrates source-linked evidence invalidation on a changed revision.
Model bounds cover one adapter, one replacement, and one project fixture run.
They do not cover concurrent operators, arbitrary input, physical key
custody, all languages, production hosts or general source correctness.

Local qualification: seven focused tests passed using actual pinned Z3 and TLC;
76 bounded implementation-transition witnesses across both models and six
negative model policies. Integrated real-toolchain regression: 1,464 pass,
78 gated, zero failed (1,542).
