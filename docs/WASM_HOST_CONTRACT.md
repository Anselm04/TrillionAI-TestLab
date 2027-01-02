# Fixed WebAssembly and JavaScript host boundary

This fixture uses locked WABT and V8 to compile and instantiate one
repository-owned immutable module. It passes actual i32 and i64 values
into separately typed JavaScript host callbacks, checks the returned
value and exported linear memory readback, grows memory from one to
two pages, and observes refusal of a third page. Native link rejection
for missing and incorrectly typed imports, host exception propagation,
out-of-bounds memory traps, and a deliberately wrong result oracle are
tested. Exact fixture and toolchain identity, binary digest, native
observations and configuration are bound to the registered scope.

The independent reviewer replays all six fixed cases in a separate
process. The durable journal admits only matching signed evidence and
retains the exact report; revoked or tampered results cannot qualify
current whole-system property evidence. This is a deliberately bounded
host contract and not arbitrary customer Wasm execution, a proof of
general Wasm safety, or production deployment authorization.

A second mixed static/runtime property fixture independently checks
both evidence kinds through the actual protected SQLite cycle. It
tests partial completion, reopen, historical receipt preservation,
and revocation during the other component's review. A finite
composition model checks that only both currently valid receipts
qualify, with three intentionally faulty policies. The model is
limited to fixed two-component admission and post-completion
revocations; no generalized distributed guarantee.

Integrated actual toolchain regression: 1,531 passed, 78 gated, zero failed. The finite model matched 30 actual SQLite transitions; Z3 and TLC independently refuted three altered policies.
