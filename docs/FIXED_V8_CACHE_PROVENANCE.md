# Fixed JavaScript and TypeScript opaque V8 cache provenance

The pinned native Node/V8 engine compiles an exact JavaScript fixture,
or an exact native-checked TypeScript ES2022 CommonJS emission, using
fixed predictable engine settings. Its opaque script-cache bytes and
native engine version tag must reproduce in separate clean processes.
The native engine accepts only the exact freshly built fixture cache
in this positive control, and rejects a deliberately different-length
fixed source in the native negative control.

Native V8 cache acceptance alone is not a source identity guarantee.
Independent exact source and cache digests are checked before native
ingestion. Same-length changed source and changed cache bytes are refused
by that independent binding check, not claimed to be detected by V8.
No script is executed, no external cache is loaded, and no general
bytecode decoding, machine-code semantics, cache reuse or production
qualification is claimed. Separate signed review binds the exact source,
emitted source and opaque artifact identities.
