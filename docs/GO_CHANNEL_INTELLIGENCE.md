# Closed native Go channel concurrency observations

The pinned actual Go 1.27.5 standard compiler type checker validates a
bounded, explicitly submitted single file with no imports or build/package
resolution. It records physical UTF-8 source ranges for channel make,
send, receive, close, select and direct goroutine calls, with channel
direction and element type from the actual types and exact bound function
declaration ranges. Receive-only send/close, send-only receive and invalid
element assignment are rejected by the native type checker. Function
variables and unresolved goroutine calls remain partial; shadowed builtins
are not treated as channel operations.

A trusted fixed native runtime fixture independently observes a buffered
channel, select and close. The submitted file is not executed. The
registered go-typed-channel-concurrency sample adapter binds revision,
source identity, toolchain and observation digest for the existing signed
worker/reviewer process. No runtime scheduling, deadlock/race-freedom,
arbitrary alias, cross-package or production assurance is claimed.
LANG-11 advances only to scoped partial for Go.
