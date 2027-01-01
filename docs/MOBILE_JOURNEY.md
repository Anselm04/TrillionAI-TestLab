# Mobile journey foundation

The declarative schema supports launch, text tap, visible and not-visible assertions, and stop. The Maestro compiler emits JSON-compatible YAML with escaped exact-match selectors. Arbitrary scripts and interpolation are not supported. A trusted execution callback returns command outcomes bound to declared build and flow hashes. These hashes do not authenticate the build or prove independent execution.

The Maestro process adapter in backend/src/maestro-execution.js is used by backend/src/android-worker.js before cleanup. The operator dashboard can queue a registered profile and inspect its reviewed status. See [rack operation](DEVICE_FARM_OPERATIONS.md) for the signed evidence and cancellation boundaries. No physical device execution or independent verification is claimed. Offline tests cover schema and compiler behavior. Only synthetic accounts and sandbox environments are permitted.
