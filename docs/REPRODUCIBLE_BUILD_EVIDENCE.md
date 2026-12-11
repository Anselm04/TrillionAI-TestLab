# Reproducible build evidence

Two separately enrolled builders can issue signed observations over a registered source revision, build inputs, dependencies, configuration, toolchain and target. The verifier recomputes the submitted artifact digest and checks each observation against the registered inputs and its role's public key. It reports byte agreement, a mismatched reproduction, a substituted primary artifact, or incomplete signed evidence.

CI builds the same Go fixture in different source roots using separate caches, a stable module identity and an explicitly pinned Go release. Two disposable keys exercise the receipt protocol. A production claim depends on the enrolled builder identities accurately collecting evidence and on independently qualifying their execution environments.
