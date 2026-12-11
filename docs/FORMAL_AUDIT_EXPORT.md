# Formal evidence Audit export

Run `node scripts/testlab-formal-audit.mjs CONFIG BUNDLE` with the protected configuration and signed formal worker and reviewer bundle. The configuration contains the registered `model` and `scope`, an absolute private Audit `database`, `workspaceRoot`, `auditPrivateKey`, `workerPublicKey` and `reviewerPublicKey`. Optional `auditKeyId`, `workerKeyId` and `reviewerKeyId` use the [formal key fingerprints](FORMAL_KEY_CUSTODY.md).

The exporter verifies both formal signatures before recording the result under a distinct Audit authority. An unreproduced positive observation retains the observed status and receives an inconclusive Audit status. The receipt binds the exact envelope and bundle digests. Exact retry returns the original receipt. A new bundle for the same tenant and run conflicts with the retained binding.

Supply the envelope, original signed bundle, Audit receipt and checkpoint to the independently operated Audit receiver. Keep the checkpoint outside the local ledger and verify it with the independently enrolled Audit public key. The CLI records a local Audit handoff. Receiver custody and operational key enrollment require qualification in the intended environment.
