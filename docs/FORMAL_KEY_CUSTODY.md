# Formal evidence key enrollment

The formal evidence CLI accepts optional Ed25519 fingerprints in its protected configuration. Each is the lowercase SHA-256 digest of the DER SubjectPublicKeyInfo exported from the corresponding public key.

| Configuration field | Key used by the CLI |
|---|---|
| `privateKeyId` | Public component of the signing key used by the worker or reviewer |
| `workerKeyId` | Worker public key used in review and verification |
| `reviewerKeyId` | Reviewer public key used in verification |

Use independently enrolled fingerprints in each role's configuration. A configured fingerprint mismatch stops the CLI before use of that key. Place the signing key in a canonical owner-private directory outside submitted sources. Rotate configuration and trust roots under the applicable custody policy. Formal receipt format and signature verification are unchanged. Physical separation and protected storage still require acceptance on the intended hosts.
