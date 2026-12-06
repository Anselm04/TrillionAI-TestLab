# Active engineering contract — 2026-12-03

TestLab remains tester-only. Independently qualify immutable engineering-agent outputs: cross-tenant isolation, provider authorization, budget exhaustion, checkpoint replay and stale revision rejection, cancellation, malicious repository isolation, reproducibility and evidence integrity. Report untested as untested. Never repair or merge customer code.

This contract is approved for immediate engineering, not a claim of implemented runtime functionality. Shared architecture: Anselm04/TrillionAI-Ecosystem-Core, engineering/PORTABLE_AGENT_CONTRACT.md.

## TestLab evidence adapter

`createPortableAgentQualificationPlan` creates eight traceable checks scoped to the approved tenant, task, repository, base and head Git revisions, immutable source digest, environment and qualification identifier. Allocate a fresh qualification identifier for each exercise. The fixture and approved runtime adapter capture observations using `encodePortableAgentObservation`. The TestLab observer and independent reviewer sign the retained bytes with enrolled Ed25519 keys.

`qualifyPortableAgentEvidence` reads bounded artifacts by SHA-256, verifies both signatures, and compares the witnessed facts against each requirement. It reports a verified failure when the evidence shows a policy violation. Missing evidence stays untested and unverified observations remain unverified. Use protected storage and only supply reviewed, normalized facts from the observed environment.

Run `node --test backend/test/portable-agent-qualification.test.js` to exercise the offline evidence flow. It covers all eight scenarios, actual verdict aggregation for negative observations, a mismatched tenant and revision, replay from a different qualification, tampering and missing independent review. The fixture models the observation inputs. The intended runtime, provider adapters and operator identities are covered by [TL-PA-RUNTIME](DEFERRED_PRODUCTION_ACCEPTANCE_REGISTER.md).
