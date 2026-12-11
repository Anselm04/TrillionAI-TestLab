import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {mkdtemp, rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {verifyEvidenceLedger} from '../src/evidence-ledger.js';
import {createFormalAuditExporter} from '../src/formal-audit-export.js';
import {createFormalEvidenceReviewer, createFormalEvidenceWorker} from '../src/formal-evidence.js';
import {formalDigest, normalizeFormalModel} from '../src/formal-model.js';

test('Audit retains a deterministic signed export, refuses wrong scope and distinguishes unreproduced verdicts', async t => {
  const root = await mkdtemp(join(tmpdir(), 'testlab-formal-audit-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const workerKeys = generateKeyPairSync('ed25519');
  const reviewerKeys = generateKeyPairSync('ed25519');
  const auditKeys = generateKeyPairSync('ed25519');
  const scope = {runId: 'fixture', tenantId: 'tenant', solverSha256: 'a'.repeat(64)};
  const model = {version: 1, id: 'model', revisionSha256: 'b'.repeat(64), requirements: ['FV-04'], steps: 2,
    variables: ['approved'], initial: 'approved', invariant: 'approved', actions: [{id: 'keep', when: true, set: {}}]};
  const result = {modelId: model.id, revisionSha256: model.revisionSha256, modelSha256: formalDigest(normalizeFormalModel(model)),
    querySha256: 'c'.repeat(64), tool: {librarySha256: scope.solverSha256}, status: 'PROVEN_WITHIN_STATED_ASSUMPTIONS'};
  const worker = createFormalEvidenceWorker({database: join(root, 'worker.sqlite'), privateKey: workerKeys.privateKey,
    verifier: {evaluate: async () => result}});
  const reviewer = createFormalEvidenceReviewer({database: join(root, 'reviewer.sqlite'), privateKey: reviewerKeys.privateKey,
    workerPublicKey: workerKeys.publicKey, verifier: {verify: async () => false}});
  const config = {
    database: join(root, 'audit.sqlite'), privateKey: auditKeys.privateKey,
    workerPublicKey: workerKeys.publicKey, reviewerPublicKey: reviewerKeys.publicKey
  };
  let audit;
  try {
    assert.throws(() => createFormalAuditExporter({...config, privateKey: workerKeys.privateKey}), /Distinct Audit/);
    const observation = await worker.produce({model, scope});
    const bundle = await reviewer.review({model, scope, observation});
    audit = createFormalAuditExporter(config);
    const first = audit.retain({model, scope, bundle});
    assert.equal(first.envelope.status, 'INCONCLUSIVE');
    assert.equal(first.envelope.observedStatus, result.status);
    assert.equal(first.receipt.body.manifestSha256, formalDigest(first.envelope));
    assert.equal(first.receipt.body.reviewSha256, formalDigest(bundle));
    assert.equal(verifyEvidenceLedger({records: [first.receipt], publicKey: auditKeys.publicKey, checkpoint: first.checkpoint}).valid, true);
    assert.throws(() => audit.retain({model, scope: {...scope, tenantId: 'other'}, bundle}), /Authenticated/);
    const tampered = structuredClone(bundle);
    tampered.observation.report.querySha256 = 'd'.repeat(64);
    assert.throws(() => audit.retain({model, scope, bundle: tampered}), /Authenticated/);
    audit.close();
    audit = createFormalAuditExporter(config);
    assert.deepEqual(audit.retain({model, scope, bundle}), first);
  } finally {
    audit?.close();
    reviewer.close();
    worker.close();
  }
});
