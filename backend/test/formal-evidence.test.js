import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {mkdtemp, rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {createFormalEvidenceReviewer, createFormalEvidenceWorker, verifyFormalEvidence} from '../src/formal-evidence.js';
import {createFormalVerifier} from '../src/formal-verification.js';
import {formalDigest, normalizeFormalModel} from '../src/formal-model.js';

const model = {
  version: 1, id: 'queued-authorization', revisionSha256: 'a'.repeat(64),
  requirements: ['RUN-DISPATCH-PERMISSION'], variables: ['allowed', 'dispatched'],
  initial: ['and', 'allowed', ['not', 'dispatched']], steps: 3,
  invariant: ['implies', 'dispatched', 'allowed'],
  actions: [{id: 'start', when: 'allowed', set: {dispatched: true}}]
};
const library = process.env.TESTLAB_Z3_LIBRARY;
const solverSha256 = process.env.TESTLAB_Z3_SHA256 ?? 'c'.repeat(64);
const scope = {runId: 'run-42', tenantId: 'tenant-a', solverSha256};

async function fixture(t, verifier) {
  const root = await mkdtemp(join(tmpdir(), 'testlab-formal-evidence-'));
  const workerKeys = generateKeyPairSync('ed25519');
  const reviewKeys = generateKeyPairSync('ed25519');
  const workerOptions = {database: join(root, 'worker.sqlite'), verifier, privateKey: workerKeys.privateKey};
  const reviewOptions = {
    database: join(root, 'review.sqlite'), verifier, privateKey: reviewKeys.privateKey, workerPublicKey: workerKeys.publicKey
  };
  const trusted = {workerPublicKey: workerKeys.publicKey, reviewerPublicKey: reviewKeys.publicKey};
  t.after(() => rm(root, {recursive: true, force: true}));
  return {workerOptions, reviewOptions, trusted};
}

test('signed formal evidence requires independent reproduction, scope and distinct enrolled keys', async t => {
  const report = {
    modelId: model.id, modelSha256: formalDigest(normalizeFormalModel(model)),
    revisionSha256: model.revisionSha256, tool: {librarySha256: solverSha256},
    status: 'PROVEN_WITHIN_STATED_ASSUMPTIONS'
  };
  let checks = 0;
  const verifier = {evaluate: async () => report, verify: async (_model, candidate) => {
    checks++;
    return formalDigest(candidate) === formalDigest(report);
  }};
  const {workerOptions, reviewOptions, trusted} = await fixture(t, verifier);
  assert.throws(() => createFormalEvidenceReviewer({...reviewOptions, privateKey: workerOptions.privateKey}), /Distinct/);
  const worker = createFormalEvidenceWorker(workerOptions);
  const observation = await worker.produce({model, scope});
  worker.close();
  const reviewer = createFormalEvidenceReviewer(reviewOptions);
  const bundle = await reviewer.review({model, scope, observation});
  reviewer.close();
  const reopened = createFormalEvidenceReviewer({...reviewOptions, verifier: {verify: async () => {throw Error('Unexpected replay');}}});
  try {
    assert.deepEqual(await reopened.review({model, scope, observation}), bundle);
    assert.equal(checks, 1);
    assert.equal(verifyFormalEvidence({model, scope, bundle, ...trusted}), true);
    assert.equal(verifyFormalEvidence({model, scope: {...scope, tenantId: 'tenant-b'}, bundle, ...trusted}), false);
    assert.equal(verifyFormalEvidence({model, scope: {...scope, solverSha256: 'b'.repeat(64)}, bundle, ...trusted}), false);
    const tampered = structuredClone(bundle);
    tampered.observation.report.status = 'BOUNDED_VERIFICATION_PASSED';
    assert.equal(verifyFormalEvidence({model, scope, bundle: tampered, ...trusted}), false);
    await assert.rejects(reopened.review({model, scope, observation: tampered.observation}), /Invalid signed/);
  } finally {
    reopened.close();
  }
});

test('a signed incomplete observation cannot produce a verified verdict', async t => {
  const report = {
    modelId: model.id, modelSha256: formalDigest(normalizeFormalModel(model)),
    revisionSha256: model.revisionSha256, tool: {librarySha256: solverSha256}, status: 'TIMED_OUT'
  };
  const verifier = {evaluate: async () => report, verify: async () => {throw Error('Not a definitive result');}};
  const {workerOptions, reviewOptions, trusted} = await fixture(t, verifier);
  const worker = createFormalEvidenceWorker(workerOptions);
  const reviewer = createFormalEvidenceReviewer(reviewOptions);
  try {
    const observation = await worker.produce({model, scope});
    const bundle = await reviewer.review({model, scope, observation});
    assert.equal(bundle.review.body.decision, 'NO_INDEPENDENT_VERDICT');
    assert.equal(verifyFormalEvidence({model, scope, bundle, ...trusted}), false);
  } finally {
    reviewer.close();
    worker.close();
  }
});

test('separate formal worker and reviewer journals attest an actual Z3 result', {skip: !library}, async t => {
  const verifier = createFormalVerifier({library, librarySha256: solverSha256, version: process.env.TESTLAB_Z3_VERSION});
  const {workerOptions, reviewOptions, trusted} = await fixture(t, verifier);
  const worker = createFormalEvidenceWorker(workerOptions);
  const reviewer = createFormalEvidenceReviewer({...reviewOptions, verifier: createFormalVerifier({
    library, librarySha256: solverSha256, version: process.env.TESTLAB_Z3_VERSION
  })});
  try {
    const observation = await worker.produce({model, scope});
    const bundle = await reviewer.review({model, scope, observation});
    assert.equal(bundle.observation.report.status, 'PROVEN_WITHIN_STATED_ASSUMPTIONS');
    assert.equal(verifyFormalEvidence({model, scope, bundle, ...trusted}), true);
  } finally {
    reviewer.close();
    worker.close();
  }
});
