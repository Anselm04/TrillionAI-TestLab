import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {mkdtemp, rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createFormalEvidenceReviewer, createFormalEvidenceWorker, verifyFormalEvidence} from '../src/formal-evidence.js';
import {createRegisteredFormalVerifier} from '../src/registered-formal-verifier.js';
import {test} from 'node:test';
import {createTlcFormalVerifier, TLC_SHA256} from '../src/tlc-formal-verification.js';

const java = process.env.TESTLAB_TLC_JAVA;
const library = process.env.TESTLAB_TLC_LIBRARY;
const model = {
  version: 1, id: 'tlc-admission', revisionSha256: 'a'.repeat(64), requirements: ['FV-02'],
  steps: 2, variables: ['admitted', 'approved'],
  initial: ['and', ['not', 'admitted'], ['not', 'approved']],
  invariant: ['implies', 'admitted', 'approved'],
  actions: [
    {id: 'approve', when: ['not', 'approved'], set: {approved: true}},
    {id: 'admit', when: 'approved', set: {admitted: true}}
  ]
};

test('TLC rejects an unpinned solver library', () => {
  assert.throws(() => createTlcFormalVerifier({
    java: '/usr/bin/java', library: '/proof/tla2tools.jar', librarySha256: '0'.repeat(64), version: '1.7.4'
  }), /Pinned TLC/);
});

test('TLC and independent replay agree on a safe model, a bounded result and a violation', {skip: !java || !library}, async () => {
  const config = {java, library, librarySha256: TLC_SHA256, version: '1.7.4'};
  const verifier = createTlcFormalVerifier(config);
  const verified = await verifier.evaluate(model);
  assert.equal(verified.status, 'PROVEN_WITHIN_STATED_ASSUMPTIONS', JSON.stringify(verified));
  assert.equal(await verifier.verify(model, verified), true);
  assert.equal(await verifier.verify(model, {...verified, statesChecked: 100}), false);
  assert.equal((await verifier.evaluate({...model, steps: 1})).status, 'BOUNDED_VERIFICATION_PASSED');
  const faulty = {...model, actions: [model.actions[0], {...model.actions[1], when: true}]};
  const outcome = await verifier.evaluate(faulty);
  assert.equal(outcome.status, 'DISPROVEN_WITH_COUNTEREXAMPLE', JSON.stringify(outcome));
  assert.equal(outcome.counterexample.at(-1).state.admitted, true);
  assert.equal(outcome.counterexample.at(-1).state.approved, false);
  const initialViolation = await verifier.evaluate({...model, initial: ['and', 'admitted', ['not','approved']]});
  assert.equal(initialViolation.status, 'DISPROVEN_WITH_COUNTEREXAMPLE', JSON.stringify(initialViolation));
  assert.deepEqual(initialViolation.counterexample, [{action:null,state:{admitted:true,approved:false}}]);
  assert.equal((await verifier.evaluate({...model, initial: false})).reason, 'VACUOUS_INITIAL_STATE');
  const absent = createTlcFormalVerifier({...config, library: '/proof/tla2tools.jar'});
  assert.equal((await absent.evaluate(model)).status, 'INCONCLUSIVE');
});

test('the TLC registration reuses the signed worker and independent review protocol', {skip: !java || !library}, async t => {
  const root = await mkdtemp(join(tmpdir(), 'testlab-tlc-review-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const workerKeys = generateKeyPairSync('ed25519');
  const reviewerKeys = generateKeyPairSync('ed25519');
  const verifier = createRegisteredFormalVerifier({kind: 'tlc', java, library, librarySha256: TLC_SHA256, version: '1.7.4'});
  const worker = createFormalEvidenceWorker({database: join(root, 'worker.sqlite'), verifier, privateKey: workerKeys.privateKey});
  const reviewer = createFormalEvidenceReviewer({
    database: join(root, 'reviewer.sqlite'), verifier, privateKey: reviewerKeys.privateKey,
    workerPublicKey: workerKeys.publicKey
  });
  const scope = {runId: 'tlc-admission-fixture', tenantId: 'tenant-fixture', solverSha256: TLC_SHA256};
  try {
    const observation = await worker.produce({model, scope});
    const bundle = await reviewer.review({model, scope, observation});
    assert.equal(bundle.review.body.decision, 'INDEPENDENTLY_REPRODUCED');
    const config = {model, scope, bundle, workerPublicKey: workerKeys.publicKey, reviewerPublicKey: reviewerKeys.publicKey};
    assert.equal(verifyFormalEvidence(config), true);
    assert.equal(verifyFormalEvidence({...config, scope: {...scope, runId: 'another-run'}}), false);
  } finally {
    worker.close();
    reviewer.close();
  }
});
