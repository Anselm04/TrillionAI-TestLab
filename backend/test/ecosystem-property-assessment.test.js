import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {mkdtemp, rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {appForgeQualificationTemplate} from '../src/appforge-qualification.js';
import {assessEcosystemProperties} from '../src/ecosystem-property-assessment.js';
import {createFormalEvidenceReviewer, createFormalEvidenceWorker} from '../src/formal-evidence.js';
import {formalDigest, normalizeFormalModel} from '../src/formal-model.js';

const revision = 'b'.repeat(64);
const scope = {runId: 'fixture', tenantId: 'tenant', solverSha256: 'a'.repeat(64)};
const model = {
  version: 1, id: 'model', revisionSha256: revision, requirements: ['FV-07'], steps: 2,
  variables: ['approved'], initial: 'approved', invariant: 'approved', actions: [{id: 'keep', when: true, set: {}}],
};

function report(status) {
  return {
    modelId: model.id, revisionSha256: revision, modelSha256: formalDigest(normalizeFormalModel(model)),
    querySha256: 'c'.repeat(64), tool: {librarySha256: scope.solverSha256}, status,
  };
}

let serial = 0;
async function bundle(root, status, reproduced) {
  const id = `${serial++}-${reproduced ? 'reproduced' : 'withheld'}`;
  const workerKeys = generateKeyPairSync('ed25519');
  const reviewerKeys = generateKeyPairSync('ed25519');
  const worker = createFormalEvidenceWorker({
    database: join(root, `worker-${id}.sqlite`), privateKey: workerKeys.privateKey,
    verifier: {evaluate: async () => report(status)},
  });
  const reviewer = createFormalEvidenceReviewer({
    database: join(root, `reviewer-${id}.sqlite`), privateKey: reviewerKeys.privateKey,
    workerPublicKey: workerKeys.publicKey, verifier: {verify: async () => reproduced},
  });
  try {
    const observation = await worker.produce({model, scope});
    const signed = await reviewer.review({model, scope, observation});
    return {model, scope, bundle: signed, workerPublicKey: workerKeys.publicKey, reviewerPublicKey: reviewerKeys.publicKey};
  } finally {
    reviewer.close();
    worker.close();
  }
}

function candidate(formal, extra = {}) {
  return {id: 'session-sign-in', priority: 'authentication', requirementIds: ['AF-003'], formal, ...extra};
}

test('an AppForge property without formal evidence stays unevaluated and unexecuted', () => {
  const result = assessEcosystemProperties({product: 'AppForge', revisionSha256: revision, candidates: [candidate(null)]});
  assert.equal(result.ecosystemStatus, 'NOT_QUALIFIED');
  assert.equal(result.engineStatus, 'NOT_ACCEPTED');
  assert.equal(result.containmentQualified, false);
  assert.equal(result.keyCustody, 'NOT_ACCEPTED');
  assert.equal(result.productionReady, false);
  assert.equal(result.semanticAnalysis, 'NOT_IMPLEMENTED');
  assert.equal(result.properties[0].status, 'NOT_EVALUATED');
  assert.equal(result.properties[0].implementationLinked, false);
  assert.equal(result.properties[0].requirements[0].executionStatus, 'NOT_EXECUTED');
  assert.ok(appForgeQualificationTemplate().requirements.every(item => item.status === 'NOT_EXECUTED'));
});

test('reproduced model evidence does not execute AppForge or accept containment', async t => {
  const root = await mkdtemp(join(tmpdir(), 'testlab-ecosystem-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const proven = await bundle(root, 'PROVEN_WITHIN_STATED_ASSUMPTIONS', true);
  const checked = assessEcosystemProperties({
    product: 'AppForge', revisionSha256: revision,
    candidates: [candidate(proven)],
    topology: {tenantId: 'tenant-a', workerHost: 'worker-a', reviewerHost: 'reviewer-b'},
  });
  assert.equal(checked.properties[0].status, 'MODEL_CHECKED');
  assert.equal(checked.properties[0].implementationLinked, false);
  assert.equal(checked.properties[0].requirements[0].executionStatus, 'NOT_EXECUTED');
  assert.equal(checked.ecosystemStatus, 'NOT_QUALIFIED');
  assert.equal(checked.topology.status, 'REGISTERED');
  assert.equal(checked.topology.containmentQualified, false);
  const mismatched = assessEcosystemProperties({
    product: 'AppForge', revisionSha256: 'd'.repeat(64), candidates: [candidate(proven)],
  });
  assert.equal(mismatched.properties[0].status, 'REVISION_MISMATCH');
  const disproven = await bundle(root, 'DISPROVEN_WITH_COUNTEREXAMPLE', true);
  const failed = assessEcosystemProperties({product: 'AppForge', revisionSha256: revision, candidates: [{...candidate(disproven), id: 'billing-guard', priority: 'billing', requirementIds: ['AF-005']}]});
  assert.equal(failed.properties[0].status, 'DISPROVEN');
  const inconclusive = await bundle(root, 'PROVEN_WITHIN_STATED_ASSUMPTIONS', false);
  const withheld = assessEcosystemProperties({product: 'AppForge', revisionSha256: revision, candidates: [{...candidate(inconclusive), id: 'recovery-job', priority: 'recovery', requirementIds: ['AF-017']}]});
  assert.equal(withheld.properties[0].status, 'INCONCLUSIVE');
});

test('tampered formal evidence, containment claims and unknown requirements are rejected', async t => {
  const root = await mkdtemp(join(tmpdir(), 'testlab-ecosystem-reject-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const proven = await bundle(root, 'BOUNDED_VERIFICATION_PASSED', true);
  const tampered = {...proven, bundle: structuredClone(proven.bundle)};
  tampered.bundle.observation.report.querySha256 = 'e'.repeat(64);
  const result = assessEcosystemProperties({product: 'AppForge', revisionSha256: revision, candidates: [candidate(tampered)]});
  assert.equal(result.properties[0].status, 'UNVERIFIED');
  assert.equal(result.ecosystemStatus, 'NOT_QUALIFIED');
  assert.throws(() => assessEcosystemProperties({
    product: 'AppForge', revisionSha256: revision, candidates: [candidate(null)],
    topology: {containmentQualified: true},
  }), /cannot accept host containment/);
  assert.throws(() => assessEcosystemProperties({
    product: 'AppForge', revisionSha256: revision, candidates: [candidate(null, {implementationLinked: true})],
  }), /cannot upgrade execution/);
  assert.throws(() => assessEcosystemProperties({
    product: 'Identity', revisionSha256: revision, candidates: [candidate(null)],
  }), /Unsupported ecosystem product/);
  assert.throws(() => assessEcosystemProperties({
    product: 'AppForge', revisionSha256: revision, candidates: [candidate(null, {requirementIds: ['AF-999']})],
  }), /Unknown AppForge requirement/);
});
