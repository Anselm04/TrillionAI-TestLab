import assert from 'node:assert/strict';
import {createHash, generateKeyPairSync} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import {createFormalVerifier} from '../src/formal-verification.js';
import {
  MODEL_ASSUMPTION, describeMathematicalToolchain, evaluateMathematicalToolchain, mathematicalAssuranceGaps,
  signMathematicalEvidence
} from '../src/mathematical-toolchain-gate.js';
import {testlabSafetyModel, testlabSafetyProperties} from '../src/testlab-safety-models.js';
import {formalDigest, normalizeFormalModel} from '../src/formal-model.js';

const sourceSha256 = createHash('sha256')
  .update(readFileSync(new URL('../src/testlab-safety-models.js', import.meta.url)))
  .digest('hex');

function pair() {
  const worker = generateKeyPairSync('ed25519');
  const reviewer = generateKeyPairSync('ed25519');
  return {
    workerKey: worker.privateKey, workerPublicKey: worker.publicKey,
    reviewerKey: reviewer.privateKey, reviewerPublicKey: reviewer.publicKey
  };
}

function bundle(keys, propertyId, changes = {}) {
  const model = testlabSafetyModel(propertyId, {revisionSha256: sourceSha256, ...changes.model});
  const assumptions = [MODEL_ASSUMPTION];
  const solverSha256 = changes.solverSha256 ?? 'b'.repeat(64);
  const normalized = normalizeFormalModel(model);
  const fields = {
    propertyId, toolId: 'z3', sourceSha256, environmentId: 'worker-env', solverSha256,
    modelSha256: formalDigest(normalized),
    assumptionSha256: createHash('sha256').update(JSON.stringify(assumptions)).digest('hex'),
    status: 'PROVEN_WITHIN_STATED_ASSUMPTIONS', ...changes.workerFields
  };
  const worker = signMathematicalEvidence({privateKey: keys.workerKey, role: 'worker', fields});
  const review = signMathematicalEvidence({
    privateKey: keys.reviewerKey, role: 'review', fields: {
      ...fields, reviewerEnvironmentId: 'reviewer-env', workerSigner: worker.body.signer,
      observationSha256: formalDigest(worker.body), decision: 'INDEPENDENTLY_REPRODUCED',
      ...changes.reviewFields
    }
  });
  return {
    propertyId, toolId: fields.toolId, model, sourceSha256, environmentId: fields.environmentId,
    reviewerEnvironmentId: 'reviewer-env', assumptions, solverSha256, claimedStatus: fields.status,
    worker, review, ...changes.bundle
  };
}

function trust(keys, changes = {}) {
  return {currentSourceSha256: sourceSha256, workerPublicKey: keys.workerPublicKey, reviewerPublicKey: keys.reviewerPublicKey, ...changes};
}

test('caller-owned model copies leave the canonical safety specification stable', () => {
  const options = {revisionSha256: sourceSha256};
  const expected = formalDigest(normalizeFormalModel(testlabSafetyModel('authorization', options)));
  const copy = testlabSafetyModel('authorization', options);
  copy.variables.reverse();
  copy.initial[1] = true;
  copy.invariant[1] = true;
  copy.actions[0].set.granted = false;
  const fresh = testlabSafetyModel('authorization', options);
  assert.equal(formalDigest(normalizeFormalModel(fresh)), expected);
});

test('the mathematical toolchain description qualifies nothing', () => {
  const tools = describeMathematicalToolchain();
  assert.deepEqual(tools.map(tool => tool.id), [
    'isabelle-hol', 'sel4-l4v', 'tla-tlc', 'lean', 'rocq', 'dafny', 'verus', 'kani', 'cbmc', 'z3'
  ]);
  assert.equal(tools.every(tool => tool.qualification === 'NOT_QUALIFIED' && tool.proof === 'NOT_A_PROOF'), true);
  assert.equal(tools.find(tool => tool.id === 'isabelle-hol').reason, 'NOT_EXECUTED_IN_THIS_DESCRIPTION');
  assert.equal(tools.find(tool => tool.id === 'isabelle-hol').adapter, 'ISABELLE_AUTHORIZATION_INVARIANT');
  assert.equal(tools.find(tool => tool.id === 'sel4-l4v').reason, 'ADAPTER_NOT_IMPLEMENTED');
  assert.equal(mathematicalAssuranceGaps().some(gap => gap.id === 'FV-07'), false);
  assert.equal(mathematicalAssuranceGaps().find(gap => gap.id === 'EXTERNAL_RELEASE_AUTHORIZATION').status, 'TRILLIONOS_SECURITY_REQUIRED');
});

test('missing, inconclusive and bypassed mathematical evidence fails closed', async () => {
  const keys = pair();
  const absent = await evaluateMathematicalToolchain({bundles: [], trust: trust(keys)});
  assert.equal(absent.status, 'FAIL_CLOSED');
  assert.equal(absent.reason, 'MANDATORY_PROPERTY_EVIDENCE_INCOMPLETE');
  assert.equal(absent.releaseAuthorized, false);
  assert.equal(absent.deploymentAuthorized, false);
  assert.equal(absent.schemaVersion, 2);
  assert.equal(absent.externalReleaseAuthorization, 'TRILLIONOS_SECURITY_REQUIRED');
  assert.equal(absent.tools.every(tool => tool.qualification === 'NOT_QUALIFIED'), true);
  const signed = testlabSafetyProperties.map(property => bundle(keys, property));
  const noSolver = await evaluateMathematicalToolchain({bundles: signed, trust: trust(keys)});
  assert.equal(noSolver.status, 'FAIL_CLOSED');
  assert.equal(noSolver.properties.every(property => property.status === 'REJECTED' && property.reason === 'SECOND_METHOD_REQUIRED'), true);
  const changed = signed.map(item => ({...item, sourceSha256: 'c'.repeat(64)}));
  const invalidated = await evaluateMathematicalToolchain({
    bundles: changed, trust: trust(keys, {currentSourceSha256: 'c'.repeat(64)})
  });
  assert.equal(invalidated.properties.every(property => property.reason === 'SOURCE_INVALIDATED'), true);
  const shared = [bundle(keys, 'security', {bundle: {reviewerEnvironmentId: 'worker-env'}})];
  shared[0].review = signMathematicalEvidence({
    privateKey: keys.reviewerKey, role: 'review', fields: {
      ...shared[0].worker.body, reviewerEnvironmentId: 'worker-env', workerSigner: shared[0].worker.body.signer,
      observationSha256: formalDigest(shared[0].worker.body), decision: 'INDEPENDENTLY_REPRODUCED'
    }
  });
  const samePlace = await evaluateMathematicalToolchain({bundles: shared, trust: trust(keys)});
  assert.equal(samePlace.properties.find(property => property.propertyId === 'security').reason, 'SHARED_EXECUTION_ENVIRONMENT');
  await assert.rejects(() => evaluateMathematicalToolchain({
    bundles: [], trust: trust(keys, {secureAuthorization: 'self-signed'})
  }), /Verification bypass rejected/);
  await assert.rejects(() => evaluateMathematicalToolchain({
    bundles: [{...bundle(keys, 'security'), bypass: true}], trust: trust(keys)
  }), /Verification bypass rejected/);
  await assert.rejects(() => evaluateMathematicalToolchain({
    bundles: [], trust: trust(keys, {workerPublicKey: keys.workerPublicKey, reviewerPublicKey: keys.workerPublicKey})
  }), /Distinct worker and reviewer keys required/);
});

test('a signed claim cannot turn an unimplemented prover or a bounded tool into a TestLab proof', async () => {
  const keys = pair();
  const isabelle = bundle(keys, 'security', {workerFields: {toolId: 'isabelle-hol'}, bundle: {toolId: 'isabelle-hol'}});
  const cbmc = bundle(keys, 'isolation', {workerFields: {toolId: 'cbmc', status: 'BOUNDED_VERIFICATION_PASSED'}, bundle: {toolId: 'cbmc', claimedStatus: 'BOUNDED_VERIFICATION_PASSED'}});
  const report = await evaluateMathematicalToolchain({bundles: [isabelle, cbmc], trust: trust(keys)});
  assert.equal(report.status, 'FAIL_CLOSED');
  assert.equal(report.properties.find(property => property.propertyId === 'security').reason, 'MANDATORY_PROPERTY_REQUIRES_REEXECUTED_Z3_PROOF');
  assert.equal(report.properties.find(property => property.propertyId === 'isolation').reason, 'MANDATORY_PROPERTY_REQUIRES_REEXECUTED_Z3_PROOF');
  assert.equal(report.tools.find(tool => tool.id === 'isabelle-hol').qualification, 'NOT_QUALIFIED');
  assert.equal(report.tools.find(tool => tool.id === 'cbmc').qualification, 'NOT_QUALIFIED');
  assert.equal(report.fv07, 'RESERVED');
});

test('tampered signatures and non-canonical models are rejected before a solver claim can pass', async () => {
  const keys = pair();
  const original = bundle(keys, 'non-bypassability');
  original.worker.signature = 'A'.repeat(86) + '==';
  const tampered = await evaluateMathematicalToolchain({bundles: [original], trust: trust(keys)});
  assert.equal(tampered.properties[0].reason, 'WORKER_SIGNATURE_INVALID');
  const faulty = bundle(keys, 'authorization', {model: {faulty: true}});
  const substituted = await evaluateMathematicalToolchain({bundles: [faulty], trust: trust(keys)});
  assert.equal(substituted.properties[0].reason, 'MODEL_NOT_CANONICAL');
});

const z3Library = process.env.TESTLAB_Z3_LIBRARY;
test('pinned Z3 re-execution can model-check TestLab properties and still fails closed', {skip: !z3Library || process.getuid() === 0}, async () => {
  const keys = pair();
  const solverSha256 = process.env.TESTLAB_Z3_SHA256;
  const bundles = testlabSafetyProperties.map(property => bundle(keys, property, {solverSha256}));
  const context = trust(keys, {z3: {
    library: z3Library, librarySha256: solverSha256, version: process.env.TESTLAB_Z3_VERSION
  }});
  const evaluation = evaluateMathematicalToolchain({bundles, trust: context});
  context.currentSourceSha256 = 'f'.repeat(64);
  bundles[1].assumptions.push('Changed after initial submission.');
  const report = await evaluation;
  assert.equal(report.status, 'FAIL_CLOSED');
  assert.equal(report.reason, 'TOOLCHAIN_INCOMPLETE');
  assert.equal(report.releaseAuthorized, false);
  assert.equal(report.implementationLinked, false);
  assert.equal(report.solverBinaryExecutedByGate, true);
  assert.equal(report.sourceSha256, sourceSha256);
  for (const property of report.properties) {
    assert.equal(property.status, 'MODEL_CHECKED_UNDER_STATED_ASSUMPTIONS', property.propertyId);
    assert.equal(property.implementationLinked, false);
    assert.equal(property.proof, 'MODEL_ONLY');
  }
  assert.equal(report.tools.every(tool => tool.qualification === 'NOT_QUALIFIED'), true);
});
