import {createTechnologyIntelligenceProfile} from '../src/technology-intelligence-profile.js';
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
    await verifyControl({model,scope,bundle,trusted});
    assert.equal(verifyFormalEvidence({model, scope, bundle, ...trusted}), true);
  } finally {
    reviewer.close();
    worker.close();
  }
});

async function verifyControl({model,scope,bundle,trusted}) {
  const pem=key=>key.export({type:'spki',format:'pem'});
  const fixture={id:model.id,model,tenantId:scope.tenantId,solverSha256:scope.solverSha256,
    workerPublicKeyPem:pem(trusted.workerPublicKey),reviewerPublicKeyPem:pem(trusted.reviewerPublicKey)};
  const read=async ({caseIds,...receipt})=>{
    assert.deepEqual(caseIds,[model.id]);
    assert.equal(receipt.model,undefined);
    return {...receipt,evidenceId:receipt.actorId,observations:[{id:model.id,bundle}]};
  };
  const registration={requirementId:'TI-04', profileId:'formal',testId:'formal',environmentId:'enrolled-solver',
    revisionSha256:model.revisionSha256, fixtureSha256:formalDigest(fixture), fixtures:[fixture],
    collectorId:'primary',reviewerId:'secondary',collect:read,reproduce:request=>read(request)};
  assert.throws(()=>createTechnologyIntelligenceProfile({...registration,revisionSha256:'1'.repeat(64)}));
  assert.throws(()=>createTechnologyIntelligenceProfile({...registration,
    fixtures:[{...fixture,reviewerPublicKeyPem:fixture.workerPublicKeyPem}]}));
  const profile=createTechnologyIntelligenceProfile(registration);
  const context={runId:scope.runId,revisionSha256:model.revisionSha256,profileId:profile.id,definitionSha256:profile.definitionSha256};
  await assert.rejects(profile.execute({...context,runId:'another'}));
  const result=await profile.execute(context);
  assert.equal(await profile.verify(result,context),true);
  assert.equal(result.report.results[0].implementationLinked,false);
  assert.equal(result.report.results[0].status,bundle.observation.report.status);
  assert.equal(result.status,bundle.observation.report.status==='DISPROVEN_WITH_COUNTEREXAMPLE'?'FAILED':'PASSED');
  const saved=bundle.review.signature;
  bundle.review.signature='';
  try { await assert.rejects(profile.execute(context)); }
  finally { bundle.review.signature=saved; }
}

test('formal control keeps a signed counterexample failed and rejects changed scope',async t=>{
  const report={modelId:model.id,modelSha256:formalDigest(normalizeFormalModel(model)),
    revisionSha256:model.revisionSha256,tool:{librarySha256:solverSha256},status:'DISPROVEN_WITH_COUNTEREXAMPLE'};
  const verifier={evaluate:async()=>report,verify:async(_,candidate)=>formalDigest(candidate)===formalDigest(report)};
  const {workerOptions,reviewOptions,trusted}=await fixture(t,verifier);
  const worker=createFormalEvidenceWorker(workerOptions);
  const reviewer=createFormalEvidenceReviewer(reviewOptions);
  try{
    const observation=await worker.produce({model,scope});
    const bundle=await reviewer.review({model,scope,observation});
    await verifyControl({model,scope,bundle,trusted});
  }finally{worker.close();reviewer.close();}
});
