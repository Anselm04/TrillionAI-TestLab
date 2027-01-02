import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {chmod, mkdir, mkdtemp, rm, symlink, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {createFormalEvidenceReviewer, createFormalEvidenceWorker} from '../src/formal-evidence.js';
import {formalDigest, normalizeFormalModel} from '../src/formal-model.js';
import {openFormalResultsCatalog} from '../src/formal-results-catalog.js';
import {assessWholeSystemFormalEvidence} from '../src/whole-system-assurance.js';

const model = {
  version: 1, id: 'approved-workflow', revisionSha256: 'a'.repeat(64), requirements: ['FV-REQ-01'],
  variables: ['approved'], initial: 'approved', invariant: 'approved', steps: 1,
  actions: [{id: 'retain', when: 'approved', set: {approved: true}}]
};
const scope = {runId: '00000000-0000-4000-9000-000000000001', tenantId: 'tenant-a', solverSha256: 'c'.repeat(64)};
const user = {tenantId: 'tenant-a', projects: ['fixture'], permissions: ['runs:read'], local: false};

test('formal result access verifies both signatures and enforces tenant and project scope', async t => {
  const root = await mkdtemp(join(tmpdir(), 'testlab-formal-results-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const workspaceRoot = join(root, 'workspace');
  await mkdir(workspaceRoot);
  const workerKeys = generateKeyPairSync('ed25519'), reviewerKeys = generateKeyPairSync('ed25519');
  const workerKey = join(root, 'worker.pub'), reviewerKey = join(root, 'reviewer.pub');
  const file = join(root, 'evidence.json'), path = join(root, 'catalog.json');
  await Promise.all([
    writeFile(workerKey, workerKeys.publicKey.export({type: 'spki', format: 'pem'}), {mode: 0o600}),
    writeFile(reviewerKey, reviewerKeys.publicKey.export({type: 'spki', format: 'pem'}), {mode: 0o600}),
    writeFile(path, JSON.stringify({version: 1, entries: [
      {scope, model, project: 'fixture', evidenceFile: file, workerPublicKey: workerKey, reviewerPublicKey: reviewerKey}
    ]}), {mode: 0o600})
  ]);
  const report = {status: 'BOUNDED_VERIFICATION_PASSED', modelSha256: formalDigest(normalizeFormalModel(model)),
    modelId: model.id, revisionSha256: model.revisionSha256, tool: {librarySha256: scope.solverSha256},
    assumptions: ['The registered finite model applies.']};
  const worker = createFormalEvidenceWorker({database: join(root, 'worker.sqlite'), verifier: {evaluate: async () => report},
    privateKey: workerKeys.privateKey});
  const reviewers = [true, false].map((reproduced, i) => createFormalEvidenceReviewer({
    database: join(root, 'reviewer-' + i + '.sqlite'), verifier: {verify: async () => reproduced},
    privateKey: reviewerKeys.privateKey, workerPublicKey: workerKeys.publicKey
  }));
  try {
    const observation = await worker.produce({model, scope});
    const catalog = await openFormalResultsCatalog({path, workspaceRoot});
    await assert.rejects(catalog.get(user, scope.runId), /FORMAL_EVIDENCE_UNAVAILABLE/);
    await writeFile(file, JSON.stringify({observation}), {mode: 0o600});
    await assert.rejects(catalog.get(user, scope.runId), /FORMAL_EVIDENCE_UNAVAILABLE/);
    const definitive = await reviewers[0].review({model, scope, observation});
    await writeFile(file, JSON.stringify(definitive), {mode: 0o600});
    const permitted = await catalog.get(user, scope.runId);
    assert.equal(permitted.status, 'BOUNDED_VERIFICATION_PASSED');
    assert.equal(permitted.review, 'INDEPENDENTLY_REPRODUCED');
    assert.deepEqual(permitted.requirementIds, ['FV-REQ-01']);
    assert.equal(permitted.evidenceSha256, formalDigest(definitive));
    permitted.requirementIds.push('unregistered-property');
    const traceInput = evidenceSha256 => ({
      catalogSemanticAnalysis: 'NOT_IMPLEMENTED',
      components: [{
        id: 'worker', language: 'javascript', semanticAnalysis: 'NOT_IMPLEMENTED',
        proof: 'NOT_A_PROOF', wholeSystem: 'NOT_ASSURED', runStatus: 'NOT_EXECUTED',
        revisionSha256: model.revisionSha256, evidenceSha256, formalRunId: scope.runId
      }],
      propertyManifest: {
        revisionSha256: model.revisionSha256,
        properties: ['FV-REQ-01', 'unregistered-property'].map(id => ({id, componentIds: ['worker'], assumptions: []}))
      }
    });
    const assess = (principal, digest = permitted.evidenceSha256) =>
      assessWholeSystemFormalEvidence(traceInput(digest), {catalog, principal});
    let reads = 0;
    const traced = await assessWholeSystemFormalEvidence(traceInput(permitted.evidenceSha256), {
      principal: user,
      catalog: {get(...args) { reads++; return catalog.get(...args); }}
    });
    assert.equal(reads, 1);
    assert.equal(traced.wholeSystem, 'NOT_ASSURED');
    assert.equal(traced.executed, false);
    assert.equal(traced.propertyTrace.independentVerification, 'FORMAL_CATALOG_CHECKED');
    const [verified, unregistered] = traced.propertyTrace.properties.map(p => p.components[0]);
    assert.equal(verified.status, 'MODEL_EVIDENCE_REVIEWED');
    assert.equal(verified.modelSha256, report.modelSha256);
    assert.equal(verified.formalStatus, 'BOUNDED_VERIFICATION_PASSED');
    assert.equal(unregistered.status, 'FORMAL_BINDING_MISMATCH');
    const wrongDigest = await assess(user, 'f'.repeat(64));
    assert.equal(wrongDigest.propertyTrace.properties[0].components[0].status, 'FORMAL_BINDING_MISMATCH');
    const changed = traceInput(permitted.evidenceSha256);
    changed.propertyManifest.revisionSha256 = changed.components[0].revisionSha256 = 'f'.repeat(64);
    const stale = await assessWholeSystemFormalEvidence(changed, {catalog, principal: user});
    assert.equal(stale.propertyTrace.properties[0].components[0].status, 'FORMAL_BINDING_MISMATCH');
    const wrongTenant = await assess({...user, tenantId: 'tenant-b'});
    assert.equal(wrongTenant.propertyTrace.properties[0].components[0].status, 'FORMAL_RESULT_UNAVAILABLE');
    assert.equal(await catalog.get({...user, tenantId: 'tenant-b'}, scope.runId), null);
    assert.equal(await catalog.get({...user, projects: []}, scope.runId), null);
    await assert.rejects(catalog.get({...user, permissions: []}, scope.runId), /ACCESS_DENIED/);
    const unconfirmed = await reviewers[1].review({model, scope, observation});
    await writeFile(file, JSON.stringify(unconfirmed));
    assert.equal((await catalog.get(user, scope.runId)).status, 'INCONCLUSIVE');
    assert.equal((await assess(user, formalDigest(unconfirmed))).propertyTrace.properties[0].components[0].status,
      'FORMAL_INCONCLUSIVE');
    definitive.observation.report.status = 'PROVEN_WITHIN_STATED_ASSUMPTIONS';
    await writeFile(file, JSON.stringify(definitive));
    await assert.rejects(catalog.get(user, scope.runId), /FORMAL_EVIDENCE_UNAVAILABLE/);
    assert.equal((await assess(user)).propertyTrace.properties[0].components[0].status, 'FORMAL_RESULT_UNAVAILABLE');
  } finally {
    for (const reviewer of reviewers) reviewer.close();
    worker.close();
  }
});

test('formal result registrations require separate trust roots in private operator storage', async t => {
  const root = await mkdtemp(join(tmpdir(), 'testlab-formal-trust-roots-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const workspaceRoot = join(root, 'workspace');
  const keys = join(root, 'keys');
  await Promise.all([mkdir(workspaceRoot, {mode: 0o700}), mkdir(keys, {mode: 0o700})]);
  const workerPublicKey = join(keys, 'worker.pub');
  const reviewerPublicKey = join(keys, 'reviewer.pub');
  const sharedPublicKey = join(keys, 'shared.pub');
  const repeatedWorkerKey = join(keys, 'same-worker.pub');
  const submittedPublicKey = join(workspaceRoot, 'reviewer.pub');
  const symlinkedKeys = join(root, 'symlinked-keys');
  const workerPem = generateKeyPairSync('ed25519').publicKey.export({type: 'spki', format: 'pem'});
  const reviewerPem = generateKeyPairSync('ed25519').publicKey.export({type: 'spki', format: 'pem'});
  await Promise.all([
    writeFile(workerPublicKey, workerPem, {mode: 0o600}),
    writeFile(reviewerPublicKey, reviewerPem, {mode: 0o600}),
    writeFile(sharedPublicKey, reviewerPem, {mode: 0o644}),
    writeFile(repeatedWorkerKey, workerPem, {mode: 0o600}),
    writeFile(submittedPublicKey, reviewerPem, {mode: 0o600}),
    symlink(keys, symlinkedKeys)
  ]);
  await chmod(sharedPublicKey, 0o644);
  const path = join(root, 'catalog.json');
  const evidenceFile = join(root, 'evidence.json');
  async function openWith(pathToReviewerKey) {
    await writeFile(path, JSON.stringify({version: 1, entries: [
      {scope, model, project: 'fixture', evidenceFile, workerPublicKey, reviewerPublicKey: pathToReviewerKey}
    ]}), {mode: 0o600});
    return openFormalResultsCatalog({path, workspaceRoot});
  }

  assert.equal(typeof (await openWith(reviewerPublicKey)).get, 'function');
  await assert.rejects(openWith(submittedPublicKey), /outside submitted sources/);
  await assert.rejects(openWith(sharedPublicKey), /Private database file required/);
  await assert.rejects(openWith(join(symlinkedKeys, 'reviewer.pub')), /Canonical private directory required/);
  await assert.rejects(openWith(repeatedWorkerKey), /Distinct formal worker and reviewer trust roots required/);
});

test('scoped formal catalog verifies signed project, component and cycle instead of trusting catalog relabeling',async t=>{
  const root=await mkdtemp(join(tmpdir(),'testlab-formal-component-catalog-'));
  t.after(()=>rm(root,{recursive:true,force:true}));
  const workspaceRoot=join(root,'workspace');await mkdir(workspaceRoot,{mode:0o700});
  const workerKeys=generateKeyPairSync('ed25519'),reviewerKeys=generateKeyPairSync('ed25519');
  const workerPublicKey=join(root,'worker.pub'),reviewerPublicKey=join(root,'reviewer.pub');
  const path=join(root,'catalog.json'),evidenceFile=join(root,'scoped.json'),legacyFile=join(root,'legacy.json');
  await Promise.all([
    writeFile(workerPublicKey,workerKeys.publicKey.export({type:'spki',format:'pem'}),{mode:0o600}),
    writeFile(reviewerPublicKey,reviewerKeys.publicKey.export({type:'spki',format:'pem'}),{mode:0o600}),
  ]);
  const scoped={...scope,runId:'00000000-0000-4000-9000-000000000002',
    assurance:{projectId:'fixture',componentId:'storage',cycleSha256:'d'.repeat(64)}};
  const report={status:'BOUNDED_VERIFICATION_PASSED',modelSha256:formalDigest(normalizeFormalModel(model)),
    modelId:model.id,revisionSha256:model.revisionSha256,tool:{librarySha256:scope.solverSha256},assumptions:['Registered finite fixture']};
  const worker=createFormalEvidenceWorker({database:join(root,'worker.sqlite'),verifier:{evaluate:async()=>report},privateKey:workerKeys.privateKey});
  const reviewer=createFormalEvidenceReviewer({database:join(root,'reviewer.sqlite'),verifier:{verify:async()=>true},
    privateKey:reviewerKeys.privateKey,workerPublicKey:workerKeys.publicKey});
  const entry=(enrolled,file,project='fixture')=>({scope:enrolled,model,project,evidenceFile:file,workerPublicKey,reviewerPublicKey});
  const open=async entries=>{
    await writeFile(path,JSON.stringify({version:1,entries}),{mode:0o600});
    return openFormalResultsCatalog({path,workspaceRoot});
  };
  try{
    for(const [enrolled,file] of [[scoped,evidenceFile],[scope,legacyFile]]){
      const observation=await worker.produce({model,scope:enrolled});
      const bundle=await reviewer.review({model,scope:enrolled,observation});
      await writeFile(file,JSON.stringify(bundle),{mode:0o600});
    }
    const catalog=await open([entry(scoped,evidenceFile),entry(scope,legacyFile)]);
    const bothProjects={...user,projects:['fixture','other']};
    const expected={scope:{tenantId:scope.tenantId,projectId:'fixture'},componentId:'storage',
      propertyId:'FV-REQ-01',revisionSha256:model.revisionSha256,cycleSha256:scoped.assurance.cycleSha256};
    assert.equal((await catalog.getForComponent(bothProjects,scoped.runId,expected)).review,'INDEPENDENTLY_REPRODUCED');
    assert.equal((await catalog.get(bothProjects,scope.runId)).review,'INDEPENDENTLY_REPRODUCED');
    assert.equal(await catalog.getForComponent(bothProjects,scope.runId,expected),null);
    for(const changed of [
      {...expected,scope:{...expected.scope,projectId:'other'}},
      {...expected,componentId:'different-component'},
      {...expected,propertyId:'unregistered-property'},
      {...expected,cycleSha256:'e'.repeat(64)},
      {...expected,revisionSha256:'f'.repeat(64)},
    ])assert.equal(await catalog.getForComponent(bothProjects,scoped.runId,changed),null);
    await assert.rejects(catalog.getForComponent({...bothProjects,projects:['other']},scoped.runId,expected),/ACCESS_DENIED/);
    await assert.rejects(catalog.getForComponent({...bothProjects,tenantId:'foreign'},scoped.runId,expected),/ACCESS_DENIED/);
    await assert.rejects(open([entry(scoped,evidenceFile,'other')]),/project differs from signed assurance scope/);
    const relabeled={...scoped,assurance:{...scoped.assurance,componentId:'different-component'}};
    const changedCatalog=await open([entry(relabeled,evidenceFile)]);
    await assert.rejects(changedCatalog.getForComponent(bothProjects,scoped.runId,{...expected,componentId:'different-component'}),
      /FORMAL_EVIDENCE_UNAVAILABLE/);
    // Signature context cannot be retrofitted onto a valid legacy receipt.
    const retrofit=await open([entry({...scope,assurance:scoped.assurance},legacyFile)]);
    await assert.rejects(retrofit.getForComponent(bothProjects,scope.runId,expected),/FORMAL_EVIDENCE_UNAVAILABLE/);
    await assert.rejects(worker.produce({model,scope:{...scoped,assurance:{projectId:'fixture'}}}),/Invalid formal assurance scope/);
  }finally{reviewer.close();worker.close();}
});
