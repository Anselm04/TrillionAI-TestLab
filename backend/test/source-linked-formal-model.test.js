import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {createFormalEvidenceWorker, createFormalEvidenceReviewer} from '../src/formal-evidence.js';
import {mkdtemp, rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {formalDigest, normalizeFormalModel} from '../src/formal-model.js';
import {openSourceLinkedModels} from '../src/source-linked-formal-model.js';

function model(revisionSha256, changes = {}) {
  return {
    version: 1, id: 'reservation-settlement', revisionSha256,
    requirements: ['CREDIT-NO-DUPLICATE-SETTLEMENT'], steps: 2,
    variables: ['held', 'settled'],
    initial: ['and', 'held', ['not', 'settled']],
    actions: [{id: 'settle', when: 'held', set: {held: false, settled: true}}],
    invariant: ['not', 'settled'], ...changes
  };
}

const source = revisionSha256 => ({kind: 'hcie', tenantId: 'tenant-a', recordId: 'analysis-1', revisionSha256});

test('a formal model is bound to one recorded source revision and invalidated when that digest changes', async t => {
  const root = await mkdtemp(join(tmpdir(), 'testlab-source-link-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const revision = 'a'.repeat(64);
  const next = 'b'.repeat(64);
  let links = openSourceLinkedModels(join(root, 'links.sqlite'));
  try {
    const linked = model(revision);
    const evidence = {modelId: linked.id, modelSha256: formalDigest(normalizeFormalModel(linked)), revisionSha256: revision};
    assert.equal(links.link(linked, source(revision)).status, 'CURRENT');
    assert.equal(links.link(linked, source(revision)).status, 'CURRENT');
    const current = links.assess(linked, source(revision), evidence);
    assert.equal(current.evidenceCurrent, true);
    assert.equal(current.implementationLinked, false);
    assert.equal(current.sourceProved, false);
    assert.throws(() => links.link(model(next), source(revision)), /does not match the recorded source/);
    assert.equal(links.assess(linked, {kind: 'submission', tenantId: 'tenant-a', recordId: 'analysis-1', revisionSha256: revision}).status, 'NOT_LINKED');
    assert.equal(links.assess(linked, {...source(revision), tenantId: 'tenant-b'}).status, 'NOT_LINKED');
    const invalidated = links.assess(linked, source(next), evidence);
    assert.equal(invalidated.status, 'INVALIDATED');
    assert.equal(invalidated.reason, 'SOURCE_DIGEST_CHANGED');
    assert.equal(invalidated.evidenceCurrent, false);
    assert.equal(invalidated.sourceProved, false);
    assert.equal(links.assess(linked, source(revision), evidence).status, 'NOT_LINKED');
    const replacement = model(next);
    assert.equal(links.link(replacement, source(next)).status, 'CURRENT');
    const stale = {...evidence, revisionSha256: revision};
    assert.equal(links.assess(replacement, source(next), stale).evidenceCurrent, false);
    const changedModel = model(next, {steps: 3});
    assert.equal(links.assess(changedModel, source(next)).reason, 'MODEL_DIGEST_CHANGED');
    links.close();
    links = openSourceLinkedModels(join(root, 'links.sqlite'));
    assert.equal(links.assess(replacement, source(next)).status, 'NOT_LINKED');
    assert.equal(links.assess(changedModel, source(next)).status, 'NOT_LINKED');
  } finally {
    links.close();
  }
});

test('a delayed assessment of a superseded model preserves the current source link', async t => {
  const root = await mkdtemp(join(tmpdir(), 'testlab-source-link-replay-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const database = join(root, 'links.sqlite');
  const operator = openSourceLinkedModels(database);
  const reader = openSourceLinkedModels(database);
  const first = 'a'.repeat(64);
  const next = 'b'.repeat(64);
  const oldModel = model(first);
  const currentModel = model(next);
  const sameSourceReplacement = model(next, {steps: 3});
  try {
    operator.link(oldModel, source(first));
    operator.link(currentModel, source(next));
    assert.equal(reader.assess(oldModel, source(first)).reason, 'SUPERSEDED_MODEL_LINK');
    assert.equal(reader.assess(oldModel, source(next)).reason, 'MODEL_REVISION_MISMATCH');
    assert.equal(operator.assess(currentModel, source(next)).status, 'CURRENT');

    operator.link(sameSourceReplacement, source(next));
    const delayed = reader.assess(currentModel, source(next));
    assert.equal(delayed.reason, 'SUPERSEDED_MODEL_LINK');
    assert.equal(delayed.evidenceCurrent, false);
    assert.equal(operator.assess(sameSourceReplacement, source(next)).status, 'CURRENT');
  } finally {
    reader.close();
    operator.close();
  }
});

test('stale source read and replayed registration cannot invalidate or resurrect a superseded link', async t => {
  const root = await mkdtemp(join(tmpdir(), 'testlab-source-link-fence-'));
  t.after(() => rm(root, {recursive:true,force:true}));
  const path=join(root,'links.sqlite');
  const operator=openSourceLinkedModels(path), delayed=openSourceLinkedModels(path);
  const first='a'.repeat(64), next='b'.repeat(64);
  const earlier=model(first), later=model(next), replacement=model(next,{steps:3});
  try {
    operator.link(earlier,source(first)); operator.link(later,source(next));
    assert.equal(delayed.assess(later,source(first)).reason,'SUPERSEDED_SOURCE_LINK');
    assert.equal(operator.assess(later,source(next)).status,'CURRENT');
    assert.equal(delayed.link(earlier,source(first)).reason,'SUPERSEDED_MODEL_LINK');
    assert.equal(operator.assess(later,source(next)).status,'CURRENT');
    operator.link(replacement,source(next));
    assert.equal(delayed.link(later,source(next)).reason,'SUPERSEDED_MODEL_LINK');
    assert.equal(operator.assess(replacement,source(next)).status,'CURRENT');
  }finally{delayed.close();operator.close();}
});

test('source-linked verification independently authenticates signed evidence rather than matching digest fields',async t=>{
  const root=await mkdtemp(join(tmpdir(),'testlab-signed-source-link-'));
  t.after(()=>rm(root,{recursive:true,force:true}));
  const links=openSourceLinkedModels(join(root,'links.sqlite'));
  const first='a'.repeat(64), next='b'.repeat(64), linked=model(first);
  const scope={runId:'run-source-link',tenantId:'tenant-a',solverSha256:'c'.repeat(64)};
  const workerKeys=generateKeyPairSync('ed25519'), reviewerKeys=generateKeyPairSync('ed25519');
  const report={modelId:linked.id,revisionSha256:first,modelSha256:formalDigest(normalizeFormalModel(linked)),tool:{librarySha256:scope.solverSha256},status:'DISPROVEN_WITH_COUNTEREXAMPLE'};
  const verifier={evaluate:async()=>report,verify:async(_model,value)=>formalDigest(value)===formalDigest(report)};
  const worker=createFormalEvidenceWorker({database:join(root,'worker.sqlite'),verifier,privateKey:workerKeys.privateKey});
  const reviewer=createFormalEvidenceReviewer({database:join(root,'reviewer.sqlite'),verifier,privateKey:reviewerKeys.privateKey,workerPublicKey:workerKeys.publicKey});
  try{
    const observation=await worker.produce({model:linked,scope});
    const bundle=await reviewer.review({model:linked,scope,observation});
    const trusted={scope,bundle,workerPublicKey:workerKeys.publicKey,reviewerPublicKey:reviewerKeys.publicKey};
    links.link(linked,source(first));
    const result=links.assessVerified(linked,source(first),trusted);
    assert.equal(result.evidenceCurrent,true);
    assert.equal(result.evidenceReview,'INDEPENDENTLY_REPRODUCED');
    assert.equal(result.formalStatus,'DISPROVEN_WITH_COUNTEREXAMPLE');
    assert.equal(result.sourceProved,false);
    for(const altered of [{...trusted,bundle:{observation:{report}}},{...trusted,scope:{...scope,tenantId:'tenant-b'}},{...trusted,reviewerPublicKey:workerKeys.publicKey}]){
      const denied=links.assessVerified(linked,source(first),altered);
      assert.equal(denied.evidenceCurrent,false);
      assert.equal(denied.formalStatus,null);
    }
    const changed=structuredClone(bundle);changed.observation.report.status='PROVEN_WITHIN_STATED_ASSUMPTIONS';
    assert.equal(links.assessVerified(linked,source(first),{...trusted,bundle:changed}).evidenceCurrent,false);
    assert.equal(links.assessVerified(linked,source(next),trusted).status,'INVALIDATED');
    assert.equal(links.assessVerified(linked,source(first),trusted).evidenceCurrent,false);
  }finally{worker.close();reviewer.close();links.close();}
});

test('formal dependency impact invalidates exact old links while prioritizing actual reverse dependencies',async t=>{
 const root=await mkdtemp(join(tmpdir(),'testlab-formal-dependency-impact-'));t.after(()=>rm(root,{recursive:true,force:true}));
 const db=join(root,'links.sqlite'),links=openSourceLinkedModels(db);
 const {createHash}=await import('node:crypto'),hash=v=>createHash('sha256').update(v).digest('hex');
 const snapshot=(rev,changed=false,partial=false)=>{
  const files=[{path:'main.mjs',source:"import {value} from './shared.mjs'; export {value};"},{path:'shared.mjs',source:'export const value = '+(changed?2:1)+';'},{path:'other.mjs',source:'export const other = 7;'}];
  const inventory=files.map(f=>({path:f.path,sourceSha256:hash(f.source)}));
  if(partial)inventory.push({path:'unknown.rkt',sourceSha256:hash('unknown')});
  return {revisionSha256:rev,inventory,scripts:{files}};
 };
 const first=hash('first'),second=hash('second'),third=hash('third');
 const before=snapshot(first),after=snapshot(second,true),thirdSnapshot=snapshot(third,true,true);
 const left=model(first,{id:'left'}),right=model(first,{id:'right'}),legacy=model(first,{id:'legacy'});
 const foreign={...source(first),tenantId:'tenant-b'};
 try{
  links.link(left,source(first));links.link(right,source(first));links.link(legacy,source(first));
  links.link(left,foreign);
  assert.equal(links.bindDependencyRoots(left,source(first),{snapshot:before,roots:['main.mjs']}).status,'BOUND');
  assert.equal(links.bindDependencyRoots(right,source(first),{snapshot:before,roots:['other.mjs']}).status,'BOUND');
  assert.equal(links.bindDependencyRoots(left,source(first),{snapshot:before,roots:['main.mjs']}).status,'BOUND');
  assert.throws(()=>links.bindDependencyRoots(left,source(first),{snapshot:before,roots:['other.mjs']}),/dependency manifest changed/i);
  assert.throws(()=>links.bindDependencyRoots(left,source(first),{snapshot:before,roots:['missing.mjs']}),/root not in/i);
  assert.throws(()=>links.invalidateDependencyRevision({source:source(first),before:after,after:before}),/revision mismatch/i);
  const report=links.invalidateDependencyRevision({source:source(first),before,after});
  assert.equal(report.status,'OLD_REVISION_INVALIDATED');assert.deepEqual(report.affected,['left']);
  assert.deepEqual(report.relinkRequired,['right']);assert.deepEqual(report.unresolved,['legacy']);
  assert.equal(report.cacheReuseAuthorized,false);assert.equal(report.sourceProved,false);
  assert.equal(links.assess(left,source(first)).evidenceCurrent,false);
  assert.equal(links.assess(right,source(first)).reason,'SOURCE_REVISION_RETIRED');
  assert.equal(links.link(model(first,{id:'new-old-model'}),source(first)).reason,'SOURCE_REVISION_RETIRED');
  assert.equal(links.assess(left,foreign).status,'CURRENT');
  const next=model(second,{id:'left'});
  links.link(next,source(second));links.bindDependencyRoots(next,source(second),{snapshot:after,roots:['main.mjs']});
  assert.equal(links.invalidateDependencyRevision({source:source(first),before,after}).status,'NO_CURRENT_OLD_LINKS');
  assert.equal(links.assess(next,source(second)).status,'CURRENT');
  const incomplete=links.invalidateDependencyRevision({source:source(second),before:after,after:thirdSnapshot});
  assert.deepEqual(incomplete.unresolved,['left']);assert.deepEqual(incomplete.affected,[]);
  assert.equal(incomplete.cacheReuseAuthorized,false);
 }finally{links.close();}
 const reopened=openSourceLinkedModels(db);
 try{assert.equal(reopened.assess(model(second,{id:'left'}),source(second)).reason,'SOURCE_REVISION_RETIRED');}
 finally{reopened.close();}
});
