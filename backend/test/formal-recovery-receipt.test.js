import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {mkdir,mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {recoveryReceiptBindingModel} from '../src/formal-recovery-receipt.js';
import {openRecoveryReplayJournal} from '../src/interrupted-recovery.js';
import {checkReachability,normalizeFormalModel} from '../src/formal-model.js';
import {checkFormalTransitionWitnesses} from '../src/formal-transition-witnesses.js';
import {createRegisteredFormalVerifier} from '../src/registered-formal-verifier.js';
import {createFormalEvidenceWorker,createFormalEvidenceReviewer} from '../src/formal-evidence.js';
import {openSourceLinkedModels} from '../src/source-linked-formal-model.js';
import {TLC_SHA256} from '../src/tlc-formal-verification.js';
const digest=value=>createHash('sha256').update(value).digest('hex');
const revisionSha256=digest(JSON.stringify(['interrupted-recovery.js','protected-config.js'].map(path=>[path,digest(readFileSync(new URL('../src/'+path,import.meta.url)))])));
const definitionSha256=digest(JSON.stringify([digest(readFileSync(new URL(import.meta.url))),digest(readFileSync(new URL('../src/formal-recovery-receipt.js',import.meta.url)))]));
const receiptId='00000000-0000-4000-8000-000000000001',unrelatedId='00000000-0000-4000-8000-000000000002';
const tenant='recovery-tenant',foreign='recovery-foreign';
const mutations=['acceptChangedSnapshot','acceptDifferentTenant','forgetOnReopen'];
const model=mutation=>recoveryReceiptBindingModel(revisionSha256,mutation);

async function observe(root,trace,action){
 await mkdir(root,{mode:0o700});
 const workspaceRoot=join(root,'submitted');await mkdir(workspaceRoot,{mode:0o700});
 const path=join(root,'receipt.sqlite');
 const identity={receiptId,tenantId:tenant,runId:'run-a',apiDatabase:join(root,'api.sqlite'),ledgerDatabase:join(root,'ledger.sqlite'),checkpointDigest:'a'.repeat(64),recorded:1};
 const records={recordA:{...identity,snapshotSha256:'b'.repeat(64)},recordB:{...identity,snapshotSha256:'c'.repeat(64)},recordForeign:{...identity,tenantId:foreign,snapshotSha256:'b'.repeat(64)}};
 const unrelated={...records.recordForeign,receiptId:unrelatedId,runId:'unrelated'};
 const expected=({receiptId,recorded,...value})=>value;
 let journal, lostBinding=false;
 async function reopen(){
  const prior=journal?.lookup(receiptId)??null;
  journal?.close();journal=await openRecoveryReplayJournal(path,{workspaceRoot});
  if(prior)lostBinding ||= !journal.lookup(receiptId)||JSON.stringify(journal.lookup(receiptId))!==JSON.stringify(prior);
 }
 function state(){
  const r=journal.lookup(receiptId);
  assert.deepEqual({...journal.lookup(unrelatedId)},expected(unrelated));
  const match=record=>r!==null&&Object.entries(expected(record)).every(([k,v])=>r[k]===v);
  const boundA=match(records.recordA),boundB=match(records.recordB),boundForeign=match(records.recordForeign);
  assert.ok(r===null||[boundA,boundB,boundForeign].filter(Boolean).length===1);
  return {boundA,boundB,boundForeign,lostBinding};
 }
 async function apply(id){
  if(id==='reopen'){await reopen();return true;}
  const record=records[id];if(!record)throw Error('Unknown witness action');
  const prior=journal.lookup(receiptId);
  try{
   const inserted=journal.remember(record);
   if(prior){assert.deepEqual({...prior},expected(record));assert.equal(inserted,false);}
   else assert.equal(inserted,true);
   return inserted;
  }catch(e){
   if(!prior||e.message!=='Duplicate restoration is refused')throw e;
   assert.notDeepEqual({...prior},expected(record));
   return false;
  }
 }
 try{
  await reopen();assert.equal(journal.remember(unrelated),true);
  assert.deepEqual(state(),trace[0].state);
  for(const step of trace.slice(1)){assert.equal(await apply(step.action),true);await reopen();assert.deepEqual(state(),step.state);}
  const before=state(),enabled=await apply(action);await reopen();
  return {before,enabled,state:state()};
 }finally{journal?.close();}
}
function projection(root){
 let count=0;
 return {id:'recovery-receipt-binding-sqlite',definitionSha256,maxTransitions:64,async observe({revisionSha256:revision,trace,action}){assert.equal(revision,revisionSha256);return observe(join(root,'witness-'+count++),trace,action);}};
}
test('finite receipt binding model matches actual SQLite journal across repeated conflicts, tenant changes and reopen',async t=>{
 const root=await mkdtemp(join(tmpdir(),'testlab-recovery-receipt-formal-'));t.after(()=>rm(root,{recursive:true,force:true}));
 const witness=projection(root);
 const actual=await checkFormalTransitionWitnesses(normalizeFormalModel(model()),witness);
 assert.equal(actual.checked?.status,'FIXED_POINT',JSON.stringify(actual));assert.equal(actual.implementation.transitionsChecked,16);
 for(const mutation of mutations){
  assert.equal(checkReachability(normalizeFormalModel(model(mutation))).status,'COUNTEREXAMPLE');
  assert.equal((await checkFormalTransitionWitnesses(normalizeFormalModel(model(mutation)),witness)).reason,'IMPLEMENTATION_TRANSITION_MISMATCH');
 }
});
for(const config of [
 {kind:'z3',library:process.env.TESTLAB_Z3_LIBRARY,librarySha256:process.env.TESTLAB_Z3_SHA256,version:process.env.TESTLAB_Z3_VERSION},
 {kind:'tlc',library:process.env.TESTLAB_TLC_LIBRARY,java:process.env.TESTLAB_TLC_JAVA,librarySha256:TLC_SHA256,version:'1.7.4'},
]){
 test(config.kind+' checks concrete receipt-binding invariants and refutes three faults',{skip:!config.library},async t=>{
  const root=await mkdtemp(join(tmpdir(),'testlab-receipt-solver-'));t.after(()=>rm(root,{recursive:true,force:true}));
  const result=await createRegisteredFormalVerifier(config,projection(root)).evaluate(model());
  assert.equal(result.status,'PROVEN_WITHIN_STATED_ASSUMPTIONS',JSON.stringify(result));assert.equal(result.implementation.transitionsChecked,16);
  for(const mutation of mutations){
   const fault=await createRegisteredFormalVerifier(config).evaluate(model(mutation));
   assert.equal(fault.status,'DISPROVEN_WITH_COUNTEREXAMPLE',JSON.stringify(fault));
  }
 });
}
test('real Z3 receipt witness uses independent signed replay and invalidates change',{skip:!process.env.TESTLAB_Z3_LIBRARY},async t=>{
 const root=await mkdtemp(join(tmpdir(),'testlab-receipt-signed-'));t.after(()=>rm(root,{recursive:true,force:true}));
 const w=join(root,'w'),r=join(root,'r');await mkdir(w,{mode:0o700});await mkdir(r,{mode:0o700});
 const config={kind:'z3',library:process.env.TESTLAB_Z3_LIBRARY,librarySha256:process.env.TESTLAB_Z3_SHA256,version:process.env.TESTLAB_Z3_VERSION};
 const scope={runId:'receipt-link-fixture',tenantId:tenant,solverSha256:config.librarySha256};
 const source={kind:'hcie',tenantId:tenant,recordId:'receipt-implementation-fixture',revisionSha256};
 const a=generateKeyPairSync('ed25519'),b=generateKeyPairSync('ed25519');
 const worker=createFormalEvidenceWorker({database:join(root,'worker.sqlite'),verifier:createRegisteredFormalVerifier(config,projection(w)),privateKey:a.privateKey});
 const reviewer=createFormalEvidenceReviewer({database:join(root,'reviewer.sqlite'),verifier:createRegisteredFormalVerifier(config,projection(r)),workerPublicKey:a.publicKey,privateKey:b.privateKey});
 const links=openSourceLinkedModels(join(root,'links.sqlite'));
 try{
  const observation=await worker.produce({model:model(),scope});
  assert.equal(observation.report.implementation.transitionsChecked,16);
  const bundle=await reviewer.review({model:model(),scope,observation});
  const trust={scope,bundle,workerPublicKey:a.publicKey,reviewerPublicKey:b.publicKey};links.link(model(),source);
  const result=links.assessVerified(model(),source,trust);
  assert.equal(result.evidenceCurrent,true);assert.equal(result.evidenceReview,'INDEPENDENTLY_REPRODUCED');assert.equal(result.sourceProved,false);
  assert.equal(links.assessVerified(model(),{...source,revisionSha256:digest('changed-receipt-source')},trust).status,'INVALIDATED');
 }finally{links.close();worker.close();reviewer.close();}
});
