import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign,randomUUID} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {mkdir,mkdtemp,rm} from 'node:fs/promises';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {semanticReviewModel,semanticReviewMutations} from '../src/formal-semantic-governance.js';
import {checkReachability,normalizeFormalModel} from '../src/formal-model.js';
import {checkFormalTransitionWitnesses} from '../src/formal-transition-witnesses.js';
import {createRegisteredFormalVerifier} from '../src/registered-formal-verifier.js';
import {adapterGovernancePayload,openLanguageAdapterGovernance} from '../src/language-adapter-governance.js';
import {prepareGovernedSemanticFixture,createGovernedSemanticFixtureProfile,signGovernedSemanticFixtureReplay} from '../src/governed-semantic-fixture-profile.js';
import {DurableExecution} from '../src/durable-execution.js';
import {TLC_SHA256} from '../src/tlc-formal-verification.js';
const digest=x=>createHash('sha256').update(x).digest('hex');
const sources=['language-adapter-governance.js','governed-semantic-fixture-profile.js','fixed-semantic-fixtures.js','wasm-closed-control-flow.js','protected-config.js','durable-execution.js'];
const revisionSha256=digest(JSON.stringify(sources.map(path=>[path,digest(readFileSync(new URL('../src/'+path,import.meta.url)))])));
const definitionSha256=digest(JSON.stringify([digest(readFileSync(new URL(import.meta.url))),digest(readFileSync(new URL('../src/formal-semantic-governance.js',import.meta.url)))]));
const operator=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519'),scope={tenantId:'review-tenant',projectId:'fixture-project'};
const signed=body=>({body,operatorSignature:sign(null,adapterGovernancePayload(body),operator.privateKey).toString('base64'),reviewerSignature:sign(null,adapterGovernancePayload(body),reviewer.privateKey).toString('base64')});
const model=mutation=>semanticReviewModel(revisionSha256,mutation);
async function enrollment(){return prepareGovernedSemanticFixture({languageId:'webassembly',revisionSha256,generation:1,scope,reviewerPublicKey:reviewer.publicKey});}
async function observeTransition(root,trace,action,e){
 await mkdir(root,{mode:0o700});const workspaceRoot=join(root,'submitted');await mkdir(workspaceRoot,{mode:0o700});
 const options={path:join(root,'governance.sqlite'),workspaceRoot,operatorPublicKey:operator.publicKey,reviewerPublicKey:reviewer.publicKey};
 let db,journal,profile,runId=null,reviewMode='good',untrustedReceipt=false;
 const path=join(root,'execution.sqlite');
 async function review(request,signal){
  const context=reviewMode==='cross'?{...request.context,runId:randomUUID()}:request.context;
  const receipt=await signGovernedSemanticFixtureReplay({...request,context,reviewerPrivateKey:reviewer.privateKey,signal});
  if(reviewMode==='forged')receipt.signature='A'.repeat(86)+'==';
  return receipt;
 }
 async function open(){
  db=await openLanguageAdapterGovernance(options);
  profile=createGovernedSemanticFixtureProfile({enrollment:e,governance:db,reviewerPublicKey:reviewer.publicKey,review});
  journal=new DurableExecution(path,{profiles:[profile],scope});
 }
 async function reopen(){journal.close();db.close();await open();}
 async function state(){
  const governance=db.assess(e.manifest),job=runId?journal.get(runId):null;
  const current=job?.state==='VERIFIED'?await journal.verifyStoredObservation({runId,observation:job.result.observation}):false;
  assert.equal(governance.executionAuthorized,false);assert.equal(job?.deploymentAuthorized??false,false);
  return {revoked:governance.status==='REVOKED',queued:job?.state==='QUEUED',verified:job?.state==='VERIFIED',
   blocked:job?.state==='BLOCKED',current,badAccepted:untrustedReceipt&&job?.state==='VERIFIED'};
 }
 async function apply(id){
  switch(id){
   case 'queue':
    if(runId)return false;
    runId=journal.submit({profileId:profile.id,revisionSha256}).runId;return true;
   case 'goodReview':
   case 'forgedReview':
   case 'crossRunReview':
    reviewMode=id==='goodReview'?'good':id==='forgedReview'?'forged':'cross';
    if(!runId||journal.get(runId).state!=='QUEUED')return false;
    untrustedReceipt=reviewMode!=='good';
    await journal.runNext({expectedRunId:runId,checkCapacity:()=>true});return true;
   case 'revoke':db.apply(signed({...e.manifest,generation:2,state:'REVOKED'}));return true;
   case 'reopen':await reopen();return true;
   default:throw Error('Unknown native review operation');
  }
 }
 await open();db.apply(signed(e.manifest));
 try{
  assert.deepEqual(await state(),trace[0].state);
  for(const step of trace.slice(1)){assert.equal(await apply(step.action),true);await reopen();assert.deepEqual(await state(),step.state);}
  const before=await state(),enabled=await apply(action);await reopen();return {before,enabled,state:await state()};
 }finally{journal.close();db.close();}
}
function projection(root,e){let count=0;return {id:'semantic-review-durable-sqlite',definitionSha256,maxTransitions:64,async observe({trace,action,revisionSha256:revision}){
 assert.equal(revision,revisionSha256);return observeTransition(join(root,'witness-'+count++),trace,action,e);
}};}
test('native reviewed durable fixture projection refuses forged and cross-run signatures and retires revoked evidence',async t=>{
 const root=await mkdtemp(join(tmpdir(),'testlab-semantic-review-model-'));t.after(()=>rm(root,{recursive:true,force:true}));
 const p=projection(root,await enrollment()),normalized=normalizeFormalModel(model()),actual=await checkFormalTransitionWitnesses(normalized,p);
 assert.equal(actual.checked?.status,'FIXED_POINT',JSON.stringify(actual));assert.equal(actual.implementation.transitionsChecked,48);
 for(const mutation of semanticReviewMutations){
  const faulty=normalizeFormalModel(model(mutation));assert.equal(checkReachability(faulty).status,'COUNTEREXAMPLE');
  assert.equal((await checkFormalTransitionWitnesses(faulty,p)).reason,'IMPLEMENTATION_TRANSITION_MISMATCH');
 }
});
for(const config of [
 {kind:'z3',library:process.env.TESTLAB_Z3_LIBRARY,librarySha256:process.env.TESTLAB_Z3_SHA256,version:process.env.TESTLAB_Z3_VERSION},
 {kind:'tlc',library:process.env.TESTLAB_TLC_LIBRARY,java:process.env.TESTLAB_TLC_JAVA,librarySha256:TLC_SHA256,version:'1.7.4'},
])test(config.kind+' agrees with actual signed native review journal and refutes three faulty policies',{skip:!config.library},async t=>{
 const root=await mkdtemp(join(tmpdir(),'testlab-semantic-review-solver-'));t.after(()=>rm(root,{recursive:true,force:true}));
 const actual=await createRegisteredFormalVerifier(config,projection(root,await enrollment())).evaluate(model());
 assert.equal(actual.status,'PROVEN_WITHIN_STATED_ASSUMPTIONS',JSON.stringify(actual));assert.equal(actual.implementation.transitionsChecked,48);
 for(const mutation of semanticReviewMutations)assert.equal((await createRegisteredFormalVerifier(config).evaluate(model(mutation))).status,'DISPROVEN_WITH_COUNTEREXAMPLE');
});
