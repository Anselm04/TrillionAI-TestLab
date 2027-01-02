import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {mkdir,mkdtemp,rm} from 'node:fs/promises';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {semanticGovernanceModel,semanticGovernanceMutations} from '../src/formal-semantic-governance.js';
import {checkReachability,normalizeFormalModel} from '../src/formal-model.js';
import {checkFormalTransitionWitnesses} from '../src/formal-transition-witnesses.js';
import {createRegisteredFormalVerifier} from '../src/registered-formal-verifier.js';
import {createFormalEvidenceWorker,createFormalEvidenceReviewer} from '../src/formal-evidence.js';
import {openSourceLinkedModels} from '../src/source-linked-formal-model.js';
import {adapterGovernancePayload,openLanguageAdapterGovernance} from '../src/language-adapter-governance.js';
import {prepareGovernedSemanticFixture} from '../src/governed-semantic-fixture-profile.js';
import {TLC_SHA256} from '../src/tlc-formal-verification.js';

const hash=x=>createHash('sha256').update(x).digest('hex');
const files=['language-adapter-governance.js','governed-semantic-fixture-profile.js','fixed-semantic-fixtures.js','protected-config.js','durable-execution.js','web-closed-semantic-bindings.js'];
const revisionSha256=hash(JSON.stringify(files.map(path=>[path,hash(readFileSync(new URL('../src/'+path,import.meta.url)))])));
const definitionSha256=hash(JSON.stringify([hash(readFileSync(new URL(import.meta.url))),hash(readFileSync(new URL('../src/formal-semantic-governance.js',import.meta.url)))]));
const operator=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519');
const signed=body=>({body,operatorSignature:sign(null,adapterGovernancePayload(body),operator.privateKey).toString('base64'),reviewerSignature:sign(null,adapterGovernancePayload(body),reviewer.privateKey).toString('base64')});
const scope={tenantId:'governance-tenant',projectId:'fixture-project'};
async function manifests(){
 const base={languageId:'html',revisionSha256,reviewerPublicKey:reviewer.publicKey};
 const a=(await prepareGovernedSemanticFixture({...base,generation:1,scope})).manifest;
 const b=(await prepareGovernedSemanticFixture({...base,generation:3,scope:{...scope,projectId:'replacement-project'}})).manifest;
 return {a,b,revocation:{...a,generation:2,state:'REVOKED'},resurrection:{...a,generation:3}};
}
async function observeTransition(root,trace,action,m){
 await mkdir(root,{mode:0o700});
 const workspaceRoot=join(root,'submitted');await mkdir(workspaceRoot,{mode:0o700});
 const options={path:join(root,'governance.sqlite'),workspaceRoot,operatorPublicKey:operator.publicKey,reviewerPublicKey:reviewer.publicKey};
 let db=await openLanguageAdapterGovernance(options);
 const reopen=async()=>{db.close();db=await openLanguageAdapterGovernance(options);};
 const snapshot=()=>{
  const a=db.assess(m.a),b=db.assess(m.b);
  assert.equal(a.executionAuthorized,false);assert.equal(b.executionAuthorized,false);
  const generation=a.generation??0;
  assert.equal(b.generation??0,generation);
  assert.ok([0,1,2,3].includes(generation));
  return {enrolled:generation>=1,revoked:generation>=2,replacement:generation===3,
   oldMatched:a.status==='MATCHED_ACTIVE_MANIFEST',replacementMatched:b.status==='MATCHED_ACTIVE_MANIFEST'};
 };
 const applyEnvelope=envelope=>{try{const r=db.apply(envelope);assert.equal(r.executionAuthorized,false);return true;}catch(error){
  assert.match(error.message,/signature invalid|generation|conflicting|revoked artifact/i);return false;
 }};
 const apply=async id=>{
  switch(id){
   case 'enroll':return applyEnvelope(signed(m.a));
   case 'revoke':return applyEnvelope(signed(m.revocation));
   case 'replace':return applyEnvelope(signed(m.b));
   case 'resurrect':return applyEnvelope(signed(m.resurrection));
   case 'untrusted':{const proof=signed(m.a);return applyEnvelope({...proof,reviewerSignature:proof.operatorSignature});}
   case 'conflict':{
    const s=snapshot();if(!s.enrolled)return false; // no conflict can be presented without an existing generation
    const conflict=s.replacement?{...m.a,generation:3}:s.revoked?{...m.b,generation:2,state:'REVOKED'}:{...m.b,generation:1};
    return applyEnvelope(signed(conflict));
   }
   case 'reopen':await reopen();return true;
   default:throw Error('Unexpected semantic governance operation');
  }
 };
 try{
  assert.deepEqual(snapshot(),trace[0].state);
  for(const step of trace.slice(1)){assert.equal(await apply(step.action),true);await reopen();assert.deepEqual(snapshot(),step.state);}
  const before=snapshot(),enabled=await apply(action);await reopen();return {before,enabled,state:snapshot()};
 }finally{db.close();}
}
function projection(root,m){
 let count=0;
 return {id:'semantic-governance-sqlite',definitionSha256,maxTransitions:64,async observe({revisionSha256:revision,trace,action}){
  assert.equal(revision,revisionSha256);return observeTransition(join(root,'witness-'+count++),trace,action,m);
 }};
}
const model=mutation=>semanticGovernanceModel(revisionSha256,mutation);
test('finite signed semantic adapter enrollment, revocation and replacement model matches protected SQLite transitions',async t=>{
 const root=await mkdtemp(join(tmpdir(),'testlab-semantic-governance-'));t.after(()=>rm(root,{recursive:true,force:true}));
 const m=await manifests(),w=projection(root,m),normalized=normalizeFormalModel(model());
 const actual=await checkFormalTransitionWitnesses(normalized,w);
 assert.equal(actual.checked?.status,'FIXED_POINT',JSON.stringify(actual));
 assert.equal(actual.implementation.transitionsChecked,28);
 for(const mutation of semanticGovernanceMutations){
  const faulty=normalizeFormalModel(model(mutation));assert.equal(checkReachability(faulty).status,'COUNTEREXAMPLE');
  assert.equal((await checkFormalTransitionWitnesses(faulty,w)).reason,'IMPLEMENTATION_TRANSITION_MISMATCH');
 }
});
for(const config of [
 {kind:'z3',library:process.env.TESTLAB_Z3_LIBRARY,librarySha256:process.env.TESTLAB_Z3_SHA256,version:process.env.TESTLAB_Z3_VERSION},
 {kind:'tlc',library:process.env.TESTLAB_TLC_LIBRARY,java:process.env.TESTLAB_TLC_JAVA,librarySha256:TLC_SHA256,version:'1.7.4'},
])test(config.kind+' checks semantic governance model with actual projected SQLite witnesses and three counterexamples',{skip:!config.library},async t=>{
 const root=await mkdtemp(join(tmpdir(),'testlab-semantic-governance-solver-'));t.after(()=>rm(root,{recursive:true,force:true}));
 const actual=await createRegisteredFormalVerifier(config,projection(root,await manifests())).evaluate(model());
 assert.equal(actual.status,'PROVEN_WITHIN_STATED_ASSUMPTIONS',JSON.stringify(actual));assert.equal(actual.implementation.transitionsChecked,28);
 for(const mutation of semanticGovernanceMutations)assert.equal((await createRegisteredFormalVerifier(config).evaluate(model(mutation))).status,'DISPROVEN_WITH_COUNTEREXAMPLE');
});
test('actual formal signed worker/reviewer evidence binds scoped native adapter governance transitions to source and invalidates changed revision',{skip:!process.env.TESTLAB_Z3_LIBRARY},async t=>{
 const root=await mkdtemp(join(tmpdir(),'testlab-semantic-governance-linked-'));t.after(()=>rm(root,{recursive:true,force:true}));
 const workerRoot=join(root,'worker'),reviewerRoot=join(root,'reviewer');await Promise.all([mkdir(workerRoot),mkdir(reviewerRoot)]);
 const config={kind:'z3',library:process.env.TESTLAB_Z3_LIBRARY,librarySha256:process.env.TESTLAB_Z3_SHA256,version:process.env.TESTLAB_Z3_VERSION};
 const formalScope={runId:'semantic-adapter-governance',tenantId:scope.tenantId,solverSha256:config.librarySha256};
 const source={kind:'hcie',tenantId:scope.tenantId,recordId:'semantic-governance-fixture',revisionSha256};
 const a=generateKeyPairSync('ed25519'),b=generateKeyPairSync('ed25519'),m=await manifests();
 const worker=createFormalEvidenceWorker({database:join(root,'worker.sqlite'),verifier:createRegisteredFormalVerifier(config,projection(workerRoot,m)),privateKey:a.privateKey});
 const reviewerWorker=createFormalEvidenceReviewer({database:join(root,'reviewer.sqlite'),verifier:createRegisteredFormalVerifier(config,projection(reviewerRoot,m)),workerPublicKey:a.publicKey,privateKey:b.privateKey});
 const links=openSourceLinkedModels(join(root,'links.sqlite'));
 try{
  const observation=await worker.produce({model:model(),scope:formalScope});const bundle=await reviewerWorker.review({model:model(),scope:formalScope,observation});
  assert.equal(observation.report.implementation.transitionsChecked,28);
  const trust={scope:formalScope,bundle,workerPublicKey:a.publicKey,reviewerPublicKey:b.publicKey};
  links.link(model(),source);const result=links.assessVerified(model(),source,trust);
  assert.equal(result.evidenceCurrent,true);assert.equal(result.evidenceReview,'INDEPENDENTLY_REPRODUCED');assert.equal(result.sourceProved,false);
  assert.equal(links.assessVerified(model(),{...source,revisionSha256:hash('changed')},trust).status,'INVALIDATED');
 }finally{links.close();worker.close();reviewerWorker.close();}
});
