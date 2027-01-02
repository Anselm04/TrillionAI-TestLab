import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {mkdir,mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {test} from 'node:test';
import {ApiResources} from '../src/api-resources.js';
import {formalDigest,normalizeFormalModel} from '../src/formal-model.js';
import {checkFormalTransitionWitnesses} from '../src/formal-transition-witnesses.js';
import {createRegisteredFormalVerifier} from '../src/registered-formal-verifier.js';
import {createFormalEvidenceWorker,createFormalEvidenceReviewer} from '../src/formal-evidence.js';
import {openSourceLinkedModels} from '../src/source-linked-formal-model.js';
import {prepareFormalComposition,verifyCompositionAssumptions,assessFormalComposition} from '../src/formal-proof-composition.js';
import {TLC_SHA256} from '../src/tlc-formal-verification.js';

const hash=value=>createHash('sha256').update(value).digest('hex');
const paths=['api-resources.js','api-access.js','execution-credits.js','account-deletion-requests.js'];
const files=paths.map(path=>({path,source:readFileSync(new URL('../src/'+path,import.meta.url),'utf8')}));
const inventory=files.map(({path,source})=>({path,sourceSha256:hash(source)}));
const revisionSha256=formalDigest(inventory);
const snapshot={revisionSha256,inventory,scripts:{files}};
const source={kind:'hcie',tenantId:'composition-tenant',recordId:'actual-api-mode-pins',revisionSha256};
const projectId='composition-project';
const projectionDigest=name=>hash(JSON.stringify([name,
 hash(readFileSync(new URL(import.meta.url))),hash(readFileSync(new URL('../src/formal-proof-composition.js',import.meta.url)))]));
const not=v=>['not',v],and=(a,b)=>['and',a,b];
const guarantee=(pinned,fallback)=>['equals',fallback,not(pinned)];
function localModel(name){
 return {version:1,id:'mode-'+name,revisionSha256,requirements:['FV-04','FV-06'],steps:3,
  variables:['pinned','fallback'],initial:and(not('pinned'),'fallback'),
  invariant:guarantee('pinned','fallback'),
  actions:[{id:'pin',when:not('pinned'),set:{pinned:true,fallback:false}},
   {id:'allowFallback',when:'fallback',set:{}},{id:'reopen',when:true,set:{}}]};
}
function targetModel(mutation){
 const grantInvariant=guarantee('grantPinned','grantFallback'),sessionInvariant=guarantee('sessionPinned','sessionFallback');
 return {version:1,id:'composed-api-mode-pins',revisionSha256,requirements:['FV-04','FV-06'],steps:4,
  variables:['grantPinned','grantFallback','sessionPinned','sessionFallback'],
  initial:and(and(not('grantPinned'),mutation==='badInitial'?not('grantFallback'):'grantFallback'),
   and(not('sessionPinned'),'sessionFallback')),
  invariant:mutation==='overclaim'?and(and(grantInvariant,sessionInvariant),'grantPinned'):and(grantInvariant,sessionInvariant),
  actions:[
   {id:'pinGrant',when:not('grantPinned'),set:{grantPinned:true,grantFallback:mutation==='badTransition'}},
   {id:'pinSession',when:not('sessionPinned'),set:{sessionPinned:true,sessionFallback:false}},
   {id:'grantFallback',when:'grantFallback',set:{}},
   {id:'sessionFallback',when:'sessionFallback',set:{}},
   {id:'reopen',when:true,set:{}},
  ]};
}
const components=[
 {componentId:'grant-pin',model:localModel('grant'),mapping:{pinned:'grantPinned',fallback:'grantFallback'},
  projectionSha256:projectionDigest('grant'),roots:['api-resources.js']},
 {componentId:'session-pin',model:localModel('session'),mapping:{pinned:'sessionPinned',fallback:'sessionFallback'},
  projectionSha256:projectionDigest('session'),roots:['api-resources.js']},
];
const input={target:targetModel(),components,source,projectId,snapshot};
const plan=prepareFormalComposition(input);

async function witness(path,kind,trace,action){
 let resources=new ApiResources(path);
 function reopen(){resources.close();resources=new ApiResources(path);}
 function rawState(){
  const db=new DatabaseSync(path,{readOnly:true});
  try{
   const grantPinned=Boolean(db.prepare('SELECT 1 FROM api_grant_revision WHERE id=1').get());
   const sessionPinned=Boolean(db.prepare('SELECT 1 FROM api_session_mode WHERE id=1').get());
   let grantFallback=true,sessionFallback=true;
   try{resources.assertGrantSource(false);}catch(e){assert.match(e.message,/Managed Identity grants required/);grantFallback=false;}
   try{resources.configureSessionRevocation(false);}catch(e){assert.match(e.message,/session revocation required/i);sessionFallback=false;}
   return {grantPinned,grantFallback,sessionPinned,sessionFallback};
  }finally{db.close();}
 }
 function state(){
  const actual=rawState();
  if(kind==='grant')return {pinned:actual.grantPinned,fallback:actual.grantFallback};
  if(kind==='session')return {pinned:actual.sessionPinned,fallback:actual.sessionFallback};
  return actual;
 }
 function apply(id){
  if(kind!=='whole'&&id==='pin')id=kind==='grant'?'pinGrant':'pinSession';
  if(kind!=='whole'&&id==='allowFallback')id=kind==='grant'?'grantFallback':'sessionFallback';
  const before=rawState();
  switch(id){
   case 'pinGrant':resources.pinGrantRevision(1,'a'.repeat(64));return !before.grantPinned;
   case 'pinSession':resources.configureSessionRevocation(true);return !before.sessionPinned;
   case 'grantFallback':
    if(!before.grantFallback){assert.throws(()=>resources.assertGrantSource(false),/Managed Identity grants required/);return false;}
    resources.assertGrantSource(false);return true;
   case 'sessionFallback':
    if(!before.sessionFallback){assert.throws(()=>resources.configureSessionRevocation(false),/session revocation required/i);return false;}
    resources.configureSessionRevocation(false);return true;
   case 'reopen':reopen();return true;
   default:throw Error('Unknown mode pin transition');
  }
 }
 try{
  assert.deepEqual(state(),trace[0].state);
  for(const step of trace.slice(1)){
   assert.equal(apply(step.action),true,step.action);reopen();assert.deepEqual(state(),step.state);
  }
  const before=state(),enabled=apply(action);reopen();
  return {before,enabled,state:state()};
 }finally{resources.close();}
}
function projection(root,kind){
 let count=0;
 return {id:'mode-pin-'+kind,definitionSha256:projectionDigest(kind),maxTransitions:64,
  observe({revisionSha256:revision,trace,action}){
   assert.equal(revision,revisionSha256);
   return witness(join(root,'witness-'+count+++'.sqlite'),kind,trace,action);
  }};
}

test('composition discharges initial, transition and entailment obligations against actual SQLite interleavings',async t=>{
 const root=await mkdtemp(join(tmpdir(),'testlab-composition-'));
 t.after(()=>rm(root,{recursive:true,force:true}));
 const checked=verifyCompositionAssumptions(input);
 assert.equal(checked.status,'DECLARED_ASSUMPTIONS_DISCHARGED');
 assert.equal(checked.statesChecked,16);
 assert.equal(checked.initialStates,1);assert.equal(checked.guaranteeStates,4);
 assert.equal(checked.componentTransitions,checked.enabledTransitions*2);
 for(const [kind,declared,count] of [['grant',localModel('grant'),6],['session',localModel('session'),6],['whole',targetModel(),20]]){
  const folder=join(root,kind);await mkdir(folder);
  const result=await checkFormalTransitionWitnesses(normalizeFormalModel(declared),projection(folder,kind));
  assert.equal(result.checked?.status,'FIXED_POINT',JSON.stringify(result));
  assert.equal(result.implementation.transitionsChecked,count);
 }
 for(const [mutation,reason] of [['badInitial','INITIAL_PROJECTION'],['badTransition','TRANSITION_PROJECTION'],['overclaim','GOAL_NOT_ENTAILED']]){
  assert.equal(verifyCompositionAssumptions({...input,target:targetModel(mutation)}).reason,reason);
 }
 assert.equal(plan.components.length,2);assert.equal(plan.analysisSha256.length,64);
 assert.equal(plan.dependencyStatus,'PARTIAL','External runtime imports are not silently called complete');
});

for(const config of [
 {kind:'z3',library:process.env.TESTLAB_Z3_LIBRARY,librarySha256:process.env.TESTLAB_Z3_SHA256,version:process.env.TESTLAB_Z3_VERSION},
 {kind:'tlc',library:process.env.TESTLAB_TLC_LIBRARY,java:process.env.TESTLAB_TLC_JAVA,librarySha256:TLC_SHA256,version:'1.7.4'},
]){
 test(`${config.kind} independently signs component witnesses, composes exact source scope and rejects false goals and stale evidence`,{skip:!config.library},async t=>{
  const root=await mkdtemp(join(tmpdir(),'testlab-composition-solver-'));
  t.after(()=>rm(root,{recursive:true,force:true}));
  const links=openSourceLinkedModels(join(root,'links.sqlite'));
  const integratedInput={...input,integration:{componentId:'joint-api-mode',projectionSha256:projectionDigest('whole'),roots:['api-resources.js','execution-credits.js']}};
  const integratedPlan=prepareFormalComposition(integratedInput);
  async function enroll(index,{modelOnly=false,integrated=false}={}){
   const c=index===2?{componentId:integratedInput.integration.componentId,model:input.target}:components[index],kind=index===2?'whole':index?'session':'grant',folder=join(root,kind+(modelOnly?'-model-only':'')+(integrated?'-integrated':''));
   await mkdir(folder);const workerRoot=join(folder,'worker'),reviewerRoot=join(folder,'reviewer');
   await Promise.all([mkdir(workerRoot),mkdir(reviewerRoot)]);
   const keys=generateKeyPairSync('ed25519'),reviewKeys=generateKeyPairSync('ed25519');
   const scope={runId:kind+(modelOnly?'-model-only':'-fixture')+(integrated?'-integrated':''),tenantId:source.tenantId,solverSha256:config.librarySha256,
    assurance:{projectId,componentId:c.componentId,cycleSha256:integrated?integratedPlan.cycleSha256:plan.cycleSha256}};
   const worker=createFormalEvidenceWorker({database:join(folder,'worker.sqlite'),
    verifier:createRegisteredFormalVerifier(config,modelOnly?undefined:projection(workerRoot,kind)),privateKey:keys.privateKey});
   const reviewer=createFormalEvidenceReviewer({database:join(folder,'reviewer.sqlite'),
    verifier:createRegisteredFormalVerifier(config,modelOnly?undefined:projection(reviewerRoot,kind)),
    workerPublicKey:keys.publicKey,privateKey:reviewKeys.privateKey});
   try{
    const observation=await worker.produce({model:c.model,scope});
    const bundle=await reviewer.review({model:c.model,scope,observation});
    assert.equal(bundle.review.body.decision,'INDEPENDENTLY_REPRODUCED');
    return {componentId:c.componentId,scope,bundle,workerPublicKey:keys.publicKey,reviewerPublicKey:reviewKeys.publicKey};
   }finally{worker.close();reviewer.close();}
  }
  try{
   for(const c of components)links.link(c.model,source);
   const enrollments=await Promise.all([enroll(0),enroll(1)]);
   const options={links,cycleSha256:plan.cycleSha256,enrollments};
   const composed=assessFormalComposition(input,options);
   assert.equal(composed.status,'COMPOSED_DECLARED_MODEL_INVARIANT',JSON.stringify(composed));
   assert.equal(composed.sourceProved,false);assert.equal(composed.cacheReuseAuthorized,false);
   assert.equal(composed.implementationLinked,'COMPONENT_WITNESSES_ONLY');
   assert.equal(composed.dependencyStatus,'PARTIAL');
   assert.equal(composed.components.length,2);
   assert.equal(composed.components[0].manifestSha256,plan.components[0].manifestSha256);
   assert.deepEqual(assessFormalComposition(input,options),composed);
   const malformed=[{...enrollments[0],bundle:structuredClone(enrollments[0].bundle)},enrollments[1]];
   malformed[0].bundle.review.signature='x'.repeat(88);
   assert.equal(assessFormalComposition(input,{...options,enrollments:malformed}).reason,'COMPONENT_FIXED_POINT_EVIDENCE_REQUIRED');
   const wrongScope=[{...enrollments[0],scope:{...enrollments[0].scope,assurance:{...enrollments[0].scope.assurance,projectId:'other-project'}}},enrollments[1]];
   assert.equal(assessFormalComposition(input,{...options,enrollments:wrongScope}).reason,'COMPONENT_SCOPE_MISMATCH');
   assert.equal(assessFormalComposition(input,{...options,enrollments:[await enroll(0,{modelOnly:true}),enrollments[1]]}).reason,'COMPONENT_IMPLEMENTATION_WITNESSES_REQUIRED');
   assert.equal(assessFormalComposition({...input,target:targetModel('overclaim')},options).reason,'COMPOSITION_CYCLE_MISMATCH');
   // The target cycle is distinct and must have its own exact signed
   // implementation observation, not a relabelled component receipt.
   assert.notEqual(integratedPlan.cycleSha256,plan.cycleSha256);
   assert.throws(()=>prepareFormalComposition({...integratedInput,integration:{...integratedInput.integration,roots:['execution-credits.js']}}),/Invalid integration/);
   const joinedEnrollments=await Promise.all([enroll(0,{integrated:true}),enroll(1,{integrated:true})]);
   const joinedOptions={links,cycleSha256:integratedPlan.cycleSha256,enrollments:joinedEnrollments};
   assert.equal(assessFormalComposition(integratedInput,joinedOptions).reason,'INTEGRATION_SCOPE_MISMATCH');
   const targetEnrollment=await enroll(2,{integrated:true}),targetOptions={...joinedOptions,targetEnrollment};
   assert.equal(assessFormalComposition(integratedInput,targetOptions).reason,'INTEGRATION_SOURCE_LINK_NOT_CURRENT');
   links.link(input.target,source);
   assert.equal(assessFormalComposition(integratedInput,{...joinedOptions,targetEnrollment:await enroll(2,{integrated:true,modelOnly:true})}).reason,'INTEGRATION_IMPLEMENTATION_WITNESSES_REQUIRED');
   const joined=assessFormalComposition(integratedInput,targetOptions);
   assert.equal(joined.status,'COMPOSED_DECLARED_MODEL_INVARIANT',JSON.stringify(joined));
   assert.equal(joined.implementationLinked,'COMPONENT_AND_INTEGRATION_WITNESSES');assert.equal(joined.integration.transitionsChecked,20);
   assert.equal(joined.integration.manifestSha256,integratedPlan.integration.manifestSha256);
   assert.equal(joined.sourceProved,false);assert.equal(joined.cacheReuseAuthorized,false);assert.equal(joined.productionReady,false);
   assert.equal(assessFormalComposition(integratedInput,{...joinedOptions,targetEnrollment:{...targetEnrollment,scope:{...targetEnrollment.scope,runId:joinedEnrollments[0].scope.runId}}}).reason,'INTEGRATION_SCOPE_MISMATCH');
   const whole=join(root,'whole');await mkdir(whole);
   const direct=await createRegisteredFormalVerifier(config,projection(whole,'whole')).evaluate(targetModel());
   assert.equal(direct.status,'PROVEN_WITHIN_STATED_ASSUMPTIONS',JSON.stringify(direct));
   assert.equal(direct.implementation.transitionsChecked,20);
   for(const mutation of ['badInitial','badTransition','overclaim']){
    const faulty=await createRegisteredFormalVerifier(config).evaluate(targetModel(mutation));
    assert.equal(faulty.status,'DISPROVEN_WITH_COUNTEREXAMPLE',mutation+': '+JSON.stringify(faulty));
   }
   links.link(targetModel('overclaim'),source);
   assert.equal(assessFormalComposition(integratedInput,targetOptions).reason,'INTEGRATION_SOURCE_LINK_NOT_CURRENT');
   assert.equal(assessFormalComposition(input,options).status,'COMPOSED_DECLARED_MODEL_INVARIANT');
   const changed=files.map(file=>file.path==='api-resources.js'?{...file,source:file.source+'\n// altered source snapshot'}:file);
   const changedInventory=changed.map(({path,source})=>({path,sourceSha256:hash(source)}));
   const after={revisionSha256:formalDigest(changedInventory),inventory:changedInventory,scripts:{files:changed}};
   assert.equal(links.invalidateDependencyRevision({source,before:snapshot,after}).status,'OLD_REVISION_INVALIDATED');
   assert.equal(assessFormalComposition(input,options).reason,'COMPONENT_SOURCE_LINK_NOT_CURRENT');
   assert.equal(assessFormalComposition(integratedInput,targetOptions).reason,'COMPONENT_SOURCE_LINK_NOT_CURRENT');
  }finally{links.close();}
 });
}
