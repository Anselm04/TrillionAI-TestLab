import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {DurableExecution} from '../src/durable-execution.js';
import {createTraceabilityPlan} from '../src/requirement-traceability.js';
import {coordinateJournalTests} from '../src/journal-coordinator.js';
const revisionSha256='a'.repeat(64),definitionSha256='b'.repeat(64),environmentId='ubuntu';
const plan=createTraceabilityPlan({revisionSha256,requirements:[{id:'r1',title:'Fixture'}],tests:[{id:'t1',definitionSha256,environmentId,requirementIds:['r1']}]});
const binding={testId:'t1',profileId:'fixture',definitionSha256,environmentId};
function setup(t,override={}){
 const dir=mkdtempSync(join(tmpdir(),'testlab-coordinator-'));
 const journal=new DurableExecution(join(dir,'runs.sqlite'),{profiles:[{id:'fixture',definitionSha256,execute:async c=>({...c,testId:'t1',environmentId,status:'PASSED',evidenceId:c.runId}),verify:async()=>true,...override}]});
 t.after(()=>{journal.close();rmSync(dir,{recursive:true,force:true});});
 return journal;
}
const args=journal=>({plan,journal,bindings:[binding],checkCapacity:async()=>true,verifyObservation:async()=>true});
test('registered execution is persisted and unrelated queued work is not dispatched',async t=>{
 const journal=setup(t);const earlier=journal.submit({profileId:'fixture',revisionSha256});
 const r=await coordinateJournalTests(args(journal));
 assert.equal(r.status,'DECLARED_REQUIREMENTS_VERIFIED');
 assert.equal(journal.get(earlier.runId).state,'QUEUED');assert.equal(r.deploymentAuthorized,false);
 const stored=journal.get(r.coverage.tests[0].evidenceId);assert.equal(stored.state,'VERIFIED');
});
test('unverified journal evidence cannot satisfy coverage',async t=>{
 const journal=setup(t,{verify:async()=>false});
 const r=await coordinateJournalTests(args(journal));assert.equal(r.status,'INCOMPLETE');assert.equal(r.coverage.counts.PASSED,0);
});
test('mismatched definitions and resource refusal do not execute',async t=>{
 let calls=0;const journal=setup(t,{definitionSha256:'c'.repeat(64),execute:async()=>{calls++;}});
 const r=await coordinateJournalTests(args(journal));assert.equal(r.status,'INCOMPLETE');
 assert.equal((await journal.runNext({checkCapacity:async()=>true})).status,'IDLE_OR_BUSY');
 const paused=await coordinateJournalTests({...args(journal),checkCapacity:async()=>false});assert.equal(paused.attempts,0);assert.equal(calls,0);
});
test('independent coverage verifier can reject a journal verified result',async t=>{
 const journal=setup(t);const r=await coordinateJournalTests({...args(journal),verifyObservation:async()=>false});assert.equal(r.status,'INCOMPLETE');assert.equal(r.coverage.counts.UNVERIFIED,1);
});
test('a bounded requirements cycle resumes across reopen and rechecks its verified evidence',async t=>{
 const root=mkdtempSync(join(tmpdir(),'testlab-plan-resume-'));
 t.after(()=>rmSync(root,{recursive:true,force:true}));
 const path=join(root,'runs.sqlite'),executions=[];
 const bindings=[binding,{...binding,testId:'t2',profileId:'fixture2'}];
 const expanded=createTraceabilityPlan({revisionSha256,requirements:plan.requirements,
  tests:bindings.map(b=>({id:b.testId,definitionSha256,environmentId,requirementIds:['r1']}))});
 const profiles=bindings.map(({profileId,testId})=>({id:profileId,definitionSha256,
  async execute(context){executions.push(testId);return {...context,testId,environmentId,status:'PASSED',evidenceId:context.runId};},
  async verify(){return true;}
 }));
 let journal=new DurableExecution(path,{profiles});
 try{
  const options={...args(journal),plan:expanded,bindings,cycleId:'fixture-cycle',maxTests:1};
  const first=await coordinateJournalTests(options);
  assert.equal(first.status,'INCOMPLETE');
  assert.deepEqual(executions,['t1']);
  journal.close();
  journal=new DurableExecution(path,{profiles});
  const reviews=[];
  const resumed=await coordinateJournalTests({...options,journal,async verifyObservation(o){reviews.push(o.testId);return true;}});
  assert.equal(resumed.status,'DECLARED_REQUIREMENTS_VERIFIED');
  assert.equal(resumed.attempts,1);
  assert.deepEqual(executions,['t1','t2']);
  assert.deepEqual(reviews,['t1','t2']);
  assert.equal(resumed.coverage.tests[0].evidenceId,first.coverage.tests[0].evidenceId);
  const rejected=await coordinateJournalTests({...options,journal,verifyObservation:()=>false});
  assert.equal(rejected.coverage.counts.UNVERIFIED,1);
  assert.equal(rejected.attempts,0);
  const rebound=await coordinateJournalTests({...options,journal,bindings:[binding]});
  assert.equal(rebound.status,'INCOMPLETE');
  assert.equal(rebound.coverage.counts.PASSED,0);
  assert.equal(journal.historyPage().entries.length,2);
 }finally{journal.close();}
});

test('a blocked cycle stays blocked and a second journal cannot duplicate its run',async t=>{
 const root=mkdtempSync(join(tmpdir(),'testlab-plan-blocked-'));
 t.after(()=>rmSync(root,{recursive:true,force:true}));
 const path=join(root,'runs.sqlite');
 let executions=0;
 const profiles=[{id:'fixture',definitionSha256,async execute(){executions++;throw Error('fixture failure');},verify:async()=>true}];
 const journal=new DurableExecution(path,{profiles}),other=new DurableExecution(path,{profiles});
 try{
  await Promise.all([journal,other].map(j=>coordinateJournalTests({...args(j),cycleId:'blocked-cycle'})));
  const result=await coordinateJournalTests({...args(other),cycleId:'blocked-cycle'});
  assert.equal(result.status,'INCOMPLETE');
  assert.equal(result.attempts,0);
  assert.equal(executions,1);
  assert.deepEqual(other.historyPage().entries.map(r=>r.state),['BLOCKED']);
 }finally{other.close();journal.close();}
});
test('fixed artifact evidence is independently rechecked after later component revokes it',async t=>{
 const root=mkdtempSync(join(tmpdir(),'testlab-artifact-revocation-'));t.after(()=>rmSync(root,{recursive:true,force:true}));
 const bindings=[binding,{...binding,testId:'t2',profileId:'fixture2'}],expanded=createTraceabilityPlan({revisionSha256,requirements:plan.requirements,tests:bindings.map(b=>({id:b.testId,definitionSha256,environmentId,requirementIds:['r1']}))});
 let current=true,artifactReviews=0;
 const profiles=[
  {id:'fixture',definitionSha256,async execute(c){return {...c,testId:'t1',environmentId,status:'PASSED',evidenceId:c.runId,evidenceKind:'STATIC_REVIEWED_FIXED_ARTIFACT_PROVENANCE',executedCustomerSource:false};},async verify(){artifactReviews++;return current;}},
  {id:'fixture2',definitionSha256,async execute(c){current=false;return {...c,testId:'t2',environmentId,status:'PASSED',evidenceId:c.runId};},async verify(){return true;}}
 ];
 const journal=new DurableExecution(join(root,'runs.sqlite'),{profiles});try{
  const r=await coordinateJournalTests({...args(journal),plan:expanded,bindings,cycleId:'artifact-evidence-cycle',priorityTestIds:['t1','t2']});
  assert.equal(r.status,'INCOMPLETE');assert.equal(r.coverage.counts.PARTIALLY_TESTED,1);assert.deepEqual(r.coverage.tests.map(x=>x.status),['UNVERIFIED','PASSED']);assert.ok(artifactReviews>=2);
  assert.equal(r.deploymentAuthorized,false);assert.deepEqual(journal.historyPage().entries.map(e=>e.state),['VERIFIED','VERIFIED']);
 }finally{journal.close();}
});
