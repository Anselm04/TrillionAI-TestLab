import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm} from 'node:fs/promises';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {DurableExecution} from '../src/durable-execution.js';
const definitionSha256='a'.repeat(64),revisionSha256='b'.repeat(64);
async function fixture(t,execute){
 const dir=await mkdtemp(join(tmpdir(),'cancel-journal-'));t.after(()=>rm(dir,{recursive:true,force:true}));
 const journal=new DurableExecution(join(dir,'journal.sqlite'),{profiles:[{id:'fixture',definitionSha256,execute,verify:async()=>true}]});
 t.after(()=>journal.close());return journal;
}
const submit=j=>j.submit({profileId:'fixture',revisionSha256});
test('queued cancellation prevents dispatch and survives repeated requests',async t=>{
 const j=await fixture(t,()=>assert.fail('cancelled job executed')),run=submit(j);
 assert.equal(j.cancel(run.runId).status,'CANCELLED_BEFORE_EXECUTION');
 assert.equal((await j.runNext({checkCapacity:async()=>true})).status,'IDLE_OR_BUSY');
 assert.equal(j.get(run.runId).result.executionStarted,false);assert.equal(j.cancel(run.runId).status,'ALREADY_TERMINAL');
});
test('running cancellation aborts the runtime, fences late success and keeps the slot occupied until it settles',async t=>{
 let started,release,observedSignal;
 const ready=new Promise(r=>{started=r;});
 const j=await fixture(t,async(c,signal)=>{observedSignal=signal;started();await new Promise(r=>{release=r;});return {...c,evidenceId:c.runId,status:'PASSED'};});
 const run=submit(j),pending=j.runNext({checkCapacity:async()=>true});await ready;
 assert.equal(j.cancel(run.runId).status,'CANCEL_REQUESTED');assert.equal(observedSignal.aborted,true);
 submit(j);assert.equal((await j.runNext({checkCapacity:async()=>true})).status,'IDLE_OR_BUSY');
 assert.throws(()=>j.close(),/await active/);
 release();assert.equal((await pending).status,'STALE_EXECUTION');
 assert.equal(j.get(run.runId).state,'BLOCKED');assert.equal(j.get(run.runId).result.terminationVerified,false);
});
test('cancellation during independent verification cannot publish a verified result',async t=>{
 const dir=await mkdtemp(join(tmpdir(),'cancel-review-'));t.after(()=>rm(dir,{recursive:true,force:true}));
 let reviewing,release;const ready=new Promise(r=>{reviewing=r;});
 const j=new DurableExecution(join(dir,'db.sqlite'),{profiles:[{id:'fixture',definitionSha256,execute:async c=>({...c,evidenceId:c.runId,status:'PASSED'}),verify:async()=>{reviewing();await new Promise(r=>{release=r;});return true;}}]});
 try{
  const run=submit(j),pending=j.runNext({checkCapacity:async()=>true});await ready;j.cancel(run.runId);release();
  assert.equal((await pending).status,'STALE_EXECUTION');assert.equal(j.get(run.runId).state,'BLOCKED');
 }finally{j.close();}
});

test('an admission check started before cancellation cannot race past an unsettled runtime',async t=>{
 let admit,started,release,count=0;
 const ready=new Promise(r=>{started=r;});
 const j=await fixture(t,async c=>{count++;started();await new Promise(r=>{release=r;});return {...c,evidenceId:c.runId,status:'PASSED'};});
 const run=submit(j);submit(j);
 const competing=j.runNext({checkCapacity:()=>new Promise(r=>{admit=r;})});
 const pending=j.runNext({checkCapacity:async()=>true,expectedRunId:run.runId});await ready;
 j.cancel(run.runId);admit(true);assert.equal((await competing).status,'IDLE_OR_BUSY');assert.equal(count,1);
 release();await pending;
});

test('cancelled execution retains its blocked state until independently verified completed receipt',async t=>{
 let started,release;
 const ready=new Promise(r=>{started=r;});
 const j=await fixture(t,async c=>{started();await new Promise(r=>{release=r;});return {...c,evidenceId:c.runId,status:'PASSED'};});
 const run=submit(j),pending=j.runNext({checkCapacity:async()=>true});
 await ready;
 j.cancel(run.runId);release();await pending;
 const observation={runId:run.runId,profileId:run.profileId,definitionSha256:run.definitionSha256,revisionSha256:run.revisionSha256,evidenceId:run.runId,status:'PASSED'};
 assert.equal(await j.confirmRecovered({runId:run.runId,observation,verifyStored:async()=>false}),null);
 assert.equal(j.get(run.runId).result.reason,'CANCEL_REQUESTED');
 assert.equal(await j.confirmRecovered({runId:run.runId,observation:{...observation,revisionSha256:'c'.repeat(64)},verifyStored:async()=>assert.fail('Wrong revision reached verifier')}),null);
 const recovered=await j.confirmRecovered({runId:run.runId,observation,verifyStored:async()=>true});
 assert.equal(recovered.state,'VERIFIED');
 assert.equal(recovered.result.observation,undefined);
 assert.deepEqual(recovered.result.settlementReceipt,observation);
 assert.equal(await j.verifyStoredObservation({runId:run.runId,observation}),false);
 assert.deepEqual(recovered.result.recovery,{reason:'CANCEL_REQUESTED',disposition:'COMPLETED_RECEIPT_INDEPENDENTLY_VERIFIED'});
 assert.equal(await j.confirmRecovered({runId:run.runId,observation,verifyStored:async()=>true}),null);
});
