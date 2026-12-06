import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm} from 'node:fs/promises';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {DurableExecution} from '../src/durable-execution.js';
import {ApiResources} from '../src/api-resources.js';
import {createExecutionApi} from '../src/execution-api.js';
const profile={id:'suite',project:'fixture',revisionSha256:'a'.repeat(64),definitionSha256:'b'.repeat(64)};
const principal=tenantId=>({tenantId,projects:['fixture'],permissions:['runs:read','runs:submit'],local:false});
async function fixture(t,extra={}){
 const root=await mkdtemp(join(tmpdir(),'execution-api-'));t.after(()=>rm(root,{recursive:true,force:true}));
 const resources=new ApiResources(join(root,'resources.sqlite'));
 const journal=new DurableExecution(join(root,'journal.sqlite'),{profiles:[{...profile,execute:extra.execute??(async c=>({...c,evidenceId:c.runId,status:'FAILED'})),verify:async()=>true}]});
 const runtime={verifyStored:async()=>true,readBundle:async()=>({report:{id:'report-fixture'},review:{body:{decision:'EVIDENCE_ACCEPTED'}}})};
 const api=createExecutionApi({journal,runtime,resources,profiles:[profile],checkCapacity:async()=>true,schedule:()=>{},...extra});
 t.after(async()=>{await api.stop();journal.close();resources.close();});return {api,journal,resources,root,runtime};
}
test('tenant-bound queued jobs account exactly once and retain independent failed status',async t=>{
 const {api,resources}=await fixture(t),a=principal('tenant-a'),b=principal('tenant-b');
 const queued=await api.submit(a,'fixture');assert.equal(queued.state,'QUEUED');assert.equal(await api.get(b,queued.runId),null);assert.equal(api.cancel(b,queued.runId),null);
 await api.pump();const result=await api.get(a,queued.runId);
 assert.equal(result.state,'VERIFIED');assert.equal(result.result.observation.status,'FAILED');assert.equal(result.review.body.decision,'EVIDENCE_ACCEPTED');assert.equal(resources.executionJob(queued.runId).state,'COMPLETE');
 assert.equal(resources.owns('run','report-fixture','tenant-a'),false);await api.pump();assert.equal((await api.get(a,queued.runId)).state,'VERIFIED');
 await assert.rejects(api.submit({...a,projects:[]},'fixture'),/ACCESS_DENIED/);
});
test('unowned orphan, cancelled and expired intent cannot dispatch; reservations stay consumed',async t=>{
 let executions=0,clock=Date.now();const {api,journal,resources}=await fixture(t,{now:()=>clock,execute:async c=>{executions++;return {...c,evidenceId:c.runId,status:'PASSED'};}});
 const a=principal('tenant-a'),orphan=journal.submit({profileId:profile.id,revisionSha256:profile.revisionSha256});
 const cancelled=await api.submit(a,'fixture');assert.equal(api.cancel(a,cancelled.runId).status,'CANCELLED_BEFORE_EXECUTION');
 const expired=await api.submit(a,'fixture');clock+=250000;await api.pump();
 assert.equal(executions,0);assert.equal(journal.get(orphan.runId).state,'QUEUED');assert.equal((await api.get(a,expired.runId)).state,'BLOCKED');assert.equal(resources.executionJob(expired.runId).state,'BLOCKED');
 for(let i=0;i<18;i++)resources.reserveRun(a.tenantId);
 assert.throws(()=>resources.reserveRun(a.tenantId),/RUN_BUDGET/);
});
test('tampered or missing signed bundle prevents result publication',async t=>{
 const {api,runtime}=await fixture(t),a=principal('tenant-a'),queued=await api.submit(a,'fixture');await api.pump();runtime.verifyStored=async()=>false;
 const result=await api.get(a,queued.runId);assert.equal(result.state,'BLOCKED');assert.equal(result.result,null);assert.equal(result.integrity,false);
});
test('running cancellation waits for teardown and cannot expose a late pass',async t=>{
 let ready,release,signal;const started=new Promise(r=>{ready=r;});
 const {api,root}=await fixture(t,{execute:async(c,s)=>{signal=s;ready();await new Promise(r=>{release=r;});return {...c,evidenceId:c.runId,status:'PASSED'};}});
 const a=principal('tenant-a'),queued=await api.submit(a,'fixture'),pending=api.pump();await started;
 assert.equal(api.busy,true);assert.equal(api.cancel(a,queued.runId).status,'CANCEL_REQUESTED');assert.equal(signal.aborted,true);assert.equal(api.busy,true);release();await pending;
 const result=await api.get(a,queued.runId);assert.equal(result.state,'BLOCKED');assert.equal(result.result.terminationVerified,false);assert.equal(api.busy,false);
 assert.equal(api.paused,true);await assert.rejects(api.submit(a,'fixture'),/EXECUTION_PAUSED/);
 const reopened=new ApiResources(join(root,'resources.sqlite'));
 try{assert.equal(reopened.hasUnconfirmedExecution(),true);}finally{reopened.close();}
});


test('submission profile ownership overrides even broad project grants',async t=>{
 const project='12345678-1234-4234-8234-123456789abc';
 const pinned={...profile,id:'submission-'+project,project,tenantId:'tenant-a'};
 const root=await mkdtemp(join(tmpdir(),'submission-api-'));
 const resources=new ApiResources(join(root,'resources.sqlite'));
 const journal=new DurableExecution(join(root,'journal.sqlite'),{profiles:[{...pinned,execute:async c=>({...c,evidenceId:c.runId,status:'PASSED'}),verify:async()=>true}]});
 const runtime={verifyStored:async()=>true,readBundle:async()=>({report:{id:'submission-report'}})};
 const deps={journal,runtime,resources,checkCapacity:async()=>true,schedule:()=>{}};
 t.after(async()=>{journal.close();resources.close();await rm(root,{recursive:true,force:true});});
 assert.throws(()=>createExecutionApi({...deps,profiles:[{...pinned,tenantId:undefined}]}),/Tenant-bound submission profile/);
 const api=createExecutionApi({...deps,profiles:[pinned]});
 const a={...principal('tenant-a'),projects:[project]},b={...principal('tenant-b'),projects:null};
 await assert.rejects(api.submit(b,project),/ACCESS_DENIED/);
 const job=await api.submit(a,project);
 assert.equal(await api.get(b,job.runId),null);
 assert.equal(api.cancel(b,job.runId),null);
 await api.pump();
 assert.equal((await api.get(a,job.runId)).state,'VERIFIED');
 await api.stop();
});
