import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm} from 'node:fs/promises';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {ApiResources} from '../src/api-resources.js';
import {executeBudgetedRun} from '../src/budgeted-run.js';
async function fixture(t){const dir=await mkdtemp(join(tmpdir(),'run-budgets-'));t.after(()=>rm(dir,{recursive:true,force:true}));return join(dir,'api.sqlite');}
test('run admission is durable, tenant isolated and transactional at hard daily/storage limits',async t=>{
 const path=await fixture(t);let resources=new ApiResources(path);
 const policy={now:1000,attemptsPerDay:1,maxReports:2,maxBytes:100,reserveBytes:50};
 const reservation=resources.reserveRun('tenant-a',policy);
 assert.throws(()=>resources.reserveRun('tenant-a',policy),e=>e.code==='RUN_BUDGET');
 resources.reserveRun('tenant-b',policy);
 resources.completeRun(reservation,{runId:'run-a',bytes:10});resources.close();
 resources=new ApiResources(path);
 try{
  assert.equal(resources.owns('run','run-a','tenant-a'),true);
  assert.equal(resources.owns('run','run-a','tenant-b'),false);
  assert.throws(()=>resources.reserveRun('tenant-a',policy),e=>e.code==='RUN_BUDGET');
  resources.reserveRun('tenant-a',{...policy,now:86400000});
  assert.throws(()=>resources.reserveRun('tenant-a',{...policy,now:172800000}),e=>e.code==='STORAGE_BUDGET');
 }finally{resources.close();}
});
test('failed or uncertain executions retain their reservation; resource refusal never dispatches or reserves',async t=>{
 const path=await fixture(t),resources=new ApiResources(path);t.after(()=>resources.close());
 let called=0;
 await assert.rejects(executeBudgetedRun({tenantId:'tenant-a',resources,checkCapacity:async()=>false,execute:async()=>{called++;}}),e=>e.code==='RESOURCE_PAUSED');
 assert.equal(called,0);
 await assert.rejects(executeBudgetedRun({tenantId:'tenant-a',resources,checkCapacity:async()=>true,execute:async()=>{throw Error('interrupted');}}),/interrupted/);
 assert.throws(()=>resources.reserveRun('tenant-a',{maxReports:1}),e=>e.code==='STORAGE_BUDGET');
});
test('completion accounts actual persisted bytes and binds ownership atomically',async t=>{
 const path=await fixture(t),resources=new ApiResources(path);t.after(()=>resources.close());
 const report={id:'run-a',status:'PASSED',productionReady:false};
 assert.equal(await executeBudgetedRun({tenantId:'tenant-a',resources,checkCapacity:async()=>true,execute:async()=>report}),report);
 assert.equal(resources.owns('run','run-a','tenant-a'),true);
 const reserved=resources.reserveRun('tenant-b');
 assert.throws(()=>resources.completeRun(reserved,{runId:'run-a',bytes:1}),/already owned/);
 assert.throws(()=>resources.reserveRun('tenant-b',{maxReports:1}),e=>e.code==='STORAGE_BUDGET');
});
