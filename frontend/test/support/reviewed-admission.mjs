// Cross-runtime contract fixture. Capture the production controller and
// ledger shapes without starting an execution worker or claiming evidence.
import assert from 'node:assert/strict';
import {mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {ApiResources} from '../../../backend/src/api-resources.js';
import {DurableExecution} from '../../../backend/src/durable-execution.js';
import {createExecutionApi} from '../../../backend/src/execution-api.js';

const root=await mkdtemp(join(tmpdir(),'testlab-dashboard-'));
const tenant='tenant-a';
const principal={tenantId:tenant,userId:'fixture',aal2:true,projects:['fixture'],permissions:['runs:read','runs:submit']};
const forbidden=()=>{throw Error('Admission fixture must never execute or verify');};
const profile={id:'suite',project:'fixture',revisionSha256:'a'.repeat(64),definitionSha256:'b'.repeat(64),
  execute:forbidden,verify:forbidden};
const {execute,verify,...registered}=profile;
const resources=new ApiResources(join(root,'api.sqlite'));
const journal=new DurableExecution(join(root,'jobs.sqlite'),{profiles:[profile]});
let api;
try{
  api=createExecutionApi({resources,journal,profiles:[registered],runtime:{profiles:[profile]},
    schedule:()=>{},checkCapacity:()=>true,mayDispatch:()=>true,creditMode:true});
  resources.applyExecutionCreditEvent({id:'test-plan',tenant,kind:'ENTITLEMENT',generation:1,
    expires:Date.now()+600000,spendLimit:200000,simultaneous:1});
  resources.applyExecutionCreditEvent({id:'test-credit',tenant,kind:'CREDIT',units:200000});
  const catalog=api.catalog(principal);
  const {project,approvalSha256}=catalog.profiles[0];
  const queued=await api.submit(principal,project,'test-request',approvalSha256);
  const held=resources.executionCreditUsage(tenant);
  const recent=api.recent(principal);
  assert.equal(queued.state,'QUEUED');
  assert.equal(queued.runId,recent.jobs[0].runId);
  assert.equal(api.cancel(principal,queued.runId).status,'CANCELLED_BEFORE_EXECUTION');
  const released=resources.executionCreditUsage(tenant);
  const cancelled=await api.get(principal,queued.runId);
  assert.equal(cancelled.state,'BLOCKED');
  assert.equal(released.held,0);
  process.stdout.write(JSON.stringify({catalog,held,recent,released,cancelled}));
}finally{
  await api?.stop();
  journal.close();
  resources.close();
  await rm(root,{recursive:true,force:true});
}
