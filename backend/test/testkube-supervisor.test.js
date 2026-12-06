import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {mkdtemp, rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {DurableExecution} from '../src/durable-execution.js';
import {createTestkubeClient} from '../src/testkube-client.js';
import {createTestkubeExecutionProfile} from '../src/testkube-execution-profile.js';
import {TestkubeSupervisor} from '../src/testkube-supervisor.js';
import {createTestkubeKubernetesWitness,testkubeWorkloadFixtureDigest} from '../src/testkube-workload-evidence.js';

const revisionSha256 = 'a'.repeat(64);
const testName = 'approved-fixture';
const jobName = 'execution-owned';
const jobUid = 'a'.repeat(8)+'-aaaa-aaaa-aaaa-'+ 'a'.repeat(12);
const podUid = 'b'.repeat(8)+'-bbbb-bbbb-bbbb-'+ 'b'.repeat(12);
const spec = {containers:[{name:jobName,image:'fixture@sha256:'+'d'.repeat(64),command:['node','fixture.mjs']}],restartPolicy:'Never'};
const fixtureSha256 = testkubeWorkloadFixtureDigest(spec, jobName);
const namespace = 'isolated';

async function fixture(t, {lost = false} = {}) {
 const root = await mkdtemp(join(tmpdir(), 'testkube-supervisor-'));
 const path = join(root, 'remote.sqlite');
 let submitted = 0;
 let aborted = 0;
 let execution;
 let wrongOwner = false;
 let wrongFixture = false;
 let changedPod = false;
 let deleted = false;
 let orphan = false;
 const stopped = !lost;
 const server = createServer(async (req,res) => {
  if (req.method === 'POST') {
   submitted++;
   const chunks = [];
   for await (const c of req) chunks.push(c);
   const {name} = JSON.parse(Buffer.concat(chunks).toString('utf8'));
   execution = {id:jobName,testName,number:1,name:name+'-1',executionResult:{status:lost?'running':'passed'}};
   if (lost) return res.destroy();
  }
  if (req.method === 'PATCH') {
   assert.equal(req.url,'/v1/tests/'+testName+'/executions/'+jobName);
   aborted++;
   execution.executionResult.status = 'aborted';
  }
  res.writeHead(200, {'content-type':'application/json'});
  res.end(JSON.stringify(execution));
 });
 await new Promise(resolve => server.listen(0,'127.0.0.1',resolve));
 t.after(async () => {
  server.closeAllConnections();
  await new Promise(resolve => server.close(resolve));
  await rm(root,{force:true,recursive:true});
 });
 const client = createTestkubeClient({origin:'http://127.0.0.1:'+server.address().port,approvedTests:[testName]});
 const witness = createTestkubeKubernetesWitness({
  binary:'/usr/bin/kubectl', kubeconfig:'/fixture/config', context:'fixture', namespace,
  async runCommand({args}) {
   assert.equal(args[6],'--request-timeout=5s');
   assert.equal(args[7],'get');
   if (deleted && args[8] === 'job') return {status:'COMMAND_SUCCEEDED',output:''};
   if (deleted && !orphan) return {status:'COMMAND_SUCCEEDED',output:'{"items":[]}'};
   const output = args[8] === 'job' ? {
    kind:'Job',metadata:{uid:jobUid,name:jobName,namespace,labels:{'test-name':testName}},
    spec:{template:{spec:wrongFixture ? {...spec,restartPolicy:'Always'} : spec}},
    status:{conditions: stopped ? [{type:'Complete',status:'True'}] : []}
   } : {items:[{kind:'Pod',metadata:{uid:podUid,namespace,ownerReferences:[
    {kind:'Job',name:jobName,uid:wrongOwner ? podUid : jobUid,controller:true}
   ]},spec:changedPod ? {...spec, containers:[{...spec.containers[0], env:[{name:'MODE',value:'different'}]}]} : spec,
    status:{phase:'Succeeded',containerStatuses:[{name:jobName,state:{terminated:{exitCode:0}}}]}}]};
   return {status:'COMMAND_SUCCEEDED',output:JSON.stringify(output)};
  }
 });
 const supervisor = new TestkubeSupervisor(path);
 const profile = createTestkubeExecutionProfile({
  profileId:'fixture',testId:'fixture',testName,environmentId:'simulated-kubernetes',
  revisionSha256,fixtureSha256,client,supervisor,verifyFixture:()=>true,checkCapacity:()=>true,...witness
 });
 const journal = new DurableExecution(join(root,'queue.sqlite'),{profiles:[profile]});
 const run = journal.submit({profileId:profile.id,revisionSha256});
 return {path,client,witness,supervisor,journal,run,execution:()=>execution,submitted:()=>submitted,
  aborted:()=>aborted,setWrongOwner:value=>{wrongOwner=value;},setWrongFixture:value=>{wrongFixture=value;},
  setChangedPod:value=>{changedPod=value;},remove:running=>{deleted=true;orphan=running;}};
}

test('durable profile verifies a workload with separately read Job and owned Pod evidence', async t => {
 const f = await fixture(t);
 try {
  const result = await f.journal.runNext({checkCapacity:()=>true});
  assert.equal(result.state,'VERIFIED');
  const {report} = result.result.observation;
  assert.equal(report.evidence.exitCode,0);
  assert.equal(report.evidence.jobUid,jobUid);
  assert.equal(report.evidence.podUid,podUid);
  assert.equal(f.supervisor.get(f.run.runId).settled,true);
  const scope = f.supervisor.get(f.run.runId).scope;
  f.setWrongOwner(true);
  assert.equal(await f.witness.verifyEvidence(report,scope),false);
  f.setWrongOwner(false);
  f.setWrongFixture(true);
  assert.equal(await f.witness.verifyEvidence(report,scope),false);
  f.setWrongFixture(false);
  f.setChangedPod(true);
  assert.equal(await f.witness.verifyEvidence(report,scope),false);
 } finally { f.journal.close(); f.supervisor.close(); }
});

test('lost submission stays reserved and reconciles after restart with independent termination evidence', async t => {
 const f = await fixture(t,{lost:true});
 const runId = f.run.runId;
 try {
  const blocked = await f.journal.runNext({checkCapacity:()=>true});
  assert.equal(blocked.state,'BLOCKED');
  assert.equal(f.submitted(),1);
 } finally { f.journal.close(); f.supervisor.close(); }
 const recovered = new TestkubeSupervisor(f.path);
 try {
  const {executionName,scope} = recovered.get(runId);
  assert.throws(() => recovered.prepare(scope), /already reserved/);
  assert.deepEqual(await recovered.reconcile({runId,client:f.client,verifyStopped:f.witness.verifyStopped}),
   {status:'DISCOVERY_REQUIRED',executionName});
  const discoveredReference = {
   engine:'testkube-v1.16.0',testName,executionId:jobName,executionName,
   engineExecutionName:f.execution().name,executionNumber:1
  };
  await assert.rejects(recovered.reconcile({runId,client:f.client,verifyStopped:f.witness.verifyStopped,
   discoveredReference:{...discoveredReference,executionName:'testlab-'+'a'.repeat(36)}}), /ownership mismatch/);
  assert.equal(f.aborted(),0);
  assert.deepEqual(await recovered.reconcile({runId,client:f.client,verifyStopped:f.witness.verifyStopped,
   captureWorkload:f.witness.captureWorkload,discoveredReference}),
   {status:'PENDING'});
  assert.equal(f.aborted(),1);
  assert.equal(recovered.get(runId).settled,false);
  assert.equal(recovered.get(runId).workload.jobUid,jobUid);
  f.remove(true);
  assert.deepEqual(await recovered.reconcile({runId,client:f.client,verifyStopped:f.witness.verifyStopped}),
   {status:'PENDING'});
  f.remove(false);
  assert.deepEqual(await recovered.reconcile({runId,client:f.client,verifyStopped:f.witness.verifyStopped}),
   {status:'TERMINATION_VERIFIED'});
  assert.equal(f.submitted(),1);
  assert.equal(f.aborted(),1);
  assert.equal(recovered.get(runId).terminalStatus,'ABORTED');
  assert.throws(() => new TestkubeSupervisor(f.path,{maxRuns:1}),/storage policy mismatch/);
 } finally { recovered.close(); }
});
