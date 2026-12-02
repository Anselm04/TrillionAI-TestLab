import http from 'node:http';
import { resolve } from 'node:path';
import {mkdir} from 'node:fs/promises';
import { executeRun, readStoredReport } from './core.js';
import { compareRunReports } from './report-comparison.js';
import { catalogCapabilities } from './capability-registry.js';
import { appForgeQualificationTemplate } from './appforge-qualification.js';
import { createTestkubeClient } from './testkube-client.js';
import { DurableDeviceLeases } from './durable-device-leases.js';
import { MobileJobs } from './mobile-jobs.js';
import { createRackTransport } from './rack-transport.js';
import { RackCoordinator } from './rack-coordinator.js';
import { inspectDeviceFarm } from './device-farm-status.js';
import {createApiAccess,requirePermission,AccessError} from './api-access.js';
import {ApiResources} from './api-resources.js';
import {readJsonBody} from './http-boundary.js';
import {executeImmutableNodeRun} from './immutable-node-runner.js';
import {executeBudgetedRun} from './budgeted-run.js';
import {inspectHostCapacity} from './host-resource-gate.js';
import {executeVmNodeRun,nodeGuestArguments,guestFileDigest} from './vm-node-runner.js';
import {DurableExecution} from './durable-execution.js';
import {createNodeProfileRuntime} from './node-profile-runtime.js';
import {createExecutionApi} from './execution-api.js';
import {createNodeReviewClient} from './node-review-transport.js';
import {readProtectedConfig,requireProtectedDatabase} from './protected-config.js';
import {loadServiceKey} from './service-keys.js';

const host = process.env.TESTLAB_HOST || '127.0.0.1';
const port = Number(process.env.PORT || 8787);
const workspaceRoot = resolve(process.env.TESTLAB_WORKSPACE_ROOT || '../examples');
const reportRoot = resolve(process.env.TESTLAB_REPORT_ROOT || './reports');
const token = process.env.TESTLAB_TOKEN;
const access=createApiAccess({mode:process.env.TESTLAB_AUTH_MODE||'local',localToken:token,host,
 identityOrigin:process.env.TESTLAB_IDENTITY_ORIGIN,publishableKey:process.env.TESTLAB_IDENTITY_PUBLISHABLE_KEY,
 grants:JSON.parse(process.env.TESTLAB_ACCESS_GRANTS||'[]')});
if(access.mode==='identity'&&!process.env.TESTLAB_API_DB)throw Error('Identity mode requires a persistent ownership and admission database');
const resources=process.env.TESTLAB_API_DB?new ApiResources(resolve(process.env.TESTLAB_API_DB)):null;
if(access.mode==='identity'){
 await mkdir(reportRoot,{recursive:true,mode:0o700});
 if(process.env.TESTLAB_SNAPSHOT_ROOT)await mkdir(resolve(process.env.TESTLAB_SNAPSHOT_ROOT),{recursive:true,mode:0o700});
}
const trustedProjects=new Map();
for(const p of JSON.parse(process.env.TESTLAB_TRUSTED_PROJECTS||'[]')){
 const engine=p?.engine??'docker-node';
 if(!p||typeof p.project!=='string'||trustedProjects.has(p.project)||!(/^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$/).test(p.project)||!(/^[a-f0-9]{64}$/).test(p.revisionSha256??'')||!['docker-node','qemu-node'].includes(engine)||(engine==='docker-node'&&!(/^[a-zA-Z0-9][a-zA-Z0-9./:_-]{0,200}@sha256:[a-f0-9]{64}$/).test(p.image??'')))throw Error('Invalid trusted project profile');
 trustedProjects.set(p.project,Object.freeze({...p,engine}));
}
const vmPolicy={kernel:process.env.TESTLAB_VM_KERNEL,initrd:process.env.TESTLAB_VM_INITRD,
 kernelSha256:process.env.TESTLAB_VM_KERNEL_SHA256,initrdSha256:process.env.TESTLAB_VM_INITRD_SHA256,
 acceleration:process.env.TESTLAB_VM_ACCELERATION||'tcg',testTimeoutMs:Number(process.env.TESTLAB_VM_TEST_TIMEOUT_MS||30000)};
if([...trustedProjects.values()].some(p=>p.engine==='qemu-node')){
 if(!process.env.TESTLAB_SNAPSHOT_ROOT)throw Error('VM profiles require a private snapshot root');
 nodeGuestArguments({...vmPolicy,payload:'/operator-policy-validation.iso',challenge:'a'.repeat(64),revisionSha256:'b'.repeat(64)});
 if(await guestFileDigest(vmPolicy.kernel,{maxBytes:32*1024*1024})!==vmPolicy.kernelSha256||await guestFileDigest(vmPolicy.initrd)!==vmPolicy.initrdSha256)throw Error('Pinned VM configuration mismatch');
}
const approvedDevices=(process.env.TESTLAB_DEVICE_ALLOWLIST||'').split(',').map(x=>x.trim()).filter(Boolean);
const farmEnabled=approvedDevices.length>0&&!!process.env.TESTLAB_DEVICE_DB;
const leases=farmEnabled?new DurableDeviceLeases(resolve(process.env.TESTLAB_DEVICE_DB)):null;
const rack=process.env.TESTLAB_RACK_DB?new RackCoordinator(resolve(process.env.TESTLAB_RACK_DB)):null;
const jobs=process.env.TESTLAB_MOBILE_JOB_DB?new MobileJobs(resolve(process.env.TESTLAB_MOBILE_JOB_DB),{profiles:JSON.parse(process.env.TESTLAB_MOBILE_PROFILES||'[]')}):null;
if(jobs){
 if(!rack||!process.env.TESTLAB_RACK_HOSTS)throw Error('Mobile jobs require rack and host configuration');
 const transport=createRackTransport({rack,jobs,hosts:JSON.parse(process.env.TESTLAB_RACK_HOSTS)});
 await transport.listen(Number(process.env.TESTLAB_RACK_PORT||8788));
}
const testkube = process.env.TESTLAB_TESTKUBE_ORIGIN ? createTestkubeClient({origin:process.env.TESTLAB_TESTKUBE_ORIGIN,approvedTest…7179 tokens truncated…blicKey:join(root,'worker.pub'),reviewerPrivateKey:join(root,'reviewer.key'),controllerToken:reviewToken}),{mode:0o600});
  reviewerChild=spawn(process.execPath,[resolve('src/node-reviewer-main.js')],{env:{...process.env,TESTLAB_NODE_REVIEW_CONFIG:reviewConfig},stdio:['ignore','pipe','pipe']});
  t.after(async()=>{if(reviewerChild.exitCode!==null)return;reviewerChild.kill('SIGTERM');await once(reviewerChild,'exit');});
  reviewerPort=await new Promise((yes,no)=>{
   let logs='';const timer=setTimeout(()=>no(Error('Reviewer startup timeout '+logs)),10000);
   reviewerChild.stderr.on('data',chunk=>{logs+=chunk;});reviewerChild.once('exit',()=>{clearTimeout(timer);no(Error('Reviewer startup failed '+logs));});
   reviewerChild.stdout.on('data',chunk=>{const match=/"port":(\d+)/.exec(String(chunk));if(match){clearTimeout(timer);yes(Number(match[1]));}});
  });
  nodeConfig=join(root,'node-api.json');
  await writeFile(nodeConfig,JSON.stringify({profiles:vmProfiles,snapshotRoot:join(root,'job-snapshots'),bundleRoot:join(root,'bundles'),database:join(root,'execution.sqlite'),workerPrivateKey:join(root,'worker.key'),reviewerPublicKey:join(root,'reviewer.pub'),reviewerPort,controllerToken:reviewToken}),{mode:0o600});
 }
 const child=spawn(process.execPath,[resolve('src/server.js')],{env:{...process.env,PORT:'0',TESTLAB_HOST:'127.0.0.1',TESTLAB_AUTH_MODE:'identity',TESTLAB_IDENTITY_ORIGIN:issuer.slice(0,-8),TESTLAB_IDENTITY_PUBLISHABLE_KEY:'public-fixture-key',TESTLAB_ACCESS_GRANTS:JSON.stringify(grants),TESTLAB_API_DB:db,TESTLAB_REPORT_ROOT:reports,TESTLAB_TRUSTED_PROJECTS:JSON.stringify(profiles),TESTLAB_WORKSPACE_ROOT:workspace,TESTLAB_SNAPSHOT_ROOT:snapshots,TESTLAB_NODE_EXECUTION_CONFIG:nodeConfig,TESTLAB_RACK_DB:'',TESTLAB_DEVICE_ALLOWLIST:'',TESTLAB_MOBILE_JOB_DB:'',TESTLAB_TESTKUBE_ORIGIN:'',NODE_EXTRA_CA_CERTS:cert},stdio:['ignore','pipe','pipe']});
 t.after(async()=>{if(child.exitCode!==null)return;child.kill('SIGTERM');const timer=setTimeout(()=>child.kill('SIGKILL'),2000);try{await once(child,'exit');}finally{clearTimeout(timer);}});
 const origin=await new Promise((yes,no)=>{
  let output='';const timer=setTimeout(()=>no(Error('API startup timeout')),5000);
  child.once('exit',()=>{clearTimeout(timer);no(Error('API failed to start'));});
  child.stdout.on('data',chunk=>{output+=chunk;const match=/http:\/\/127\.0\.0\.1:(\d+)/.exec(output);if(match){clearTimeout(timer);yes(match[0]);}});
 });
 const request=(path,value=tokenA,body)=>fetch(origin+path,{method:body===undefined?'GET':'POST',headers:{authorization:'Bearer '+value,'content-type':'application/json'},...(body===undefined?{}:{body:JSON.stringify(body)}),signal:AbortSignal.timeout(vm?120000:docker?15000:5000)});
 assert.equal((await request('/runs/'+reportA)).status,200);
 assert.equal((await request('/runs/'+reportA,tokenB)).status,404);
 assert.equal((await request('/runs/'+reportB,tokenB)).status,200);
 assert.equal((await request('/runs/compare/'+reportA+'/'+reportB)).status,404);
 assert.equal((await request('/device-farm')).status,403);
 assert.equal((await request('/capabilities',weak)).status,403);
 const before=providerRequests;
 assert.equal((await request('/capabilities',token({...claims,sub:a,aud:'other'}))).status,401);
 assert.equal(providerRequests,before,'Wrong audience must not reach the provider');
 assert.equal((await request('/runs',tokenA,{project:'unapproved'})).status,403);
 if(isolated){
  const executed=await request('/runs',tokenA,{project:'approved'});
  const report=await executed.json();assert.equal(executed.status,200,JSON.stringify(report));
  assert.equal(report.status,'PASSED');assert.equal(report.sourceRevision.sha,revision);assert.equal(report.execution.cleanupVerified,true);
  assert.equal((await request('/runs/'+report.id)).status,200);
  assert.equal((await request('/runs/'+report.id,tokenB)).status,404);
  await writeFile(join(workspace,'approved','fixture.test.js'),'changed source');
  assert.equal((await request('/runs',tokenA,{project:'approved'})).status,400);
  await writeFile(join(workspace,'approved','fixture.test.js'),source);
  const other=await request('/runs',tokenB,{project:'approved'});
  assert.equal(other.status,200);const otherReport=await other.json();
  assert.equal(otherReport.status,'PASSED');assert.equal((await request('/runs/'+otherReport.id)).status,404);
  if(vm){
   assert.equal((await request('/execution-jobs',tokenA,{project:'approved',command:'echo fake'})).status,400);
   const submitted=await request('/execution-jobs',tokenA,{project:'approved'});assert.equal(submitted.status,202);const queued=await submitted.json();
   assert.equal((await request('/execution-jobs/'+queued.runId,tokenB)).status,404);
   assert.equal((await request('/execution-jobs/'+queued.runId+'/cancel',tokenB,{})).status,404);
   let completed;
   for(let attempt=0;attempt<120;attempt++){
    const polled=await request('/execution-jobs/'+queued.runId);assert.equal(polled.status,200);completed=await polled.json();
    if(['VERIFIED','BLOCKED'].includes(completed.state))break;
    await new Promise(r=>setTimeout(r,1500));
   }
   assert.equal(completed.state,'VERIFIED',JSON.stringify(completed));assert.equal(completed.result.observation.status,'PASSED');
   assert.equal(completed.review.body.decision,'EVIDENCE_ACCEPTED');assert.notEqual(completed.independent.id,completed.report.id);assert.notEqual(completed.review.body.reviewerKeyId,completed.attestation.body.workerKeyId);
   assert.equal((await request('/runs/'+completed.report.id)).status,404,'Reviewed jobs cannot bypass signed job reader through raw reports');
   const expected=Object.fromEntries(['runId','profileId','definitionSha256','revisionSha256'].map(k=>[k,completed[k]]));
   const repeated=await fetch('http://127.0.0.1:'+reviewerPort+'/node-review',{method:'POST',headers:{authorization:'Bearer '+reviewToken,'content-type':'application/json'},body:JSON.stringify({expected,report:completed.report,attestation:completed.attestation})});
   assert.equal(repeated.status,200);assert.equal((await repeated.json()).independent.id,completed.independent.id,'Completed independent review must not rerun on replay');
   const unavailable=await request('/execution-jobs',tokenA,{project:'approved'});const cancelled=await unavailable.json();
   assert.equal((await request('/execution-jobs/'+cancelled.runId+'/cancel',tokenA,{})).status,200);
   assert.equal((await (await request('/execution-jobs/'+cancelled.runId)).json()).state,'BLOCKED');
  }
 }else{
  const mutable=await request('/runs',tokenA,{project:'approved'});
  assert.equal(mutable.status,403);assert.equal((await mutable.json()).error,'IMMUTABLE_EXECUTION_REQUIRED');
 }
 assert.equal((await request('/mobile-jobs',tokenA,{profileId:'unapproved'})).status,403);
 assert.equal((await request('/capabilities','forged')).status,401);
});
