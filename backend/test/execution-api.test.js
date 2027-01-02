import {test} from 'node:test';
import {randomUUID} from 'node:crypto';
import {spawn,spawnSync} from 'node:child_process';
import {once} from 'node:events';
import {DatabaseSync} from 'node:sqlite';
import assert from 'node:assert/strict';
import {mkdir,mkdtemp,rename,rm,writeFile} from 'node:fs/promises';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {DurableExecution} from '../src/durable-execution.js';
import {ApiResources} from '../src/api-resources.js';
import {createExecutionApi} from '../src/execution-api.js';
import {openManagedApiGrants} from '../src/managed-api-grants.js';
import {ExecutionCredits, maximumGuestMilliseconds} from '../src/execution-credits.js';
const profile={id:'suite',project:'fixture',revisionSha256:'a'.repeat(64),definitionSha256:'b'.repeat(64)};
const principal=tenantId=>({tenantId,projects:['fixture'],permissions:['runs:read','runs:submit'],local:false});
async function fixture(t,extra={}){
 const root=await mkdtemp(join(tmpdir(),'execution-api-'));t.after(()=>rm(root,{recursive:true,force:true}));
 const resources=new ApiResources(join(root,'resources.sqlite'));
 const journal=new DurableExecution(join(root,'journal.sqlite'),{profiles:[{...profile,execute:extra.execute??(async c=>({...c,evidenceId:c.runId,status:'FAILED'})),verify:async()=>true}]});
 resources.configureExecutionCredits(extra.creditMode===true);
 const runtime={verifyStored:async()=>true,readBundle:async()=>({report:{id:'report-fixture',execution:{guestMilliseconds:125}},review:{body:{decision:'EVIDENCE_ACCEPTED'}}})};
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

const creditedPrincipal=(tenantId='tenant-a')=>({...principal(tenantId),userId:tenantId,aal2:true});
function activateCredits(resources,tenant='tenant-a',{credits=maximumGuestMilliseconds*2,cap=credits}={}){
 const entitlement={id:tenant+'-enroll',tenant,kind:'ENTITLEMENT',generation:1,
  expires:Date.now()+900000,spendLimit:cap,simultaneous:1};
 const topup={id:tenant+'-fixture-purchase',tenant,kind:'CREDIT',units:credits};
 assert.equal(resources.applyExecutionCreditEvent(entitlement),true);
 assert.equal(resources.applyExecutionCreditEvent(topup),true);
 return {entitlement,topup};
}

test('idempotent commercial admission, exact verified settlement and bounded refunds survive restart',async t=>{
 const allowed=async()=>true;
 const {api,resources,root,journal}=await fixture(t,{creditMode:true,mayDispatch:allowed});
 const a=creditedPrincipal(),b=creditedPrincipal('tenant-b');
 await assert.rejects(api.submit(a,'fixture','request-1'),/EXECUTION_ENTITLEMENT_REQUIRED/);
 const {entitlement,topup}=activateCredits(resources);
 assert.equal(resources.applyExecutionCreditEvent(topup),false);
 assert.throws(()=>resources.applyExecutionCreditEvent({...topup,tenant:'tenant-b'}),/Conflicting/);
 assert.throws(()=>resources.applyExecutionCreditEvent({...entitlement,id:'rollback'}),/Stale/);
 assert.throws(()=>resources.applyExecutionCreditEvent({...topup,units:1}),/Conflicting/);
 const runs=await Promise.all([api.submit(a,'fixture','request-1'),api.submit(a,'fixture','request-1')]);
 const job=runs[0];
 assert.equal(runs[1].runId,job.runId);
 assert.equal(resources.executionCreditUsage(a.tenantId).held,maximumGuestMilliseconds);
 assert.equal(resources.executionCreditUsage(b.tenantId),null);
 assert.equal(await api.get(b,job.runId),null);
 assert.equal(api.cancel(b,job.runId),null);
 await assert.rejects(api.submit(a,'fixture','request-2'),/EXECUTION_CREDIT_LIMIT/);
 assert.throws(()=>resources.findCreditExecution(a.tenantId,{
  requestId:'request-1',project:'fixture',revision:'c'.repeat(64)
 }),/EXECUTION_REQUEST_CONFLICT/);

 // Crash between journal verification and settlement, past dispatch expiry.
 await journal.runNext({checkCapacity:()=>true,expectedRunId:job.runId});
 await api.stop();
 const reopened=new ApiResources(join(root,'resources.sqlite'));
 try{
  assert.throws(()=>reopened.configureExecutionCredits(false),/credit enforcement required/);
  reopened.configureExecutionCredits(true);
  const recovery=createExecutionApi({journal,runtime:{
   verifyStored:async()=>true,readBundle:async()=>({report:{id:'report-fixture',execution:{guestMilliseconds:125}}})
  },resources:reopened,profiles:[profile],checkCapacity:async()=>true,mayDispatch:allowed,
  schedule:()=>{},creditMode:true,now:()=>Date.now()+300000});
  await recovery.pump();await recovery.pump();
  const usage=reopened.executionCreditUsage(a.tenantId);
  assert.equal(usage.balance,topup.units-125);
  assert.equal(usage.held,0);
  assert.equal(usage.spent,125);
  assert.deepEqual(usage.latestExecutions,[{jobId:job.runId,state:'SETTLED',reserved:maximumGuestMilliseconds,consumed:125,refunded:0}]);
  const refund={id:'refund-1',tenant:a.tenantId,kind:'REFUND',units:100,jobId:job.runId};
  assert.equal(reopened.applyExecutionCreditEvent(refund),true);
  assert.equal(reopened.applyExecutionCreditEvent(refund),false);
  assert.throws(()=>reopened.applyExecutionCreditEvent({...refund,id:'refund-2',units:26}),/exceeds verified charge/);
  assert.equal(reopened.executionCreditUsage(a.tenantId).balance,topup.units-25);
  assert.equal(reopened.executionCreditUsage(a.tenantId).spent,125);
  await recovery.stop();
 }finally{reopened.close();}
});

test('commercial usage history pages older tenant executions without cursor replay across accounts', async t => {
 const clock=Date.now();
 const {api,resources,root}=await fixture(t,{creditMode:true,mayDispatch:async()=>true});
 const a=creditedPrincipal(),b=creditedPrincipal('tenant-b');
 activateCredits(resources,a.tenantId);
 activateCredits(resources,b.tenantId);
 const ids=[];
 // Seed retained entries without consuming the API's daily job budget.
 const database=new DatabaseSync(join(root,'resources.sqlite'));
 try{
  const ledger=new ExecutionCredits(database);
  for(let index=0;index<54;index++){
   const jobId=randomUUID();
   ledger.reserve(a.tenantId,jobId,{requestId:'history-'+index,project:'fixture',revision:profile.revisionSha256},clock);
   ledger.finish(jobId);
   ids.unshift(jobId);
  }
 }finally{database.close();}
 const foreign=await api.submit(b,'fixture','foreign-history');
 const newest=resources.executionCreditUsage(a.tenantId,clock);
 assert.deepEqual(newest.latestExecutions.map(row=>row.jobId),ids.slice(0,50));
 assert.equal(newest.nextBefore,ids[49]);
 const recent=await api.submit(a,'fixture','new-admission-during-pagination');
 const older=resources.executionCreditUsage(a.tenantId,clock,newest.nextBefore);
 assert.deepEqual(older.latestExecutions.map(row=>row.jobId),ids.slice(50));
 assert.ok(older.latestExecutions.every(row=>row.state==='RELEASED'));
 assert.equal(older.held,maximumGuestMilliseconds);
 assert.equal(older.nextBefore,null);
 assert.equal(resources.executionCreditUsage(a.tenantId,clock).latestExecutions[0].jobId,recent.runId);
 assert.throws(()=>resources.executionCreditUsage(a.tenantId,clock,foreign.runId),error=>error.status===404);
 assert.throws(()=>resources.executionCreditUsage(b.tenantId,clock,newest.nextBefore),error=>error.status===404);
});

test('commercial cancellation and revocation release only confirmed pre-start holds',async t=>{
 let allowed=true;
 const {api,resources,runtime}=await fixture(t,{creditMode:true,mayDispatch:async()=>allowed});
 const a=creditedPrincipal();
 activateCredits(resources,a.tenantId,{cap:maximumGuestMilliseconds});
 const first=await api.submit(a,'fixture','cancel');
 assert.equal(api.cancel(a,first.runId).status,'CANCELLED_BEFORE_EXECUTION');
 assert.equal(resources.executionCreditUsage(a.tenantId).held,0);
 const second=await api.submit(a,'fixture','revoked');
 allowed=false;await api.pump();allowed=true;
 assert.equal(resources.executionJob(second.runId).state,'BLOCKED');
 assert.equal(resources.executionCreditUsage(a.tenantId).held,0);
 const third=await api.submit(a,'fixture','needs-review');
 runtime.verifyStored=async()=>false;
 await api.pump();
 const usage=resources.executionCreditUsage(a.tenantId);
 assert.equal(usage.held,maximumGuestMilliseconds);
 assert.equal(usage.spent,0);
 assert.equal(usage.latestExecutions[0].state,'RECONCILIATION');
 assert.equal(resources.executionJob(third.runId).state,'NEEDS_RECONCILIATION');
 await assert.rejects(api.submit(a,'fixture','fourth'),/EXECUTION_PAUSED/);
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
test('unmetered admission rolls back on journal failure and checks quota before enqueue',async t=>{
 const {api,journal,resources}=await fixture(t);
 const account=principal('tenant-a');
 const submit=journal.submit.bind(journal);
 journal.submit=()=>{throw Error('Fixture journal write failure');};
 await assert.rejects(api.submit(account,'fixture'),/Fixture journal write failure/);
 assert.deepEqual(resources.pendingExecutions(),[]);
 assert.deepEqual(journal.historyPage().entries,[]);

 journal.submit=submit;
 const admitted=await api.submit(account,'fixture');
 assert.equal(resources.executionJob(admitted.runId).state,'PENDING');
 for(let i=0;i<19;i++)resources.reserveRun(account.tenantId);
 await assert.rejects(api.submit(account,'fixture'),/RUN_BUDGET/);
 assert.deepEqual(journal.historyPage().entries.map(entry=>entry.runId),[admitted.runId]);
 assert.equal((await api.submit(principal('tenant-b'),'fixture')).state,'QUEUED');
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

test('managed authorization survives restart and rechecks queued jobs before dispatch',async t=>{
 let source,executions=0;
 const {api,root,journal,resources}=await fixture(t,{
  mayDispatch:(authority,project)=>source.mayDispatch(authority,project),
  execute:async c=>{executions++;return {...c,evidenceId:c.runId,status:'PASSED'};}
 });
 const workspaceRoot=join(root,'submissions');
 await mkdir(workspaceRoot);
 const path=join(root,'grants.json');
 const first={...principal('tenant-a'),userId:'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',aal2:false};
 const second={...principal('tenant-b'),userId:'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',aal2:true};
 const grant=({userId,tenantId,projects,permissions},requireMfa=false)=>({userId,tenantId,projects,permissions,requireMfa});
 async function publish(generation,grants){
  await writeFile(path+'.next',JSON.stringify({version:1,generation,grants}),{mode:0o600,flag:'wx'});
  await rename(path+'.next',path);
 }
 await publish(1,[grant(first),grant(second)]);
 source=await openManagedApiGrants({path,workspaceRoot,resources});
 const revoked=await api.submit(first,'fixture'),unchanged=await api.submit(second,'fixture');
 assert.deepEqual(resources.executionAuthority(revoked.runId),{userId:first.userId,tenantId:first.tenantId,aal2:false});
 await writeFile(path,'{invalid');
 await assert.rejects(api.pump(),/GRANTS_UNAVAILABLE/);
 assert.equal(journal.get(revoked.runId).state,'QUEUED');
 assert.equal(journal.get(unchanged.runId).state,'QUEUED');
 await publish(2,[grant(first,true),grant(second,true)]);
 await api.pump();
 assert.equal(journal.get(revoked.runId).result.executionStarted,false);
 assert.equal(resources.executionJob(revoked.runId).state,'BLOCKED');
 assert.equal(resources.executionJob(unchanged.runId).state,'COMPLETE');
 assert.equal(executions,1);
 const peek=new ApiResources(join(root,'resources.sqlite'));
 try{
  assert.throws(()=>peek.assertGrantSource(false),/Managed Identity grants required/);
  await publish(1,[grant(first),grant(second)]);
  await assert.rejects(openManagedApiGrants({path,workspaceRoot,resources:peek}),/rollback or conflict/);
 }finally{peek.close();}
});

test('a revoked session blocks its queued job while another login for the same account can still run',async t=>{
 let resources;
 const setup=await fixture(t,{mayDispatch:async authority=>resources.hasActiveSession(authority.sessionSha256)});
 const {api,journal}=setup;
 resources=setup.resources;
 resources.configureSessionRevocation(true);
 const account={...principal('tenant-a'),userId:'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',aal2:true};
 const original={...account,sessionSha256:'a'.repeat(64)};
 const second={...account,sessionSha256:'b'.repeat(64)};
 const queued=await api.submit(original,'fixture');
 const unaffected=await api.submit(second,'fixture');
 resources.revokeSession(original.sessionSha256);
 await api.pump();
 assert.equal(journal.get(queued.runId).result.executionStarted,false);
 assert.equal(journal.get(unaffected.runId).state,'VERIFIED');
 assert.equal(resources.executionAuthority(queued.runId).sessionSha256,original.sessionSha256);
});

test('a held job without verifiable evidence does not starve another reconciliation', async t=>{
 const {api,journal,resources,runtime}=await fixture(t,{creditMode:true,mayDispatch:async()=>true});
 const a=creditedPrincipal(),b=creditedPrincipal('tenant-b');
 activateCredits(resources,a.tenantId);
 activateCredits(resources,b.tenantId);
 const first=await api.submit(a,'fixture','first');
 const second=await api.submit(b,'fixture','second');
 for(const job of [first,second]){
  await journal.runNext({expectedRunId:job.runId,checkCapacity:()=>true});
  resources.blockExecution(job.runId,{unconfirmed:true});
 }
 assert.equal(resources.executionJob(first.runId).state,'NEEDS_RECONCILIATION');
 assert.equal(resources.executionJob(second.runId).state,'NEEDS_RECONCILIATION');
 const attempted=[];
 const read=runtime.readBundle;
 runtime.recover=async()=>{throw Error('Verified work must use its retained bundle');};
 runtime.readBundle=async id=>{attempted.push(id);return read(id);};
 runtime.verifyStored=async (_observation,job)=>job.runId===second.runId;
 await api.pump();
 await api.pump();
 assert.deepEqual(new Set(attempted),new Set([first.runId,second.runId]));
 assert.equal(resources.executionJob(first.runId).state,'NEEDS_RECONCILIATION');
 assert.equal(resources.executionJob(second.runId).state,'COMPLETE');
 assert.equal(resources.executionCreditUsage(a.tenantId).held,maximumGuestMilliseconds);
 assert.equal(resources.executionCreditUsage(a.tenantId).spent,0);
 assert.equal(resources.executionCreditUsage(b.tenantId).held,0);
 assert.equal(resources.executionCreditUsage(b.tenantId).spent,125);
 assert.equal(api.paused,true);
});


test('durable admission refuses mismatched authority tenants before binding or reserving credits',async t=>{
 const {resources}=await fixture(t,{creditMode:true,mayDispatch:async()=>true});
 const a=creditedPrincipal('tenant-a'),b=creditedPrincipal('tenant-b');
 activateCredits(resources,a.tenantId);activateCredits(resources,b.tenantId);
 const beforeA=resources.executionCreditUsage(a.tenantId),beforeB=resources.executionCreditUsage(b.tenantId);
 const jobId='cross-tenant-authority';
 const admission={jobId,tenant:a.tenantId,expiresAt:Date.now()+60000,credit:{requestId:'tenant-bound-request',project:profile.project,revision:profile.revisionSha256}};
 assert.throws(()=>resources.bindExecution({...admission,authority:b}),/Invalid execution authorization/);
 assert.throws(()=>resources.bindExecution({...admission,authority:{userId:a.userId,aal2:true}}),/Invalid execution authorization/);
 assert.equal(resources.executionJob(jobId),null);
 assert.equal(resources.owns('execution',jobId,a.tenantId),false);
 assert.deepEqual(resources.executionCreditUsage(a.tenantId),beforeA);
 assert.deepEqual(resources.executionCreditUsage(b.tenantId),beforeB);
 assert.equal(resources.bindExecution({...admission,authority:a}),jobId);
 assert.deepEqual(resources.executionAuthority(jobId),{userId:a.userId,tenantId:a.tenantId,aal2:true});
});

test('reviewed capability reporting exposes only registered runtime profiles with tenant and project read grants',async t=>{
 const {api:original,journal,resources}=await fixture(t);
 await original.stop();
 const enroll=(id,project,tenantId)=>({id,project,tenantId,revisionSha256:'a'.repeat(64),privatePath:'/protected/fixture'});
 const entries=[enroll('suite','fixture'),enroll('submission-private','private','tenant-a'),
  enroll('other','other'),enroll('missing','missing')];
 const runtime={profiles:entries.slice(0,3).map(p=>({id:p.id,definitionSha256:'b'.repeat(64),
  execute:async()=>{throw Error('catalog must not execute');},verify:async()=>true}))};
 const api=createExecutionApi({journal,resources,runtime,profiles:entries,checkCapacity:async()=>true,schedule:()=>{}});
 const a={...principal('tenant-a'),projects:['fixture','private','missing']};
 const b={...a,tenantId:'tenant-b'};
 const catalog=api.catalog(a);
 assert.deepEqual(catalog.profiles.map(p=>p.project),['fixture','private']);
 assert.deepEqual(api.catalog(b).profiles.map(p=>p.project),['fixture']);
 assert.deepEqual(api.catalog({...a,projects:[]}).profiles,[]);
 assert.throws(()=>api.catalog({...a,permissions:['runs:submit']}),/ACCESS_DENIED/);
 assert.ok(catalog.profiles.every(p=>p.runStatus==='NOT_EXECUTED'&&!Object.hasOwn(p,'privatePath')&&!Object.hasOwn(p,'tenantId')));
 assert.equal(catalog.productionReady,false);
 assert.equal(catalog.deploymentAuthorized,false);
 assert.deepEqual(journal.historyPage().entries,[]);
 await api.stop();
});

test('a live controller fences startup recovery until its process actually exits', {timeout:10000}, async t => {
 const {api,root,journal,resources,runtime}=await fixture(t);
 const a=principal('tenant-a');
 const job=await api.submit(a,'fixture');
 await api.stop();

 const module=new URL('../src/durable-execution.js',import.meta.url).href;
 const child=spawn(process.execPath,['--input-type=module','-e',`
  import {DurableExecution} from ${JSON.stringify(module)};
  const profile=${JSON.stringify(profile)};
  const journal=new DurableExecution(process.argv[1],{profiles:[{...profile,verify:async()=>true,
   execute:async()=>{console.log('running'); await new Promise(resolve=>setTimeout(resolve,5000));}}]});
  const release=journal.acquireSupervisor();
  try{await journal.runNext({checkCapacity:()=>true});}finally{release();journal.close();}
 `,join(root,'journal.sqlite')],{stdio:['ignore','pipe','pipe']});
 const exit=once(child,'exit');
 t.after(async()=>{if(child.exitCode===null&&child.signalCode===null)child.kill('SIGKILL');await exit;});
 const started=Promise.race([
  once(child.stdout,'data').then(([bytes])=>String(bytes)),
  exit.then(([code])=>{throw Error('Controller exited: '+code);}),
 ]);
 assert.equal((await started).trim(),'running');
 assert.equal(journal.get(job.runId).state,'RUNNING');
 const deps={journal,resources,runtime,profiles:[profile],checkCapacity:()=>true,schedule:()=>{}};
 assert.throws(()=>createExecutionApi(deps),/Execution coordinator lock unavailable/);
 assert.throws(()=>createExecutionApi(deps),/Execution coordinator lock unavailable/);
 assert.equal(journal.get(job.runId).state,'RUNNING');
 assert.equal(resources.executionJob(job.runId).state,'PENDING');

 assert.equal(child.kill('SIGKILL'),true);
 assert.equal((await exit)[1],'SIGKILL');
 const recovered=createExecutionApi(deps);
 try{
  assert.equal(journal.get(job.runId).result.reason,'INTERRUPTED_EXECUTION_REQUIRES_REVIEW');
  assert.equal(recovered.paused,true);
  await assert.rejects(recovered.submit(a,'fixture'),/EXECUTION_PAUSED/);
  await recovered.pump();
  assert.equal(journal.get(job.runId).state,'BLOCKED');
  assert.equal(journal.historyPage().entries.length,1);
 }finally{await recovered.stop();}
});

test('shutdown fences admission waiting for capacity before supervisor takeover', async t => {
 let reached,allow;
 const waiting=new Promise(resolve=>{reached=resolve;});
 const capacity=new Promise(resolve=>{allow=resolve;});
 const {api,journal,resources,runtime}=await fixture(t,{checkCapacity:()=>{reached();return capacity;}});
 const staged=api.submit(principal('tenant-a'),'fixture');
 await waiting;
 await api.stop();
 const restarted=createExecutionApi({journal,resources,runtime,profiles:[profile],checkCapacity:()=>true,schedule:()=>{}});
 try{
  allow(true);
  await assert.rejects(staged,/EXECUTION_PAUSED/);
  assert.deepEqual(journal.historyPage().entries,[]);
  const job=await restarted.submit(principal('tenant-a'),'fixture');
  assert.equal(job.state,'QUEUED');
 }finally{await restarted.stop();}
});

test('non-boolean reviewer responses cannot release reservations or publish evidence',async t=>{
 const {api,resources,runtime}=await fixture(t);
 const a=principal('tenant-a');
 const job=await api.submit(a,'fixture');
 runtime.verifyStored=async()=>({verified:false});
 await api.pump();
 assert.equal(resources.executionJob(job.runId).state,'NEEDS_RECONCILIATION');
 assert.equal((await api.get(a,job.runId)).state,'BLOCKED');
});

test('reviewed approval binds tenant, user, revision, VM definition and credit reservation before admission',async t=>{
 const registered={...profile,execute:async()=>{},verify:async()=>true};
 const {api,resources,journal}=await fixture(t,{runtime:{profiles:[registered]},creditMode:true,mayDispatch:async()=>true});
 const a=creditedPrincipal();
 activateCredits(resources);
 const offer=api.catalog(a).profiles[0];
 assert.equal(offer.maximumCreditHold,maximumGuestMilliseconds);
 assert.equal(offer.cpus,1);
 assert.equal(offer.memoryMiB,1024);
 assert.equal(offer.testTimeoutMs,30000);
 const submit=(who=a,key=offer.approvalSha256)=>api.submit(who,'fixture','request',key);
 for(const who of [{...a,userId:'other'},creditedPrincipal('tenant-b')]){
  await assert.rejects(submit(who),/EXECUTION_APPROVAL_CHANGED/);
 }
 await assert.rejects(submit({...a,permissions:['runs:submit']}),/ACCESS_DENIED/);
 await assert.rejects(submit(a,''),/EXECUTION_APPROVAL_CHANGED/);
 registered.definitionSha256='c'.repeat(64);
 await assert.rejects(submit(),/EXECUTION_APPROVAL_CHANGED/);
 assert.equal(resources.executionCreditUsage(a.tenantId).held,0);
 assert.deepEqual(journal.historyPage().entries,[]);
 registered.definitionSha256=profile.definitionSha256;
 const admitted=await submit();
 assert.equal((await submit()).runId,admitted.runId);
 registered.definitionSha256='c'.repeat(64);
 await assert.rejects(submit(a,api.catalog(a).profiles[0].approvalSha256),/EXECUTION_APPROVAL_CHANGED/);
 assert.equal(resources.executionCreditUsage(a.tenantId).held,maximumGuestMilliseconds);
 assert.equal(journal.historyPage().entries.length,1);
});

test('metered denial and simultaneous retries leave only the admitted journal row',async t=>{
 const {api,journal,resources}=await fixture(t,{creditMode:true,mayDispatch:async()=>true});
 const a=creditedPrincipal();
 for(let i=0;i<4;i++)await assert.rejects(api.submit(a,'fixture','denied-'+i),/EXECUTION_ENTITLEMENT_REQUIRED/);
 activateCredits(resources,'underfunded',{credits:maximumGuestMilliseconds-1});
 activateCredits(resources,'capped',{cap:maximumGuestMilliseconds-1});
 for(const tenant of ['underfunded','capped']){
  await assert.rejects(api.submit(creditedPrincipal(tenant),'fixture','denied'),/EXECUTION_CREDIT_LIMIT/);
  assert.equal(resources.executionCreditUsage(tenant).held,0);
 }
 assert.deepEqual(journal.historyPage().entries,[]);
 activateCredits(resources);
 const jobs=await Promise.all(Array.from({length:12},()=>api.submit(a,'fixture','same-request')));
 assert.equal(new Set(jobs.map(job=>job.runId)).size,1);
 await assert.rejects(api.submit(a,'fixture','other'),/EXECUTION_CREDIT_LIMIT/);
 assert.deepEqual(journal.historyPage().entries.map(job=>job.runId),[jobs[0].runId]);
 assert.equal(resources.executionCreditUsage(a.tenantId).held,maximumGuestMilliseconds);
 assert.equal(resources.pendingExecutions().length,1);
});

test('metered queue, storage and daily limits precede journal writes and roll back provisional holds',async t=>{
 const {api,resources,journal,root}=await fixture(t,{creditMode:true,mayDispatch:async()=>true});
 const a=creditedPrincipal();
 activateCredits(resources);
 const state=new DatabaseSync(join(root,'resources.sqlite'));
 t.after(()=>state.close());
 const rejected=async(pattern)=>{
  await assert.rejects(api.submit(a,'fixture','budget'),pattern);
  assert.deepEqual(journal.historyPage().entries,[]);
  assert.equal(resources.executionCreditUsage(a.tenantId).held,0);
  assert.deepEqual(resources.executionCreditUsage(a.tenantId).latestExecutions,[]);
  assert.equal(state.prepare('SELECT COUNT(*) AS n FROM api_ownership WHERE tenant=?').get(a.tenantId).n,0);
 };
 // Fill the real coordinator-wide queue using other tenants.
 for(let group=0;group<5;group++){
  const tenant='other-'+group;
  const authority=creditedPrincipal(tenant);
  const {entitlement}=activateCredits(resources,tenant,{credits:maximumGuestMilliseconds*20});
  resources.applyExecutionCreditEvent({...entitlement,id:tenant+'-expanded',generation:2,simultaneous:20});
  for(let i=0;i<20;i++)resources.bindExecution({
   jobId:tenant+'-'+i,tenant,authority,expiresAt:Date.now()+60000,
   credit:{requestId:'request-'+i,project:'fixture',revision:profile.revisionSha256},
  });
 }
 await rejected(/QUEUE_BUDGET/);
 resources.blockExecution('other-0-0');
 // Seed retained storage from an earlier UTC day without using today's attempts.
 resources.reserveRun(a.tenantId,{now:0,reserveBytes:128*1024*1024});
 await rejected(/STORAGE_BUDGET/);
 const b=creditedPrincipal('daily');
 activateCredits(resources,b.tenantId);
 for(let i=0;i<20;i++)resources.reserveRun(b.tenantId);
 await assert.rejects(api.submit(b,'fixture','daily'),/RUN_BUDGET/);
 assert.equal(resources.executionCreditUsage(b.tenantId).held,0);
 assert.deepEqual(journal.historyPage().entries,[]);
});

test('failed metered journal allocation rolls back credits, ownership and run attempts before retry',async t=>{
 const {api,resources,journal,root}=await fixture(t,{creditMode:true,mayDispatch:async()=>true});
 const a=creditedPrincipal();
 activateCredits(resources);
 const submit=journal.submit.bind(journal);
 journal.submit=()=>{throw Error('Fixture journal failure');};
 await assert.rejects(api.submit(a,'fixture','retry'),/Fixture journal failure/);
 const state=new DatabaseSync(join(root,'resources.sqlite'));
 try{
  for(const table of ['api_run_days','api_run_reservations','api_credit_jobs','api_ownership','api_execution_jobs']){
   assert.equal(state.prepare('SELECT COUNT(*) AS n FROM '+table).get().n,0,table);
  }
 }finally{state.close();}
 assert.equal(resources.executionCreditUsage(a.tenantId).held,0);
 journal.submit=submit;
 const admitted=await api.submit(a,'fixture','retry');
 assert.deepEqual(journal.historyPage().entries.map(job=>job.runId),[admitted.runId]);
 assert.equal(resources.executionCreditUsage(a.tenantId).held,maximumGuestMilliseconds);
});

test('metered allocation requires a transaction and never calls the allocator on replay or conflict',async t=>{
 const {root,resources}=await fixture(t,{creditMode:true,mayDispatch:async()=>true});
 const authority=creditedPrincipal(),tenant=authority.tenantId;
 const credit={requestId:'same-request',project:profile.project,revision:profile.revisionSha256};
 const options={credit,tenant,authority,expiresAt:Date.now()+60000};
 activateCredits(resources);
 const database=new DatabaseSync(join(root,'resources.sqlite'));
 try{
  const ledger=new ExecutionCredits(database);
  assert.throws(()=>ledger.reserve(tenant,()=>assert.fail('unprotected allocation'),credit,Date.now()),/requires a transaction/);
  assert.equal(resources.executionCreditUsage(tenant).held,0);
 }finally{database.close();}
 assert.throws(()=>resources.bindExecution({...options,createJobId:()=>null}),/Invalid execution job identity/);
 assert.equal(resources.executionCreditUsage(tenant).held,0);
 const jobId=randomUUID();
 assert.equal(resources.bindExecution({...options,jobId}),jobId);
 const createJobId=()=>assert.fail('idempotency check must precede allocation');
 assert.equal(resources.bindExecution({...options,createJobId}),jobId);
 assert.throws(()=>resources.bindExecution({...options,createJobId,credit:{...credit,revision:'d'.repeat(64)}}),/EXECUTION_REQUEST_CONFLICT/);
 assert.equal(resources.executionCreditUsage(tenant).held,maximumGuestMilliseconds);
 assert.equal(resources.pendingExecutions().length,1);
});

test('recent execution references recheck ownership and grants and never publish a result',async t=>{
 const {api,journal,resources}=await fixture(t);
 const a=principal('tenant-a'),b=principal('tenant-b');
 const first=await api.submit(a,'fixture');
 await api.pump();
 const second=await api.submit(a,'fixture');
 api.cancel(a,second.runId);
 await api.submit(b,'fixture');
 const orphan=journal.submit({profileId:profile.id,revisionSha256:profile.revisionSha256});
 resources.bind('execution',orphan.runId,a.tenantId);
 const response=api.recent(a);
 assert.equal(response.scope,'RECENT_EXECUTION_REFERENCES');
 assert.equal(response.productionReady,false);
 assert.equal(response.deploymentAuthorized,false);
 assert.deepEqual(response.jobs,[second,first].map(({runId})=>({
  runId,project:profile.project,profileId:profile.id,definitionSha256:profile.definitionSha256,
  revisionSha256:profile.revisionSha256
 })));
 assert.deepEqual(api.recent({...a,projects:[]}).jobs,[]);
 assert.deepEqual(api.recent(principal('tenant-c')).jobs,[]);
 assert.throws(()=>api.recent({...a,permissions:['runs:submit']}),/ACCESS_DENIED/);
 assert.throws(()=>api.recent({...a,tenantId:null}),/ACCESS_DENIED/);
 assert.equal((await api.get(a,response.jobs[1].runId)).result.observation.status,'FAILED');
});

test('recent references bound the tenant window before journal lookup and skip unpublished requests',async t=>{
 const {api,journal,resources,root}=await fixture(t);
 const a=principal('tenant-a');
 const ids=[];
 const db=new DatabaseSync(join(root,'resources.sqlite'));
 try {
  const insert=db.prepare('INSERT INTO api_execution_jobs(job_id,reservation_id,expires,state,created) VALUES (?,?,?,?,?)');
  for(let i=0;i<53;i++){
   const {runId}=journal.submit({profileId:profile.id,revisionSha256:profile.revisionSha256});
   resources.bind('execution',runId,a.tenantId);
   insert.run(runId,randomUUID(),Date.now()+10000,i===52?'PREPARED':'COMPLETE',Date.now());
   ids.unshift(runId);
   resources.bind('execution',randomUUID(),'other');
  }
 } finally {db.close();}
 assert.deepEqual(api.recent(a).jobs.map(j=>j.runId),ids.slice(1,50));
});
for(const point of ['before journal insert','after journal insert','after publishing']){
 test('metered coordinator restart '+point+' recovers one approved execution',async t=>{
  let executions=0;
  const {api,root,journal,resources,runtime}=await fixture(t,{creditMode:true,mayDispatch:()=>true,
   execute:async c=>{executions++;return {...c,evidenceId:c.runId,status:'FAILED'};}});
  const a={...creditedPrincipal(),sessionSha256:'d'.repeat(64)};
  activateCredits(resources);
  await api.stop();
  const module=name=>JSON.stringify(new URL('../src/'+name+'.js',import.meta.url).href);
  // Exit without unwinding the SQLite writer or releasing the supervisor.
  const crash=spawnSync(process.execPath,['--input-type=module','-e',`
   import {DurableExecution} from ${module('durable-execution')};
   import {ApiResources} from ${module('api-resources')};
   import {createExecutionApi} from ${module('execution-api')};
   const profile=${JSON.stringify(profile)},point=${JSON.stringify(point)};
   const journal=new DurableExecution(process.argv[1],{profiles:[{...profile,
    execute:async()=>process.exit(95),verify:async()=>true}]});
   const resources=new ApiResources(process.argv[2]);
   const api=createExecutionApi({journal,resources,runtime:{},profiles:[profile],checkCapacity:()=>true,
    creditMode:true,mayDispatch:()=>true,schedule:()=>{}});
   const submit=journal.submit.bind(journal);
   journal.submit=options=>{
    if(point==='before journal insert')process.exit(91);
    const job=submit(options);
    if(point==='after journal insert')process.exit(92);
    return job;
   };
   await api.submit(${JSON.stringify(a)},'fixture','resume');
   process.exit(93);
  `,join(root,'journal.sqlite'),join(root,'resources.sqlite')],{encoding:'utf8',timeout:10000});
  assert.equal(crash.status,point==='before journal insert'?91:point==='after journal insert'?92:93,crash.stderr);
  const usage=()=>resources.executionCreditUsage(a.tenantId);
  const id=usage().latestExecutions[0].jobId;
  assert.equal(usage().held,maximumGuestMilliseconds);
  assert.equal(usage().latestExecutions.length,1);
  assert.equal(resources.owns('execution',id,a.tenantId),true);
  assert.equal(resources.executionJob(id).state,point==='after publishing'?'PENDING':'PREPARED');
  assert.equal(resources.pendingExecutions().length,point==='after publishing'?1:0);
  assert.equal(journal.historyPage().entries.length,point==='before journal insert'?0:1);
  const restarted=createExecutionApi({journal,resources,runtime,profiles:[profile],checkCapacity:()=>true,
   creditMode:true,mayDispatch:authority=>authority.sessionSha256===a.sessionSha256,schedule:()=>{}});
  try{
   assert.deepEqual(resources.preparedExecutions(),[]);
   assert.equal(resources.executionJob(id).state,'PENDING');
   assert.equal((await restarted.submit(a,'fixture','resume')).runId,id);
   assert.equal(executions,0);
   await restarted.pump();
   await restarted.pump();
   assert.equal(executions,1);
   assert.equal(usage().held,0);
   assert.equal(usage().spent,125);
   assert.equal(resources.executionJob(id).state,'COMPLETE');
   assert.deepEqual(journal.historyPage().entries.map(entry=>entry.runId),[id]);
  }finally{await restarted.stop();}
 });
}

test('prepared holds remain fenced across cancellation, expiry and a torn cancellation response',async t=>{
 let clock=Date.now(),executions=0;
 const {api,resources,journal}=await fixture(t,{creditMode:true,mayDispatch:()=>true,
  now:()=>clock,execute:async()=>{executions++;}});
 const a=creditedPrincipal();
 activateCredits(resources);
 for(const point of ['cancel','torn','expired']){
  const publish=resources.publishPrepared.bind(resources);
  resources.publishPrepared=()=>{throw Error('Fixture deferred publish');};
  await assert.rejects(api.submit(a,'fixture',point),/Fixture deferred publish/);
  resources.publishPrepared=publish;
  const [{jobId}]=resources.preparedExecutions();
  const {reservationId}=resources.executionJob(jobId);
  assert.equal(api.cancel(creditedPrincipal('tenant-b'),jobId),null);
  assert.throws(()=>api.cancel({...a,projects:[]},jobId),/ACCESS_DENIED/);
  assert.throws(()=>resources.completeRun(reservationId,{jobId,bytes:1,consumed:1,runId:'not-executed'}),/Execution job unavailable/);
  await assert.rejects(api.get(a,jobId),/EXECUTION_RECONCILIATION_REQUIRED/);
  assert.equal(journal.get(jobId),null);
  if(point==='cancel')assert.equal(api.cancel(a,jobId).status,'CANCELLED_BEFORE_EXECUTION');
  if(point==='torn'){
   const cancel=journal.cancel.bind(journal);
   journal.cancel=id=>{cancel(id);throw Error('Fixture torn cancellation');};
   assert.throws(()=>api.cancel(a,jobId),/Fixture torn cancellation/);
   journal.cancel=cancel;
   assert.equal(resources.executionJob(jobId).state,'PREPARED');
   assert.equal(journal.get(jobId).state,'BLOCKED');
  }
  if(point==='expired')clock+=245000;
  await api.pump();
  const retry=await api.submit(a,'fixture',point);
  assert.equal(retry.runId,jobId);
  assert.equal(retry.state,'BLOCKED');
  assert.equal(resources.executionJob(jobId).state,'BLOCKED');
  assert.equal(journal.get(jobId).result.executionStarted,false);
  assert.equal(resources.executionCreditUsage(a.tenantId).held,0);
  assert.equal(resources.executionCreditUsage(a.tenantId).spent,0);
  assert.equal(executions,0);
 }
});

test('prepared replay rejects changed context and never adopts an unrelated journal entry',async t=>{
 const {api,resources,journal,root}=await fixture(t,{creditMode:true,mayDispatch:()=>true});
 const a=creditedPrincipal();
 activateCredits(resources);
 const submit=journal.submit.bind(journal);
 journal.submit=options=>{submit(options);throw Error('Fixture post-insert failure');};
 await assert.rejects(api.submit(a,'fixture','interrupted'),/Fixture post-insert failure/);
 journal.submit=submit;
 const [{jobId}]=resources.preparedExecutions();
 const db=new DatabaseSync(join(root,'resources.sqlite'));
 try{
  db.exec("UPDATE api_execution_authority SET user_id='another-user'");
  await assert.rejects(api.pump(),/Prepared admission changed/);
  db.prepare("UPDATE api_execution_authority SET user_id=?").run(a.userId);
 }finally{db.close();}
 const changed=new DatabaseSync(join(root,'journal.sqlite'));
 try{
  changed.prepare('UPDATE execution_runs SET revision=?').run('e'.repeat(64));
  await assert.rejects(api.submit(a,'fixture','interrupted'),/Prepared execution context mismatch/);
  await assert.rejects(api.pump(),/Prepared execution context mismatch/);
  assert.equal(resources.pendingExecutions().length,0);
  assert.equal(resources.executionCreditUsage(a.tenantId).held,maximumGuestMilliseconds);
  assert.equal(journal.historyPage().entries.length,1);
  changed.prepare('UPDATE execution_runs SET revision=?').run(profile.revisionSha256);
 }finally{changed.close();}
 assert.equal((await api.submit(a,'fixture','interrupted')).runId,jobId);
 assert.equal(resources.executionJob(jobId).state,'PENDING');
 assert.equal(journal.historyPage().entries.length,1);
 await api.pump();
 assert.equal(resources.executionJob(jobId).state,'COMPLETE');
});

test('prepared restart requires the original profile and rechecks current dispatch grants',async t=>{
 let executions=0;
 const {api,journal,resources,runtime}=await fixture(t,{creditMode:true,mayDispatch:()=>true,
  execute:async()=>{executions++;}});
 activateCredits(resources);
 const publish=resources.publishPrepared.bind(resources);
 resources.publishPrepared=()=>{throw Error('Fixture deferred publish');};
 await assert.rejects(api.submit(creditedPrincipal(),'fixture','revocation'),/Fixture deferred publish/);
 resources.publishPrepared=publish;
 const [{jobId}]=resources.preparedExecutions();
 await api.stop();
 const deps={journal,resources,runtime,checkCapacity:()=>true,schedule:()=>{},creditMode:true,mayDispatch:()=>false};
 assert.throws(()=>createExecutionApi({...deps,profiles:[{...profile,revisionSha256:'f'.repeat(64)}]}),
  /Prepared profile unavailable/);
 assert.equal(journal.get(jobId),null);
 assert.equal(resources.executionJob(jobId).state,'PREPARED');
 const recovered=createExecutionApi({...deps,profiles:[profile]});
 try{
  await recovered.pump();
  assert.equal(executions,0);
  assert.equal(resources.executionJob(jobId).state,'BLOCKED');
  assert.equal(journal.get(jobId).result.executionStarted,false);
  assert.equal(resources.executionCreditUsage('tenant-a').held,0);
 }finally{await recovered.stop();}
});

test('prepared journal insertion refuses to replay a completed run or an uncertain interruption',async t=>{
 let release,started,interrupted=false;
 const executing=new Promise(resolve=>{started=resolve;});
 const hold=new Promise(resolve=>{release=resolve;});
 const {api,journal}=await fixture(t,{execute:async c=>{
  if(interrupted){started();await hold;}
  return {...c,evidenceId:c.runId,status:'FAILED'};
 }});
 const options={profileId:profile.id,revisionSha256:profile.revisionSha256,expectedDefinitionSha256:profile.definitionSha256};
 for(const cancel of [false,true]){
  interrupted=cancel;
  const {runId}=journal.prepareSubmission(options);
  const prepared={...options,preparedRunId:runId};
  journal.submit(prepared);
  assert.equal(journal.submit(prepared).runId,runId);
  assert.throws(()=>journal.submit({...prepared,planCycle:{}}),/Invalid prepared execution/);
  const run=journal.runNext({expectedRunId:runId,checkCapacity:()=>true});
  if(cancel){
   await executing;
   try{
    assert.equal(journal.get(runId).state,'RUNNING');
    assert.throws(()=>journal.submit(prepared),/Prepared execution context mismatch/);
    assert.equal(journal.cancel(runId).status,'CANCEL_REQUESTED');
   }finally{release();}
  }
  await run;
  assert.equal(journal.get(runId).state,cancel?'BLOCKED':'VERIFIED');
  assert.throws(()=>journal.submit(prepared),/Prepared execution context mismatch/);
 }
 assert.equal(journal.historyPage().entries.length,2);
 await api.stop();
});

test('a damaged aggregate hold cannot publish, release, dispatch or settle even if each individual reservation fits',async t=>{
 let calls=0;
 const {api,resources,root}=await fixture(t,{creditMode:true,mayDispatch:()=>true,execute:async()=>{calls++;}});
 const a=creditedPrincipal(),tenant=a.tenantId;
 activateCredits(resources);
 resources.applyExecutionCreditEvent({id:'increase-concurrency',tenant,kind:'ENTITLEMENT',generation:2,
  expires:Date.now()+900000,spendLimit:500000,simultaneous:2});
 const first=await api.submit(a,'fixture','first');
 const second=randomUUID();
 resources.bindExecution({jobId:second,tenant,authority:a,expiresAt:Date.now()+60000,
  credit:{requestId:'second',project:'fixture',revision:profile.revisionSha256},
  preparation:{...profile,profileId:profile.id,runId:second}});
 const db=new DatabaseSync(join(root,'resources.sqlite'));
 try{
  db.prepare('UPDATE api_credit_accounts SET held=? WHERE tenant=?').run(maximumGuestMilliseconds,tenant);
  const unavailable=/EXECUTION_CREDIT_RECONCILIATION_REQUIRED|Prepared admission unavailable/;
  assert.throws(()=>resources.hasExecutionEntitlement(tenant,Date.now()),unavailable);
  assert.throws(()=>resources.executionCreditUsage(tenant),unavailable);
  await assert.rejects(api.pump(),unavailable);
  assert.equal(calls,0);
  assert.equal(resources.executionJob(second).state,'PREPARED');
  assert.throws(()=>resources.blockExecution(first.runId),unavailable);
  const {reservationId,state}=resources.executionJob(first.runId);
  assert.equal(state,'PENDING');
  assert.throws(()=>resources.completeRun(reservationId,{runId:'example',jobId:first.runId,bytes:5,consumed:1}),unavailable);
  assert.equal(resources.executionJob(first.runId).state,'PENDING');
  assert.equal(db.prepare("SELECT count(*) AS n FROM api_credit_jobs WHERE state='HELD'").get().n,2);
  db.prepare('UPDATE api_credit_accounts SET held=? WHERE tenant=?').run(2*maximumGuestMilliseconds,tenant);
  api.cancel(a,first.runId);
  api.cancel(a,second);
  await api.pump();
  assert.equal(calls,0);
  assert.equal(resources.executionCreditUsage(tenant).held,0);
 }finally{db.close();}
});

test('a missing credit account or reservation cannot silently release or charge an owned job',async t=>{
 const {api,resources,root}=await fixture(t,{creditMode:true,mayDispatch:()=>true});
 const a=creditedPrincipal();
 activateCredits(resources);
 const job=await api.submit(a,'fixture','first');
 const db=new DatabaseSync(join(root,'resources.sqlite'));
 try{
  for(const table of ['api_credit_accounts','api_credit_jobs','api_ownership']){
   db.exec('CREATE TEMP TABLE saved AS SELECT * FROM '+table);
   db.exec('DELETE FROM '+table);
   const {reservationId}=resources.executionJob(job.runId);
   assert.throws(()=>resources.completeRun(reservationId,{runId:'example',jobId:job.runId,bytes:1,consumed:1}));
   assert.throws(()=>resources.blockExecution(job.runId));
   assert.equal(resources.executionJob(job.runId).state,'PENDING');
   db.exec('INSERT INTO '+table+' SELECT * FROM saved; DROP TABLE saved');
  }
  api.cancel(a,job.runId);
  assert.equal(resources.executionCreditUsage(a.tenantId).held,0);
 }finally{db.close();}
});

test('approved profiles sharing one project require exact selection, distinct approval and metered request binding',async t=>{
 const root=await mkdtemp(join(tmpdir(),'execution-multi-profile-'));t.after(()=>rm(root,{recursive:true,force:true}));
 const entries=[{...profile,id:'suite-a',tenantId:'tenant-a'},{...profile,id:'suite-b',tenantId:'tenant-a',definitionSha256:'c'.repeat(64)}];
 const runtime={profiles:entries.map(p=>({...p,execute:async c=>({...c,evidenceId:c.runId,status:'FAILED'}),verify:async()=>true})),verifyStored:async()=>true,readBundle:async id=>({report:{id:'report-'+id,execution:{guestMilliseconds:125}}})};
 const resources=new ApiResources(join(root,'resources.sqlite'));
 const journal=new DurableExecution(join(root,'journal.sqlite'),{profiles:runtime.profiles});
 const config={journal,runtime,resources,profiles:entries,creditMode:true,mayDispatch:async()=>true,checkCapacity:async()=>true,schedule:()=>{}};
 let api=createExecutionApi(config);
 const a=creditedPrincipal(),b=creditedPrincipal('tenant-b');
 try{
  activateCredits(resources);
  const catalog=api.catalog(a);assert.deepEqual(catalog.profiles.map(p=>p.profileId),['suite-a','suite-b']);
  assert.deepEqual(api.catalog(b).profiles,[]);
  const [left,right]=catalog.profiles;
  await assert.rejects(api.submit(a,'fixture','ambiguous'),/EXECUTION_PROFILE_REQUIRED/);
  await assert.rejects(api.submit(a,'fixture','missing-approval',undefined,'suite-a'),/EXECUTION_APPROVAL_REQUIRED/);
  await assert.rejects(api.submit(a,'fixture','wrong-approval',left.approvalSha256,'suite-b'),/EXECUTION_APPROVAL_CHANGED/);
  await assert.rejects(api.submit(b,'fixture','foreign',left.approvalSha256,'suite-a'),/ACCESS_DENIED/);
  assert.equal(journal.historyPage().entries.length,0);
  const first=await api.submit(a,'fixture','shared-request',left.approvalSha256,'suite-a');
  assert.equal(first.profileId,'suite-a');
  assert.equal((await api.submit(a,'fixture','shared-request',left.approvalSha256,'suite-a')).runId,first.runId);
  await assert.rejects(api.submit(a,'fixture','shared-request',right.approvalSha256,'suite-b'),/EXECUTION_REQUEST_CONFLICT/);
  assert.throws(()=>resources.findCreditExecution(a.tenantId,{requestId:'shared-request',project:'fixture',revision:profile.revisionSha256,profileId:'suite-b',definitionSha256:right.definitionSha256}),/EXECUTION_REQUEST_CONFLICT/);
  assert.equal(resources.executionCreditUsage(a.tenantId).held,maximumGuestMilliseconds);
  await api.pump();assert.equal((await api.get(a,first.runId)).state,'VERIFIED');
  await api.stop();api=createExecutionApi(config);
  const second=await api.submit(a,'fixture','second-request',right.approvalSha256,'suite-b');
  assert.equal(second.profileId,'suite-b');assert.notEqual(first.runId,second.runId);
  await api.pump();assert.equal((await api.get(a,second.runId)).state,'VERIFIED');
  assert.equal(resources.executionCreditUsage(a.tenantId).spent,250);
  assert.equal(resources.executionCreditUsage(a.tenantId).held,0);
  assert.deepEqual(api.recent(a).jobs.map(j=>j.profileId),['suite-b','suite-a']);
  const race=await Promise.allSettled([api.submit(a,'fixture','racing-request',left.approvalSha256,'suite-a'),api.submit(a,'fixture','racing-request',right.approvalSha256,'suite-b')]);
  assert.equal(race.filter(r=>r.status==='fulfilled').length,1);
  assert.match(race.find(r=>r.status==='rejected').reason.message,/EXECUTION_REQUEST_CONFLICT/);
  const admitted=race.find(r=>r.status==='fulfilled').value;
  assert.equal(resources.executionCreditUsage(a.tenantId).held,maximumGuestMilliseconds);
  api.cancel(a,admitted.runId);
  assert.equal(resources.executionCreditUsage(a.tenantId).held,0);
 }finally{await api.stop();journal.close();resources.close();}
});
