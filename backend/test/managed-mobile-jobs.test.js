import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm} from 'node:fs/promises';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {DatabaseSync} from 'node:sqlite';
import {MobileJobs,MobileAdmissionError,runMobileJob} from '../src/mobile-jobs.js';
import {AccessError} from '../src/api-access.js';
import {RackCoordinator} from '../src/rack-coordinator.js';
import {createRackTransport,createRackClient} from '../src/rack-transport.js';
import {mobileFixture} from './fixtures/mobile-queue.mjs';

const tenantId='internal-tenant',project='internal-project';
const owner={tenantId,userId:'primary-user',projects:[project],local:false,
 permissions:['mobile:read','mobile:submit'],aal2:true,sessionSha256:'c'.repeat(64),expiresAt:60000};
const other={...owner,userId:'secondary-user'};
const foreign={...owner,tenantId:'foreign-tenant'};
const host='registered-host';
const reviewed={status:'EVIDENCE_REVIEWED',rackReleased:true};
const request=n=>n.toString(16).padStart(32,'0');
const rejectsWith=(status,code)=>error=>error instanceof MobileAdmissionError&&error.status===status&&error.code===code;
const hidden=value=>assert.doesNotMatch(JSON.stringify(value),/internal-|foreign-|primary-user|secondary-user|tenantId|project|sessionSha256|requestId|receipt|authority|expiresAt/);
function edit(path,sql,...values){
 const db=new DatabaseSync(path);
 try{return db.prepare(sql).all(...values);}finally{db.close();}
}
async function setup(t,{platform='android',authorize=async()=>true,tenantLimit,challenge}={}){
 const root=await mkdtemp(join(tmpdir(),'managed-mobile-'));
 const fixture=mobileFixture(t,root,'smoke',platform);
 const profile={...fixture.options.profiles[0],tenantId,project};
 const profiles=[profile,{...profile,id:'second'},{...profile,id:'different',project:'other-project'},
  {...profile,id:'isolated',tenantId:foreign.tenantId}];
 const path=join(root,'jobs.db');
 let now=1000;
 const clock=()=>now;
 const calls=[];
 const options={...fixture.options,profiles,clock,
  issueChallenge:challenge?context=>challenge(context,fixture.options.issueChallenge):fixture.options.issueChallenge,
  managed:{tenantLimit,mayDispatch:async(authority,project)=>{
   calls.push({authority,project});
   return authorize(authority,project,calls.length);
  }}};
 const rack=new RackCoordinator(join(root,'rack.db'),{clock});
 rack.heartbeatHost(host,[{id:'device',platform,ready:true}]);
 const f={jobs:new MobileJobs(path,options),platform,root,rack,profile,options,path,calls,execute:fixture.execute,
  worker:{host,platform},advance:ms=>{now+=ms;},
  stop(){f.jobs?.close();f.jobs=null;},
  restart(change={}){f.stop();f.jobs=new MobileJobs(path,{...options,...change});return f.jobs;},
  approval(n=1,p=owner,profileId='smoke'){
   const {definitionSha256}=f.jobs.managedCatalog(p).profiles.find(entry=>entry.profileId===profileId);
   return {profileId,definitionSha256,requestId:request(n)};
  },
  submit(n=1){return f.jobs.submitManaged(owner,f.approval(n));},
  state(job){return f.jobs.getManaged(owner,job.jobId)?.state;},
 };
 t.after(async()=>{f.stop();rack.close();await rm(root,{recursive:true,force:true});});
 return f;
}

test('managed profiles require the original tenant, project grant and explicit approved request',async t=>{
 const f=await setup(t);
 const {jobs,options,profile,root}=f;
 for(const scope of [{tenantId:undefined},{project:undefined},{project:'*'}]){
  assert.throws(()=>new MobileJobs(join(root,'invalid.db'),{...options,profiles:[{...profile,...scope}]}),/tenant and project/);
 }
 assert.throws(()=>new MobileJobs(join(root,'invalid.db'),{...options,managed:{}}),/authorization/);
 const catalog=jobs.managedCatalog(owner);
 assert.equal(catalog.scope,'MANAGED_MOBILE_PROFILES');
 assert.deepEqual(catalog.profiles.map(p=>p.profileId),['second','smoke']);
 assert.deepEqual(jobs.managedCatalog(foreign).profiles.map(p=>p.profileId),['isolated']);
 assert.deepEqual(jobs.managedCatalog({...owner,projects:[]}).profiles,[]);
 hidden(catalog);
 const approval=f.approval();
 for(const malformed of [null,{},'bad',{...approval,requestId:'bad'},{...approval,deviceId:'device'},
  {...approval,tenantId},{...approval,project},{...approval,requestId:undefined},{profileId:'smoke'}]){
  assert.throws(()=>jobs.submitManaged(owner,malformed),rejectsWith(400,'INVALID_MOBILE_APPROVAL'));
 }
 assert.throws(()=>jobs.submitManaged(owner,{...approval,definitionSha256:'0'.repeat(64)}),rejectsWith(409,'MOBILE_PROFILE_CHANGED'));
 assert.throws(()=>jobs.submitManaged(foreign,approval),AccessError);
 assert.throws(()=>jobs.submitManaged({...owner,projects:[]},approval),AccessError);
 assert.throws(()=>jobs.submitManaged(owner,{...approval,profileId:'unavailable'}),AccessError);
 const queued=f.submit();
 hidden(queued);
 for(const change of [{local:true},{projects:null},{permissions:['mobile:submit']},{permissions:['mobile:read']},
  {aal2:false},{sessionSha256:'bad'},{sessionSha256:undefined},{expiresAt:1000},{expiresAt:undefined}]){
  const denied={...owner,...change};
  assert.throws(()=>jobs.submitManaged(denied,approval),AccessError);
  assert.throws(()=>jobs.cancelManaged(denied,queued.jobId),AccessError);
 }
 for(const principal of [other,foreign,{...owner,projects:[]}]){
  assert.equal(jobs.getManaged(principal,queued.jobId),null);
  assert.equal(jobs.cancelManaged(principal,queued.jobId),null);
 }
 const reader={...owner,permissions:['mobile:read'],aal2:false};
 assert.deepEqual(jobs.getManaged(reader,queued.jobId),queued);
 assert.throws(()=>jobs.getManaged({...reader,permissions:[]},queued.jobId),AccessError);
 assert.equal(jobs.cancelManaged(owner,queued.jobId).state,'CANCELLED');
 assert.equal(f.submit().state,'CANCELLED');
 assert.equal(await jobs.poll(f.worker),null);
});

test('owner and retry key commit atomically, remain isolated and survive capacity and restart',async t=>{
 const f=await setup(t,{tenantLimit:100});
 const {jobs,path}=f;
 edit(path,"CREATE TRIGGER fail_binding BEFORE INSERT ON mobile_managed_jobs BEGIN SELECT RAISE(ABORT,'Fixture fault'); END");
 assert.throws(()=>f.submit(),/Fixture fault/);
 for(const table of ['mobile_jobs','mobile_dispatch','mobile_managed_jobs','mobile_requests'])
  assert.equal(edit(path,'SELECT count(*) AS n FROM '+table)[0].n,0);
 edit(path,'DROP TRIGGER fail_binding');
 const first=f.submit(),second=jobs.submitManaged(other,f.approval());
 const third=jobs.submitManaged(foreign,f.approval(1,foreign,'isolated'));
 assert.equal(new Set([first.jobId,second.jobId,third.jobId]).size,3);
 assert.throws(()=>jobs.submitManaged(owner,f.approval(1,owner,'second')),rejectsWith(409,'MOBILE_REQUEST_CONFLICT'));
 for(let i=2;i<=98;i++)f.submit(i);
 assert.throws(()=>f.submit(99),rejectsWith(429,'MOBILE_QUEUE_FULL'));
 assert.equal(edit(path,'SELECT count(*) AS n FROM mobile_managed_jobs')[0].n,100);
 f.restart();
 assert.deepEqual(f.submit(),first);
 assert.equal(f.jobs.cancelManaged(other,second.jobId).state,'CANCELLED');
 assert.equal(f.submit(99).state,'QUEUED');
});

test('operator and managed queues cannot mix through calls, reopen or legacy adoption',async t=>{
 const f=await setup(t);
 const {jobs,path,options,root}=f;
 const first=f.submit();
 for(const call of [()=>jobs.catalog(),()=>jobs.submit('smoke'),()=>jobs.claim(f.worker),
  ()=>jobs.get(first.jobId),()=>jobs.cancel(first.jobId)])assert.throws(call,AccessError);
 f.stop();
 const operator={...options,managed:undefined};
 assert.throws(()=>new MobileJobs(path,operator),/mode mismatch/);
 assert.deepEqual(f.restart().getManaged(owner,first.jobId),first);
 const legacy=join(root,'operator.db');
 const old=new MobileJobs(legacy,operator);
 try{
  assert.throws(()=>old.managedCatalog(owner),AccessError);
  assert.throws(()=>old.submitManaged(owner,f.approval()),AccessError);
  const queued=old.submit('smoke');
  assert.equal((await old.poll(f.worker)).jobId,queued.jobId);
 }finally{old.close();}
 assert.throws(()=>new MobileJobs(legacy,options),/mode mismatch/);
 edit(legacy,'DROP TABLE mobile_queue_mode');
 assert.throws(()=>new MobileJobs(legacy,options),/Separate managed/);
 assert.equal(edit(legacy,'SELECT state FROM mobile_jobs')[0].state,'RUNNING');
});

for(const field of ['tenantId','project'])test('profile '+field+' retargeting fences former ownership and dispatch',async t=>{
 const f=await setup(t);
 const previous=f.submit(),changed={...f.profile,[field]:'changed'};
 const principal=field==='project'?{...owner,projects:[project,'changed']}:{...owner,tenantId:'changed'};
 const jobs=f.restart({profiles:[changed]});
 const {definitionSha256}=jobs.managedCatalog(principal).profiles[0];
 assert.notEqual(definitionSha256,previous.definitionSha256);
 for(const p of [owner,principal]){
  assert.equal(jobs.getManaged(p,previous.jobId),null);
  assert.equal(jobs.cancelManaged(p,previous.jobId),null);
 }
 assert.equal(await jobs.poll(f.worker),null);
 assert.equal(f.calls.length,0);
 f.restart();
 assert.equal(f.state(previous),'BLOCKED');
 assert.equal(f.submit().jobId,previous.jobId);
 assert.equal(f.submit().state,'BLOCKED');
});

for(const platform of ['android','ios'])test('managed '+platform+' verifies a signed run with the original authority after retry and restart',async t=>{
 const f=await setup(t,{platform});
 const first=f.submit();
 const jobs=f.restart();
 assert.deepEqual(jobs.submitManaged({...owner,sessionSha256:'a'.repeat(64),expiresAt:99999},f.approval()),first);
 const job=await jobs.poll(f.worker);
 assert.equal(job.jobId,first.jobId);
 hidden(job);
 assert.equal(await jobs.allocate({...job,token:'bad'},f.rack),null);
 const rackClient={
  claim:async()=>({lease:await jobs.allocate(job,f.rack)}),
  finish:async lease=>({accepted:jobs.release(job,lease,f.rack,lease.receipt)}),
 };
 const result=await runMobileJob({job,rackClient,execute:f.execute});
 assert.equal(result.status,'EVIDENCE_REVIEWED');
 const authority={jobId:first.jobId,tenantId,userId:owner.userId,aal2:true,
  sessionSha256:owner.sessionSha256,expiresAt:owner.expiresAt};
 assert.deepEqual(f.calls,[{authority,project},{authority,project}]);
 assert.equal(jobs.finish({...job,result}),true);
 assert.equal(jobs.finish({...job,result}),false);
 assert.equal(f.state(first),'REVIEWED');
 hidden(jobs.getManaged(owner,first.jobId));
 assert.equal(f.rack.inventory()[0].state,'IDLE');
 assert.equal(jobs.getManaged(other,first.jobId),null);
 f.restart();
 assert.equal(f.state(first),'REVIEWED');
 edit(f.path,"UPDATE mobile_dispatch SET receipt='{}'");
 assert.equal(f.state(first),'BLOCKED');
 assert.equal(await f.jobs.poll(f.worker),null);
});

test('cancellation while Identity checks a queued job cannot transfer approval to the next job',async t=>{
 const gate=Promise.withResolvers();
 const f=await setup(t,{authorize:()=>gate.promise});
 const job=f.submit();
 const poll=f.jobs.poll(f.worker);
 assert.equal(f.calls.length,1);
 assert.equal(f.state(job),'QUEUED');
 f.advance(1);
 const next=f.submit(2);
 assert.equal(f.jobs.cancelManaged(owner,job.jobId).state,'CANCELLED');
 gate.resolve(true);
 assert.equal(await poll,null);
 assert.equal(f.state(job),'CANCELLED');
 assert.equal(f.state(next),'QUEUED');
 assert.equal((await f.jobs.poll(f.worker)).jobId,next.jobId);
 assert.equal(f.calls.length,2);
});

test('concurrent authorized polls cannot double-claim or take an unchecked job',async t=>{
 const gate=Promise.withResolvers();
 const f=await setup(t,{authorize:()=>gate.promise});
 const first=f.submit();
 f.advance(1);
 const next=f.submit(2);
 const polls=[f.jobs.poll(f.worker),f.jobs.poll({...f.worker,host:'other-host'})];
 assert.deepEqual(f.calls.map(c=>c.authority.jobId),[first.jobId,first.jobId]);
 gate.resolve(true);
 const winners=(await Promise.all(polls)).filter(Boolean);
 assert.equal(winners.length,1);
 assert.equal(winners[0].jobId,first.jobId);
 assert.equal(await f.jobs.poll({...f.worker,host:winners[0].host}),null);
 assert.equal(f.state(next),'QUEUED');
 assert.equal(f.calls.length,2);
});

test('grant denial, unavailable Identity and truthy responses cannot claim a job',async t=>{
 const f=await setup(t,{authorize:async(a,p,n)=>{
  if(n===1)return false;
  if(n===2)throw Error('Offline');
  return 'true';
 }});
 for(let i=1;i<=3;i++){
  const job=f.submit(i);
  assert.equal(await f.jobs.poll(f.worker),null);
  assert.equal(f.state(job),'BLOCKED');
  assert.equal(f.submit(i).state,'BLOCKED');
 }
 assert.equal(f.calls.length,3);
 assert.equal(f.rack.inventory()[0].state,'IDLE');
});

test('original session expiry and authority substitution fence stale jobs before claim',async t=>{
 const gate=Promise.withResolvers();
 const f=await setup(t,{authorize:()=>gate.promise});
 const expired=f.submit();
 const pending=f.jobs.poll(f.worker);
 f.advance(owner.expiresAt);
 gate.resolve(true);
 assert.equal(await pending,null);
 assert.equal(f.state(expired),'BLOCKED');
 const refreshed={...owner,expiresAt:100000,sessionSha256:'9'.repeat(64)};
 assert.equal(f.jobs.submitManaged(refreshed,f.approval()).state,'BLOCKED');
 const tampered=f.jobs.submitManaged(refreshed,f.approval(2));
 edit(f.path,'UPDATE mobile_managed_jobs SET session=? WHERE job=?','d'.repeat(64),tampered.jobId);
 assert.equal(await f.jobs.poll(f.worker),null);
 assert.equal(f.calls.length,1);
 assert.equal(f.jobs.getManaged(refreshed,tampered.jobId),null);
 assert.equal(edit(f.path,'SELECT state FROM mobile_jobs WHERE id=?',tampered.jobId)[0].state,'BLOCKED');
});

test('authorization revoked while a signed challenge is pending prevents lease handoff',async t=>{
 const gate=Promise.withResolvers();
 let allowed=true;
 const f=await setup(t,{authorize:()=>allowed,challenge:async(input,issue)=>{
  const challenge=issue(input);
  await gate.promise;
  return challenge;
 }});
 const job=f.submit();
 const worker=await f.jobs.poll(f.worker);
 const pending=f.jobs.allocate(worker,f.rack);
 assert.equal(f.rack.inventory()[0].state,'LEASED');
 assert.equal(f.calls.length,1);
 allowed=false;
 gate.resolve();
 assert.equal(await pending,null);
 assert.equal(f.calls.length,2);
 assert.equal(f.rack.inventory()[0].state,'QUARANTINED');
 assert.equal(f.state(job),'BLOCKED');
 assert.equal(f.jobs.finish({...worker,result:reviewed}),false);
});

for(const loss of ['cancellation','expiry','shutdown','lost device','grant lookup failure']){
 test('managed handoff rejects '+loss+' during the final Identity check',async t=>{
  const gate=Promise.withResolvers(),waiting=Promise.withResolvers();
  const f=await setup(t,{authorize:async(a,p,n)=>{
   if(n===1)return true;
   waiting.resolve();
   return gate.promise;
  }});
  const job=f.submit();
  const worker=await f.jobs.poll(f.worker);
  const pending=f.jobs.allocate(worker,f.rack);
  await waiting.promise;
  assert.equal(f.rack.inventory()[0].state,'LEASED');
  if(loss==='cancellation')assert.equal(f.jobs.cancelManaged(owner,job.jobId).state,'CANCEL_REQUESTED');
  if(loss==='expiry')f.advance(owner.expiresAt);
  if(loss==='shutdown')f.restart();
  if(loss==='lost device')f.rack.heartbeatHost(host,[]);
  if(loss==='grant lookup failure')gate.reject(Error('Unavailable'));
  else gate.resolve(true);
  assert.equal(await pending,null);
  assert.equal(f.rack.inventory()[0].state,'QUARANTINED');
  assert.equal(f.state(job),loss==='cancellation'?'CANCEL_REQUESTED':'BLOCKED');
  assert.equal(f.jobs.finish({...worker,result:reviewed}),false);
  assert.equal(f.jobs.heartbeat(worker,f.rack),false);
  assert.equal(await f.jobs.poll(f.worker),null);
 });
}

test('a cancelled managed execution cannot recycle its device using a late signed receipt',async t=>{
 const f=await setup(t);
 const job=f.submit();
 const worker=await f.jobs.poll(f.worker);
 const lease=await f.jobs.allocate(worker,f.rack);
 const receipt=await f.execute({reviewChallenge:lease.challenge,journalRunId:job.jobId,deviceId:lease.deviceId});
 assert.equal(receipt.review.body.decision,'EVIDENCE_ACCEPTED');
 assert.equal(f.jobs.cancelManaged(owner,job.jobId).state,'CANCEL_REQUESTED');
 assert.equal(f.jobs.release(worker,{...lease,cleanupVerified:true},f.rack,receipt),false);
 assert.equal(f.jobs.finish({...worker,result:reviewed}),false);
 assert.equal(f.rack.inventory()[0].state,'QUARANTINED');
 f.restart();
 assert.equal(f.state(job),'CANCEL_REQUESTED');
 assert.equal(await f.jobs.poll(f.worker),null);
});

test('a failed lease binding is quarantined before challenge or worker access',async t=>{
 let challenges=0;
 const f=await setup(t,{challenge:()=>{challenges++;assert.fail('Unexpected challenge');}});
 const queued=f.submit();
 const worker=await f.jobs.poll(f.worker);
 edit(f.path,"CREATE TRIGGER no_lease BEFORE UPDATE OF device ON mobile_dispatch BEGIN SELECT RAISE(ABORT,'Fixture fault'); END");
 assert.equal(await f.jobs.allocate(worker,f.rack),null);
 assert.equal(f.state(queued),'BLOCKED');
 assert.equal(challenges,0);
 assert.equal(f.calls.length,1);
 assert.equal(f.rack.inventory()[0].state,'QUARANTINED');
 assert.equal(f.jobs.finish({...worker,result:reviewed}),false);
});

test('malformed stored outcomes cannot disclose unreviewed material on read or retry',async t=>{
 const f=await setup(t);
 const original=f.submit();
 f.jobs.cancelManaged(owner,original.jobId);
 const result=JSON.stringify({status:'REVIEWED',tenantId,project,receipt:'private'});
 edit(f.path,'UPDATE mobile_jobs SET result=? WHERE id=?',result,original.jobId);
 assert.equal(f.state(original),'BLOCKED');
 const replay=f.submit();
 hidden(replay);
 assert.equal(replay.state,'BLOCKED');
 assert.equal(await f.jobs.poll(f.worker),null);
});

test('a stale allocation cannot be claimed by rolling the queue state back to queued',async t=>{
 const f=await setup(t);
 const queued=f.submit();
 const first=await f.jobs.poll(f.worker);
 const lease=await f.jobs.allocate(first,f.rack);
 assert.ok(lease);
 edit(f.path,"UPDATE mobile_jobs SET state='QUEUED' WHERE id=?",queued.jobId);
 assert.equal(await f.jobs.poll({...f.worker,host:'another'}),null);
 assert.equal(f.calls.length,2);
 assert.equal(f.state(queued),'BLOCKED');
 assert.equal(f.jobs.release(first,lease,f.rack),false);
 assert.equal(f.rack.inventory()[0].state,'QUARANTINED');
 assert.equal(f.jobs.finish({...first,result:reviewed}),false);
});

test('recent mobile jobs are owner and definition scoped, newest first and bound after restart',async t=>{
 const f=await setup(t);
 const digest=f.approval().definitionSha256;
 const prior=[];
 for(let n=1;n<=12;n++){
  const job=f.submit(n);
  prior.unshift(f.jobs.cancelManaged(owner,job.jobId));
 }
 f.jobs.submitManaged(other,f.approval());
 f.jobs.submitManaged(owner,f.approval(13,owner,'second'));
 f.restart();
 const list=f.jobs.recentManaged(owner,digest);
 assert.deepEqual(list.jobs,prior.slice(0,10));
 hidden(list);
 assert.equal(f.jobs.recentManaged({...owner,projects:[]},digest),null);
 assert.equal(f.jobs.recentManaged(foreign,digest),null);
 assert.equal(f.jobs.recentManaged(owner,'bad'),null);
 assert.throws(()=>f.jobs.recentManaged({...owner,aal2:false},digest),AccessError);
 edit(f.path,"UPDATE mobile_managed_jobs SET binding=? WHERE job=?",'0'.repeat(64),prior[4].jobId);
 assert.throws(()=>f.jobs.recentManaged(owner,digest),/binding unavailable/);
});

test('active mobile quota is tenant-wide, durable and independent of other tenants',async t=>{
 const f=await setup(t);
 for(const tenantLimit of [-1,0,0.5,null,'2',101]){
  const managed={...f.options.managed,tenantLimit};
  assert.throws(()=>new MobileJobs(f.path,{...f.options,managed}),/Invalid managed mobile tenant limit/);
 }
 const first=f.submit();
 for(let i=2;i<=10;i++)f.submit(i);
 f.restart();
 assert.deepEqual(f.submit(),first);
 const job=await f.jobs.poll(f.worker);
 assert.ok(job);
 const approveOther=()=>f.jobs.submitManaged(other,f.approval(11,other,'second'));
 assert.throws(approveOther,rejectsWith(429,'MOBILE_TENANT_LIMIT'));
 assert.equal(f.jobs.submitManaged(foreign,f.approval(11,foreign,'isolated')).state,'QUEUED');
 const queued=edit(f.path,"SELECT id FROM mobile_jobs WHERE state='QUEUED' AND profile='smoke' LIMIT 1")[0];
 assert.equal(f.jobs.cancelManaged(owner,queued.id).state,'CANCELLED');
 assert.equal(approveOther().state,'QUEUED');
 assert.throws(()=>f.submit(12),rejectsWith(429,'MOBILE_TENANT_LIMIT'));
 f.advance(60000);
 const refreshed={...owner,expiresAt:120000,sessionSha256:'7'.repeat(64)};
 assert.equal(f.jobs.submitManaged(refreshed,f.approval(12,refreshed)).state,'QUEUED');
 assert.equal(f.state(job),'BLOCKED');
});

async function connectRack(t,f,{fresh=true}={}){
 let accepting=true;
 const worker={host,token:'4'.repeat(64),devices:[{id:'device',platform:f.platform}]};
 const service=createRackTransport({rack:f.rack,hosts:[worker],jobs:f.jobs,accepting:()=>accepting});
 const {port}=await service.listen();
 t.after(()=>new Promise(resolve=>service.server.close(resolve)));
 const client=createRackClient({port,...worker});
 const devices=[{...worker.devices[0],ready:true}];
 if(fresh)await client.heartbeat(devices);
 return {client,stopAdmission(){accepting=false;},devices,
  claim:job=>client.claim({platform:f.platform,jobId:job.jobId,jobToken:job.token})};
}

for(const event of ['withdrawal','heartbeat expiry','shutdown'])test(
 'rack '+event+' during grant lookup leaves the managed job queued',{timeout:15000},async t=>{
  const entered=Promise.withResolvers(),permission=Promise.withResolvers();
  const f=await setup(t,{authorize:async(a,p,n)=>{
   if(n>1)return true;
   entered.resolve();
   return permission.promise;
  }});
  const link=await connectRack(t,f);
  const queued=f.submit();
  const pending=link.client.poll(f.platform);
  await entered.promise;
  if(event==='withdrawal')await link.client.heartbeat([]);
  if(event==='heartbeat expiry')f.advance(30000);
  if(event==='shutdown'){
   link.stopAdmission();
   permission.reject(Error('API_STOPPING'));
  }else permission.resolve(true);
  assert.equal((await pending).job,null);
  assert.equal(f.state(queued),'QUEUED');
  assert.equal(f.calls.length,1);
  if(event==='shutdown'){
   await assert.rejects(link.client.poll(f.platform),/Rack request rejected/);
   f.restart();
   assert.equal(f.state(queued),'QUEUED');
  }else{
   assert.equal((await link.client.poll(f.platform)).job,null);
   assert.equal(f.calls.length,1);
   await link.client.heartbeat(link.devices);
   assert.equal((await link.client.poll(f.platform)).job.jobId,queued.jobId);
  }
 });

test('a claim obtained before shutdown cannot start a new lease while draining',async t=>{
 const f=await setup(t);
 const link=await connectRack(t,f);
 const queued=f.submit();
 const {job}=await link.client.poll(f.platform);
 link.stopAdmission();
 await assert.rejects(link.claim(job),/Rack request rejected/);
 assert.equal(f.calls.length,1);
 assert.equal(f.rack.inventory()[0].state,'IDLE');
 assert.equal((await link.client.complete({...job,result:{status:'BLOCKED'}})).accepted,true);
 assert.equal(f.state(queued),'BLOCKED');
});

for(const stage of ['challenge','final grant'])test(
 'rack shutdown while waiting for the '+stage+' withholds the reserved lease',{timeout:15000},async t=>{
  const entered=Promise.withResolvers(),resume=Promise.withResolvers();
  const wait=async()=>{entered.resolve();await resume.promise;};
  const f=await setup(t,{
   challenge:async(input,issue)=>{
    const answer=issue(input);
    if(stage==='challenge')await wait();
    return answer;
   },
   authorize:async(a,p,n)=>{
    if(stage==='final grant'&&n===2)await wait();
    return true;
   },
  });
  const link=await connectRack(t,f);
  const queued=f.submit();
  const {job}=await link.client.poll(f.platform);
  const pending=link.claim(job);
  await entered.promise;
  assert.equal(f.rack.inventory()[0].state,'LEASED');
  link.stopAdmission();
  resume.resolve();
  assert.equal((await pending).lease,null);
  assert.equal(f.rack.inventory()[0].state,'QUARANTINED');
  assert.equal(f.calls.length,stage==='challenge'?1:2);
  assert.equal(f.state(queued),'BLOCKED');
  assert.equal((await link.client.complete({...job,result:reviewed})).accepted,false);
 });

test('a running worker can finish independently reviewed cleanup while rack admission drains',async t=>{
 const f=await setup(t);
 const link=await connectRack(t,f);
 const queued=f.submit();
 const {job}=await link.client.poll(f.platform);
 const result=await runMobileJob({job,rackClient:link.client,execute:async context=>{
  link.stopAdmission();
  assert.equal((await link.client.heartbeat(link.devices,job)).accepted,true);
  return f.execute(context);
 }});
 assert.equal(result.status,'EVIDENCE_REVIEWED');
 assert.equal((await link.client.complete({...job,result})).accepted,true);
 assert.equal(f.state(queued),'REVIEWED');
 assert.equal(f.rack.inventory()[0].state,'IDLE');
});

test('every visible profile fits the dashboard catalog limit without silently truncating',async t=>{
 const {options,root,profile}=await setup(t);
 const profiles=Array.from({length:500},(_,n)=>({...profile,id:'fixture-'+n}));
 const file=join(root,'many.db');
 const queue=new MobileJobs(file,{...options,profiles:[...profiles,{...profile,tenantId:foreign.tenantId}]});
 try{
  assert.equal(queue.managedCatalog(owner).profiles.length,500);
  assert.equal(queue.managedCatalog(foreign).profiles.length,1);
 }finally{queue.close();}
 for(const managed of [options.managed,undefined]){
  assert.throws(()=>new MobileJobs(file,{...options,managed,profiles:[...profiles,profile]}),/catalog limit/);
 }
});

test('fresh authenticated host observation gates managed poll and claim after transport restart without losing queue authority',async t=>{
 const f=await setup(t);
 const link=await connectRack(t,f,{fresh:false});
 const queued=f.submit();
 assert.equal(f.rack.inventory()[0].available,true); // persisted inventory, not current listener evidence
 assert.equal((await link.client.poll(f.platform)).job,null);
 assert.equal(f.state(queued),'QUEUED');
 assert.equal(f.calls.length,0);
 await assert.rejects(link.client.heartbeat([{id:'device-not-approved',platform:f.platform,ready:true}]));
 assert.equal((await link.client.poll(f.platform)).job,null);
 assert.equal(f.state(queued),'QUEUED');
 await link.client.heartbeat([]);
 assert.equal((await link.client.poll(f.platform)).job,null);
 assert.equal(f.calls.length,0);
 assert.equal(f.state(queued),'QUEUED');
 await link.client.heartbeat(link.devices);
 const {job}=await link.client.poll(f.platform);
 assert.equal(job.jobId,queued.jobId);
 assert.equal(f.calls.length,1);
 // An older unapproved candidate can never win the claim or starve this
 // approved job, even if retained rack inventory again contains that row.
 f.rack.heartbeatHost(host,[{id:'aaa-removed',platform:f.platform,ready:true},...link.devices]);
 const result=await runMobileJob({job,rackClient:link.client,execute:async context=>{
  assert.equal(context.deviceId,'device');
  return f.execute(context);
 }});
 assert.equal(result.status,'EVIDENCE_REVIEWED');
 assert.equal((await link.client.complete({...job,result})).accepted,true);
 assert.equal(f.state(queued),'REVIEWED');
 assert.equal(f.rack.inventory().find(d=>d.id==='aaa-removed').state,'IDLE');
 assert.equal(f.jobs.getManaged(foreign,queued.jobId),null);
});
