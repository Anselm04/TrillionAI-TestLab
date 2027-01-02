import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm} from 'node:fs/promises';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {DatabaseSync} from 'node:sqlite';
import {mobileFixture} from './fixtures/mobile-queue.mjs';
import {MobileJobs,runMobileJob} from '../src/mobile-jobs.js';
import {RackCoordinator} from '../src/rack-coordinator.js';
import {createRackTransport,createRackClient} from '../src/rack-transport.js';
import {runMobileWorkerOnce} from '../src/mobile-worker-loop.js';

const result={status:'EVIDENCE_REVIEWED',rackReleased:true};
const host={host:'linux',token:'3'.repeat(64),devices:[{id:'pixel',platform:'android'}]};
const platform='android';
const devices=[{...host.devices[0],ready:true}];

async function setup(t){
 const dir=await mkdtemp(join(tmpdir(),'dispatch-'));
 const fixture=mobileFixture(t,dir,'launch',platform);
 const path=join(dir,'jobs.db');
 let now=1000;
 const clock=()=>now;
 const options={...fixture.options,clock};
 const jobs=new MobileJobs(path,options);
 const rack=new RackCoordinator(join(dir,'rack.db'),{clock});
 const service=createRackTransport({jobs,rack,hosts:[host]});
 const {port}=await service.listen();
 t.after(async()=>{
  await new Promise(resolve=>service.server.close(resolve));
  if(!closed)jobs.close();
  rack.close();
  await rm(dir,{recursive:true,force:true});
 });
 let closed=false;
 const client=createRackClient({port,...host});
 await client.heartbeat(devices);
 const next=async()=>{
  const id=jobs.submit('launch').jobId;
  const {job}=await client.poll(platform);
  assert.equal(job.jobId,id);
  return job;
 };
 return {client,jobs,rack,next,path,options,execute:fixture.execute,advance:ms=>{now+=ms;},stop:()=>{jobs.close();closed=true;}};
}

test('no reviewed state from worker assertions, stale jobs or reused keys',async t=>{
 const {jobs,next,path,options,client}=await setup(t);
 assert.throws(()=>new MobileJobs(path,{...options,reviewerPublicKey:options.workerPublicKey}),/Independent/);
 const first=await next();
 assert.throws(()=>new MobileJobs(path,options),/coordinator lock/);
 assert.equal(jobs.get(first.jobId).state,'RUNNING');
 assert.equal((await client.complete({...first,result})).accepted,true);
 assert.equal(jobs.get(first.jobId).state,'BLOCKED');
 assert.equal((await client.claim({...first,jobToken:first.token})).lease,null);
 const second=await next();
 assert.equal((await client.claim({...second,jobToken:first.token})).lease,null);
 const forged=await runMobileJob({job:second,rackClient:client,execute:async()=>({
  ...result,report:{leaseReleased:true,cleanupVerified:true},
 })});
 assert.equal(forged.status,'BLOCKED');
 await client.complete({...second,result});
 assert.equal(jobs.get(second.jobId).state,'BLOCKED');
});

test('a signed Android receipt is checked on read, and never authorizes a second dispatch',async t=>{
 const {next,client,execute,jobs,rack,path,options,stop}=await setup(t);
 const first=await next();
 let original;
 const approved=await runMobileJob({job:first,rackClient:client,execute:async context=>original=await execute(context)});
 assert.equal(approved.status,'EVIDENCE_REVIEWED');
 assert.equal((await client.complete({...first,result:approved})).accepted,true);
 assert.equal(jobs.get(first.jobId).state,'REVIEWED');
 assert.equal(jobs.cancel(first.jobId).state,'REVIEWED');
 const second=await next();
 const replay=await runMobileJob({job:second,rackClient:client,execute:async()=>original});
 assert.equal(replay.status,'BLOCKED');
 await client.complete({...second,result});
 assert.equal(jobs.get(second.jobId).state,'BLOCKED');
 assert.equal(rack.inventory()[0].state,'QUARANTINED');
 stop();
 const reopened=new MobileJobs(path,options);
 t.after(()=>reopened.close());
 assert.equal(reopened.get(first.jobId).state,'REVIEWED');
 const db=new DatabaseSync(path);
 db.prepare("UPDATE mobile_dispatch SET receipt='{}' WHERE job=?").run(first.jobId);
 db.close();
 assert.equal(reopened.get(first.jobId).state,'BLOCKED');
});

test('queued cancellation is idempotent, expired workers and changed profiles cannot replay',async t=>{
 const {next,client,jobs,advance,options,path,stop}=await setup(t);
 const cancelled=jobs.submit('launch');
 assert.equal(jobs.cancel(cancelled.jobId).state,'CANCELLED');
 assert.equal(jobs.cancel(cancelled.jobId).state,'CANCELLED');
 const expired=await next();
 advance(30000);
 assert.equal((await client.heartbeat(devices,expired)).accepted,false);
 assert.equal((await client.complete({...expired,result})).accepted,false);
 assert.equal(jobs.get(expired.jobId).state,'BLOCKED');
 assert.equal((await client.poll(platform)).job,null);
 assert.equal((await client.heartbeat(devices)).accepted,true);
 const interrupted=await next();
 const queued=jobs.submit('launch');
 stop();
 const profiles=[{...options.profiles[0],buildSha256:'4'.repeat(64)}];
 const restarted=new MobileJobs(path,{...options,profiles});
 t.after(()=>restarted.close());
 assert.equal(restarted.get(cancelled.jobId).state,'CANCELLED');
 assert.equal(restarted.get(queued.jobId).state,'BLOCKED');
 assert.equal(restarted.get(interrupted.jobId).state,'BLOCKED');
 assert.equal(restarted.finish({...interrupted,result}),false);
 assert.equal(restarted.claim({host:host.host,platform}),null);
});

for(const loss of ['cancel','missing','timeout'])test('running mobile work aborts on '+loss+' and a late valid receipt cannot release its device',{timeout:15000},async t=>{
 const {client,jobs,rack,execute,advance}=await setup(t);
 const job=jobs.submit('launch');
 let aborted=false,missing=false;
 const actual=await runMobileWorkerOnce({client,platform,heartbeatIntervalMs:25,discover:async()=>missing?[]:devices,
  execute:async(context,signal)=>{
   const reviewed=await execute(context);
   if(loss==='cancel')jobs.cancel(job.jobId);
   if(loss==='missing')missing=true;
   if(loss==='timeout')advance(30000);
   if(!signal.aborted)await new Promise(resolve=>signal.addEventListener('abort',resolve,{once:true}));
   aborted=true;
   return reviewed;
  }});
 assert.equal(aborted,true);
 assert.equal(actual.status,'BLOCKED');
 assert.equal(jobs.get(job.jobId).state,loss==='cancel'?'CANCEL_REQUESTED':'BLOCKED');
 assert.equal(rack.inventory()[0].state,'QUARANTINED');
});

test('a pending allocation applies backpressure and cancellation fences challenge issuance',async t=>{
 const {jobs,client,next,rack}=await setup(t);
 const first=await next();
 const second=jobs.submit('launch');
 assert.equal((await client.poll(platform)).job,null);
 assert.equal(jobs.get(second.jobId).state,'QUEUED');
 const pending=jobs.allocate(first,rack);
 jobs.cancel(first.jobId);
 assert.equal(await pending,null);
 assert.equal(rack.inventory()[0].state,'QUARANTINED');
 assert.equal((await client.poll(platform)).job,null);
 assert.equal(jobs.get(second.jobId).state,'QUEUED');
});
