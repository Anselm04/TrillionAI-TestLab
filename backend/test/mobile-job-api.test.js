import {mobileFixture} from './fixtures/mobile-queue.mjs';
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm} from 'node:fs/promises';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {MobileJobs} from '../src/mobile-jobs.js';
import {RackCoordinator} from '../src/rack-coordinator.js';
import {createRackTransport,createRackClient} from '../src/rack-transport.js';
import {runMobileWorkerOnce} from '../src/mobile-worker-loop.js';
test('authenticated worker polls queued profile and completes reviewed fixture',async t=>{
 const dir=await mkdtemp(join(tmpdir(),'worker-api-'));
 const fixture=mobileFixture(t,dir,'smoke');
 const jobs=new MobileJobs(join(dir,'jobs.db'),fixture.options);
 const rack=new RackCoordinator(join(dir,'rack.db'));
 const host={host:'mac',token:'a'.repeat(64),devices:[{id:'phone',platform:'ios'}]};
 const transport=createRackTransport({jobs,rack,hosts:[host]});
 t.after(async()=>{await new Promise(r=>transport.server.close(r));jobs.close();rack.close();await rm(dir,{recursive:true,force:true});});
 const {port}=await transport.listen(),client=createRackClient({port,...host});
 const submitted=jobs.submit('smoke');
 await assert.rejects(client.poll('android'));
 const discover=async()=>[{...host.devices[0],ready:true}];
 const execute=async c=>{assert.equal(c.deviceId,'phone');assert.equal(c.profileId,'smoke');return fixture.execute(c);};
 assert.equal((await runMobileWorkerOnce({client,platform:'ios',discover,execute})).status,'EVIDENCE_REVIEWED');
 assert.equal(jobs.get(submitted.jobId).state,'REVIEWED');
 assert.equal((await runMobileWorkerOnce({client,platform:'ios',discover,execute})).status,'IDLE');
});

test('lost worker heartbeat aborts the running device operation',async()=>{
 let beats=0;
 const job={jobId:'job-1',profileId:'smoke',platform:'android',host:'worker',token:'lease-token'};
 const client={
  heartbeat:async()=>({accepted:++beats===1}),
  poll:async()=>({job}),
  complete:async()=>({accepted:true}),
  claim:async()=>({lease:{...job,deviceId:'device-1'}}),
  finish:async()=>({accepted:false}),
 };
 let stopped=false;
 const execute=(_context,signal)=>new Promise((_resolve,reject)=>{
  signal.addEventListener('abort',()=>{stopped=true;reject(Error('stopped'));},{once:true});
 });
 const result=await runMobileWorkerOnce({client,platform:'android',discover:async()=>[{id:'device-1',platform:'android'}],execute,heartbeatIntervalMs:20});
 assert.equal(stopped,true);
 assert.equal(result.status,'BLOCKED');
});
