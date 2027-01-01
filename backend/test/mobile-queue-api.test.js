import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm,writeFile,mkdir} from 'node:fs/promises';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {fileURLToPath} from 'node:url';
import {randomBytes} from 'node:crypto';
import {createRackClient} from '../src/rack-transport.js';
import {createReviewerService,createReviewerClient} from '../src/reviewer-service.js';
import {runMobileWorkerOnce} from '../src/mobile-worker-loop.js';
import {mobileFixture} from './fixtures/mobile-queue.mjs';

const secret=()=>randomBytes(32).toString('hex');

test('local mobile API requires authenticated cancellation and independent review over loopback',{timeout:30000},async t=>{
 const dir=await mkdtemp(join(tmpdir(),'mobile-queue-api-'));
 const workspace=join(dir,'source');
 await mkdir(workspace);
 const fixture=mobileFixture(t,dir);
 const {workerPublicKey,reviewerPublicKey,profiles}=fixture.options;
 const pin=async(name,key)=>{
  const path=join(dir,name);
  await writeFile(path,key.export({format:'pem',type:'spki'}));
  return path;
 };
 const schedulerToken=secret(),workerToken=secret(),localToken=secret();
 const service=createReviewerService({challenges:fixture.challenges,review:fixture.review,schedulerToken,workerToken});
 const {port}=await service.listen();
 const review=createReviewerClient({port,role:'worker',token:workerToken});
 const host={host:'mac',token:secret(),devices:[{id:'fixture-phone',platform:'ios'}]};
 const child=spawn(process.execPath,[fileURLToPath(new URL('../src/server.js',import.meta.url))],{
  env:{
   PORT:'0',TESTLAB_TOKEN:localToken,TESTLAB_WORKSPACE_ROOT:workspace,
   TESTLAB_MOBILE_JOB_DB:join(dir,'jobs.db'),TESTLAB_RACK_DB:join(dir,'rack.db'),
   TESTLAB_MOBILE_PROFILES:JSON.stringify(profiles),TESTLAB_RACK_HOSTS:JSON.stringify([host]),
   TESTLAB_RACK_PORT:'0',TESTLAB_REVIEW_PORT:String(port),TESTLAB_SCHEDULER_TOKEN:schedulerToken,
   TESTLAB_WORKER_PUBLIC_KEY:await pin('worker.pub',workerPublicKey),
   TESTLAB_REVIEWER_PUBLIC_KEY:await pin('reviewer.pub',reviewerPublicKey),
  },stdio:['ignore','pipe','pipe'],
 });
 t.after(async()=>{
  if(child.exitCode===null&&child.signalCode===null){
   const exit=once(child,'exit');
   child.kill('SIGTERM');
   await exit;
  }
  await new Promise(resolve=>service.server.close(resolve));
  await rm(dir,{recursive:true,force:true});
 });
 const {origin,rackPort}=await new Promise((resolve,reject)=>{
  let output='';
  child.once('exit',()=>reject(Error('Mobile API exited before startup')));
  child.stdout.on('data',chunk=>{
   output+=chunk;
   const api=/http:\/\/127\.0\.0\.1:\d+/.exec(output);
   const rack=/rack listening on loopback port (\d+)/.exec(output);
   if(api&&rack)resolve({origin:api[0],rackPort:Number(rack[1])});
  });
 });
 const call=(suffix,body,token=localToken)=>fetch(origin+'/mobile-jobs'+suffix,{
  method:body?'POST':'GET',body:body?JSON.stringify(body):undefined,
  headers:{'content-type':'application/json',authorization:'Bearer '+token},
  signal:AbortSignal.timeout(5000),
 });
 const submit=async()=>{
  const res=await call('',{profileId:'smoke'});
  assert.equal(res.status,202);
  return (await res.json()).jobId;
 };
 const first=await submit();
 const cancel='/'+first+'/cancel';
 assert.equal((await call(cancel,{},workerToken)).status,401);
 assert.equal((await call(cancel,{force:true})).status,400);
 assert.equal((await (await call(cancel,{})).json()).state,'CANCELLED');
 assert.equal((await (await call('/'+first)).json()).state,'CANCELLED');
 const next=await submit();
 const client=createRackClient({...host,port:rackPort});
 assert.equal((await client.poll('ios')).job,null);
 assert.equal((await (await call('/'+next)).json()).state,'QUEUED');
 const completed=await runMobileWorkerOnce({client,platform:'ios',
  discover:async()=>[{...host.devices[0],ready:true}],
  execute:context=>fixture.execute(context,review),
 });
 assert.equal(completed.jobId,next);
 assert.equal(completed.status,'EVIDENCE_REVIEWED');
 const saved=await (await call('/'+next)).json();
 assert.equal(saved.state,'REVIEWED');
 assert.equal(saved.result.productionReady,false);
 assert.equal(saved.result.deploymentAuthorized,false);
 assert.equal(saved.token,undefined);
 assert.equal(saved.receipt,undefined);
});
