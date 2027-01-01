import {DatabaseSync} from 'node:sqlite';
import {observationDigest} from '../src/hcie-review-evidence.js';
const reviewed=(task,result)=>({...result,reviewEvidence:{accepted:true,reviewerId:'fixture-reviewer',reviewerDefinitionSha256:'d'.repeat(64),observationSha256:observationDigest(task,result),chunkSha256:task.chunkSha256}});
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm,writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {setTimeout as delay} from 'node:timers/promises';
import {HcieSourceStore} from '../src/hcie-source-store.js';
import {HcieChunkStore} from '../src/hcie-chunk-store.js';
import {HcieMapQueue} from '../src/hcie-map-queue.js';
import {createHcieWorkerAdmission} from '../src/hcie-worker-admission.js';
import {createHcieWorkerService} from '../src/hcie-worker-transport.js';
const revisionSha256='a'.repeat(64),policySha256='b'.repeat(64);
async function fixture(t,extra={},data='abcdefgh'){
 const root=await mkdtemp(join(tmpdir(),'hcie-map-'));t.after(()=>rm(root,{recursive:true,force:true}));
 const file=join(root,'input');await writeFile(file,data);
 const store=new HcieSourceStore(join(root,'objects')),entry={...await store.capture(file),path:'src/input',status:'INDEXED'};
 const chunks=new HcieChunkStore(join(root,'chunks.sqlite'),{revisionSha256});t.after(()=>chunks.close());
 const manifest=await chunks.index({store,entry,maxChunkBytes:4,checkCapacity:async()=>true});
 const db=join(root,'map.sqlite'),options={revisionSha256,policySha256,...extra};
 const q=new HcieMapQueue(db,options);
 return {q,db,options,input:{chunks,path:entry.path,expectedManifestSha256:manifest.chunkManifestSha256}};
}
const result=t=>reviewed(t,{status:'ANALYZED',summary:'Observed source only',chunkId:t.chunkId,chunkSha256:t.chunkSha256,policySha256:t.policySha256});
test('idempotent enqueue, bounded cursor, exclusive claims, bound results',async t=>{
 const {q,input}=await fixture(t);try{
 const a=q.enqueue({...input,limit:1});assert.equal(a.added,1);assert.equal(a.hasMore,true);
 assert.equal(q.enqueue({...input,limit:1}).added,0);assert.equal(q.enqueue({...input,after:a.nextCursor}).added,1);
 const x=q.claim(),y=q.claim();assert.notEqual(x.taskId,y.taskId);assert.equal(q.claim(),null);
 assert.throws(()=>q.complete({...x,result:{...result(x),chunkId:'c'.repeat(64)}}),/binding/);
 assert.equal(q.complete({...x,result:result(x)}),true);assert.equal(q.complete({...x,result:result(x)}),false);
 const page=q.page();assert.equal(page.entries[0].state,'ANALYZED');assert.equal(page.analysisComplete,false);
 }finally{q.close();}
});
test('restart retains queue; expired worker fenced and retry exhausted',async t=>{
 const f=await fixture(t,{maxAttempts:2});let q=f.q;
 try{q.enqueue({...f.input,limit:1});const old=q.claim({leaseMs:100});q.close();q=new HcieMapQueue(f.db,f.options);
 await delay(130);const next=q.claim({leaseMs:100});assert.equal(next.taskId,old.taskId);assert.equal(next.attempt,2);
 assert.equal(q.complete({...old,result:result(old)}),false);await delay(130);
 assert.equal(q.claim(),null);assert.equal(q.page().entries[0].state,'INCOMPLETE');
 }finally{q.close();}
});
test('quota transaction and manifest mismatch fail closed',async t=>{
 const {q,input}=await fixture(t,{maxTasks:1});try{
 assert.throws(()=>q.enqueue({...input,expectedManifestSha256:'d'.repeat(64)}),/binding/);
 assert.throws(()=>q.enqueue(input),/quota/);assert.equal(q.page().entries.length,0);
 assert.equal(q.enqueue({...input,limit:1}).added,1);
 }finally{q.close();}
});

test('direct completion without bound review evidence is rejected',async t=>{
 const {q,input}=await fixture(t);try{
 q.enqueue(input);const x=q.claim();
 assert.throws(()=>q.complete({...x,result:{...result(x),reviewEvidence:null}}),/review evidence/);
 assert.throws(()=>q.complete({...x,result:{...result(x),summary:'changed after review'}}),/review evidence/);
 assert.equal(q.complete({...x,result:result(x)}),true);
 assert.equal(q.page().entries[0].result.reviewEvidence.reviewerId,'fixture-reviewer');
 }finally{q.close();}
});

test('capacity deferral fences the old lease and respects retry budget',async t=>{
 const {q,input}=await fixture(t,{maxAttempts:2});try{
 q.enqueue({...input,limit:1});const first=q.claim();
 assert.equal(q.defer(first),true);assert.equal(q.defer(first),false);
 assert.equal(q.complete({...first,result:result(first)}),false);
 assert.equal(q.page().entries[0].state,'QUEUED');
 const next=q.claim();assert.equal(next.taskId,first.taskId);assert.equal(next.attempt,2);
 assert.equal(q.defer(next),true);assert.equal(q.page().entries[0].state,'INCOMPLETE');
 assert.equal(q.claim(),null);
 }finally{q.close();}
});

test('expired lease recovery processes bounded batches without losing tasks',async t=>{
 const {q,input,db}=await fixture(t,{maxAttempts:1},'abcd'.repeat(257));
 try{
  const first=q.enqueue({...input,limit:256});
  q.enqueue({...input,after:first.nextCursor});
  for(let i=0;i<257;i++)assert.ok(q.claim({leaseMs:300000}));
  // Deterministic expiry fixture, no wall-clock sleep.
  const sql=new DatabaseSync(db);
  try{sql.exec("UPDATE map_tasks SET until_ms=0 WHERE state='LEASED'");}finally{sql.close();}
  assert.equal(q.claim(),null);
  const page=q.page({limit:256});
  assert.ok(page.entries.every(e=>e.state==='INCOMPLETE'));
  assert.equal(q.page({after:page.nextCursor}).entries[0].state,'LEASED');
  assert.equal(q.claim(),null);
  assert.equal(q.page({after:page.nextCursor}).entries[0].state,'INCOMPLETE');
 }finally{q.close();}
});

test('renewal survives coordinator reopen and fences stale workers across connections',async t=>{
 const {q,input,db,options}=await fixture(t,{maxAttempts:2});
 const peer=new HcieMapQueue(db,options);
 try{
  q.enqueue({...input,limit:1});
  const first=q.claim({leaseMs:30000});
  assert.equal(peer.renew({...first,token:'wrong',leaseMs:60000}),null);
  const attemptExpiresAt=first.expiresAt+1000;
  const renewed=peer.renew({...first,leaseMs:60000,attemptExpiresAt});
  assert.equal(renewed.expiresAt,attemptExpiresAt);
  assert.deepEqual(q.renew({...first,leaseMs:60000,attemptExpiresAt}),renewed);
  assert.ok(q.renew({...first,leaseMs:100}).expiresAt>=renewed.expiresAt);
  assert.equal(peer.claim(),null);
  const sql=new DatabaseSync(db);
  try{sql.prepare('UPDATE map_tasks SET until_ms=0 WHERE id=?').run(first.taskId);}finally{sql.close();}
  assert.equal(q.renew(first),null);
  const second=peer.claim({leaseMs:30000});
  assert.equal(second.taskId,first.taskId);
  assert.notEqual(second.token,first.token);
  assert.equal(q.renew(first),null);
  assert.equal(q.complete({...first,result:result(first)}),false);
  assert.equal(peer.complete({...second,result:result(second)}),true);
  assert.equal(q.renew(second),null);
 }finally{peer.close();q.close();}
});

test('worker HTTP submission persists only fenced results with coordinator review evidence', async t => {
 const {q, input} = await fixture(t);
 t.after(() => q.close());
 q.enqueue(input);
 const workerToken = 'a'.repeat(64);
 const otherToken = 'b'.repeat(64);
 let reviewCalls = 0;
 let reviewBindsObservation = false;
 const admission = createHcieWorkerAdmission({
  queue: q,
  workers: [{workerId: 'worker', token: workerToken}, {workerId: 'other', token: otherToken}],
  checkCapacity: () => true,
  reviewObservation({task, observation}) {
   reviewCalls++;
   const candidate = reviewBindsObservation ? observation : {...observation, summary: 'Different observation'};
   return reviewed(task, candidate).reviewEvidence;
  }
 });
 const service = createHcieWorkerService({admission});
 const {port} = await service.listen();
 t.after(async () => {
  service.server.closeAllConnections();
  await new Promise(resolve => service.server.close(resolve));
 });
 async function request(operation, body, workerId = 'worker', token = workerToken) {
  const response = await fetch('http://127.0.0.1:' + port + '/hcie/' + operation, {
   method: 'POST',
   headers: {'x-worker-id': workerId, authorization: 'Bearer ' + token, 'content-type': 'application/json'},
   body: JSON.stringify(body)
  });
  return {status: response.status, body: await response.json()};
 }
 const {body: {result: task}} = await request('claim', {});
 const submission = {
  taskId: task.taskId,
  token: task.token,
  observation: {status: 'ANALYZED', summary: 'Observed source only'}
 };
 assert.equal((await request('submit', submission, 'worker', otherToken)).status, 401);
 assert.deepEqual(await request('submit', submission, 'other', otherToken), {status: 200, body: {result: false}});
 assert.equal((await request('submit', {...submission, reviewEvidence: {accepted: true}})).status, 400);
 assert.equal((await request('submit', {...submission, observation: {...submission.observation, summary: 'x'.repeat(102400)}})).status, 413);
 assert.equal(reviewCalls, 0);
 assert.equal(q.page().entries[0].state, 'LEASED');
 assert.equal((await request('submit', submission)).status, 503);
 assert.equal(q.page().entries[0].state, 'LEASED');
 assert.equal(q.page().entries[0].result, null);
 reviewBindsObservation = true;
 assert.deepEqual(await request('submit', submission), {status: 200, body: {result: true}});
 assert.deepEqual(await request('submit', submission), {status: 200, body: {result: true}});
 assert.deepEqual(await request('submit', submission, 'other', otherToken), {status: 200, body: {result: false}});
 assert.deepEqual(await request('submit', {...submission, observation: {...submission.observation, summary: 'different'}}),
  {status: 200, body: {result: false}});
 assert.equal(reviewCalls, 2);

 const {result} = q.page().entries[0];
 assert.equal(result.summary, submission.observation.summary);
 assert.deepEqual(result.reviewEvidence, reviewed(task, result).reviewEvidence);
 const {body: {result: second}} = await request('claim', {});
 const escapedSummary = '\u0000'.repeat(16384);
 assert.deepEqual(await request('submit', {
  taskId: second.taskId,
  token: second.token,
  observation: {status: 'INCOMPLETE', summary: escapedSummary}
 }), {status: 200, body: {result: true}});
 assert.equal(reviewCalls, 2);
 assert.equal(q.page().entries[1].result.summary, escapedSummary);
 assert.equal(q.page().entries[1].result.reviewEvidence, null);
});

test('damaged queue descriptors and completed receipts are fenced across reopen', async t => {
 const {q,db,input,options}=await fixture(t);
 const sql=new DatabaseSync(db);
 const write=sql.prepare('UPDATE map_tasks SET descriptor=? WHERE id=?');
 try{
  q.enqueue({...input,limit:1});
  const row=sql.prepare('SELECT id,descriptor FROM map_tasks').get();
  const damaged=JSON.stringify({...JSON.parse(row.descriptor),path:'changed-input'});
  write.run(damaged,row.id);
  assert.throws(()=>q.claim(),/Stored map integrity mismatch/);
  assert.equal(sql.prepare('SELECT attempt FROM map_tasks').get().attempt,0);
  write.run(row.descriptor,row.id);
  const task=q.claim();
  const receipt='c'.repeat(64);
  write.run(damaged,row.id);
  assert.throws(()=>q.complete({...task,result:result(task),receipt}),/Stored map integrity mismatch/);
  assert.equal(q.hasSubmissionReceipt(row.id,receipt),false);
  write.run(row.descriptor,row.id);
  assert.equal(q.complete({...task,result:result(task),receipt}),true);
  const reopened=new HcieMapQueue(db,options);
  try{
   assert.equal(reopened.hasSubmissionReceipt(row.id,receipt),true);
   sql.prepare('UPDATE map_tasks SET result=? WHERE id=?').run('{}',row.id);
   assert.throws(()=>reopened.hasSubmissionReceipt(row.id,receipt),/Stored map integrity mismatch/);
  }finally{reopened.close();}
 }finally{sql.close();q.close();}
});

test('worker identity stays exclusive across queue connections, stale and legacy leases drain safely',async t=>{
 const {q,input,options,db}=await fixture(t,{},'abcdefghijkl');
 const peer=new HcieMapQueue(db,options);
 const sql=new DatabaseSync(db);
 const policy={maxActive:2,workerId:'worker-a',leaseMs:30000,maxAttemptMs:40000};
 try {
  q.enqueue(input);
  const legacy=q.claim();
  assert.equal(peer.claim(policy),null);
  assert.equal(peer.recoverWorkerLease({...legacy,workerId:policy.workerId}),null);
  assert.equal(q.defer(legacy),true);
  const first=q.claim(policy);
  assert.equal(peer.claim(policy),null);
  assert.equal(peer.renew({...first,leaseMs:60000}),null);
  assert.ok(peer.claim({...policy,workerId:'worker-b'}));
  assert.equal(q.claim({...policy,workerId:'worker-c'}),null);
  sql.prepare('UPDATE map_tasks SET until_ms=0 WHERE id=?').run(first.taskId);
  assert.equal(peer.recoverWorkerLease({...first,workerId:policy.workerId}),null);
  const replacement=peer.claim(policy);
  assert.equal(replacement.taskId,first.taskId);
  assert.notEqual(replacement.token,first.token);
  assert.equal(q.recoverWorkerLease({...first,workerId:policy.workerId}),null);
  assert.equal(q.defer(replacement),true);
  assert.equal(sql.prepare('SELECT count(*) AS n FROM map_worker_leases').get().n,1);
  assert.equal(q.claim({...policy,reviewing:['worker-c']}),null);
 } finally { sql.close();peer.close();q.close(); }
});

test('reopening a map queue rejects a lost task counter before another claim or enqueue',async t=>{
 const {q,input,db,options}=await fixture(t,{maxTasks:1});
 try { q.enqueue({...input,limit:1}); } finally { q.close(); }
 const sql=new DatabaseSync(db);
 try { sql.exec('UPDATE map_meta SET total=0'); } finally { sql.close(); }
 assert.throws(()=>new HcieMapQueue(db,options),/Map quota accounting mismatch/);
});
