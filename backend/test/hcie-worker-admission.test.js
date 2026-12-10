import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHcieWorkerAdmission} from '../src/hcie-worker-admission.js';
const a='a'.repeat(64),b='b'.repeat(64);
function fixture(extra={}){
 let claims=0;const leases=new Map();
 const queue={
  claim({leaseMs}){const taskId=String(++claims),task={taskId,token:'lease-'+taskId,expiresAt:Date.now()+leaseMs};leases.set(taskId,task);return task;},
  renew({taskId,token,leaseMs,attemptExpiresAt}){const t=leases.get(taskId);if(!t||t.token!==token)return null;return {expiresAt:Math.min(Date.now()+leaseMs,attemptExpiresAt)};},
  defer({taskId,token}){if(leases.get(taskId)?.token!==token)return false;return leases.delete(taskId);},
  complete() { assert.fail('A deferred result must never reach queue completion'); }
 };
 const api=createHcieWorkerAdmission({queue,workers:[{workerId:'a',token:a},{workerId:'b',token:b}],maxActive:1,checkCapacity:async()=>true,...extra});
 return {api,claims:()=>claims};
}
test('worker credentials and lease ownership are isolated',async()=>{
 const {api,claims}=fixture();
 await assert.rejects(api.claim('a',b),/unauthorized/);
 const task=await api.claim('a',a);assert.ok(task);
 assert.equal(await api.claim('a',a),null);
 assert.equal(await api.claim('b',b),null);
 assert.equal(await api.renew('b',b,task),null);
 assert.equal(api.defer('b',b,task),false);
 assert.ok(await api.renew('a',a,task));
 assert.equal(api.defer('a',a,task),true);
 assert.equal(await api.renew('a',a,task),null);
 assert.ok(await api.claim('b',b));assert.equal(claims(),2);
});
test('pending capacity checks consume concurrency slots and cannot double claim',async()=>{
 let release;const gate=new Promise(r=>{release=r;});
 const {api,claims}=fixture({checkCapacity:()=>gate});
 const pending=api.claim('a',a);
 assert.equal(await api.claim('a',a),null);
 assert.equal(await api.claim('b',b),null);
 release(true);assert.ok(await pending);assert.equal(claims(),1);
});
test('capacity denial and errors release pending admission without claiming',async()=>{
 let calls=0;
 const {api,claims}=fixture({checkCapacity:async()=>{calls++;if(calls===1)throw Error('capacity failure');return calls===3;}});
 await assert.rejects(api.claim('a',a),/capacity failure/);
 assert.equal(await api.claim('a',a),null);assert.equal(claims(),0);
 assert.ok(await api.claim('a',a));assert.equal(claims(),1);
});

test('renewal rechecks the lease owner after awaiting capacity', async () => {
 const {promise: capacity, resolve: releaseCapacity} = Promise.withResolvers();
 let check = 0;
 const {api} = fixture({checkCapacity: () => ++check === 2 ? capacity : true});
 const original = await api.claim('a', a);
 const renewal = api.renew('a', a, original);
 assert.equal(api.defer('a', a, original), true);
 const replacement = await api.claim('a', a);
 assert.notEqual(replacement.token, original.token);
 releaseCapacity(true);
 assert.equal(await renewal, null);
 assert.ok(await api.renew('a', a, replacement));
});

test('a deferred lease keeps its capacity slot until the in-flight review exits', async () => {
 const {promise: started, resolve: signalStarted} = Promise.withResolvers();
 const {promise: reviewed, resolve: finishReview} = Promise.withResolvers();
 const {api, claims} = fixture({
  reviewObservation() {
   signalStarted();
   return reviewed;
  }
 });
 const task = await api.claim('a', a);
 const submitting = api.submit('a', a, {
  taskId: task.taskId,
  token: task.token,
  observation: {status: 'ANALYZED', summary: 'Awaiting review'}
 });
 await started;
 try {
  assert.equal(api.defer('a', a, task), true);
  assert.equal(await api.claim('b', b), null);
 } finally {
  finishReview();
 }
 assert.equal(await submitting, false);
 assert.ok(await api.claim('b', b));
 assert.equal(claims(), 2);
});
