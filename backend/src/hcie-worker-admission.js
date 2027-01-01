import {createHash,timingSafeEqual} from 'node:crypto';
import {canonicalReviewEvidence} from './hcie-review-evidence.js';
const id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const token=/^[a-f0-9]{64}$/;
const hash=v=>createHash('sha256').update(v).digest();
export const maximumHcieAttemptMs = 300000;

export function isHcieWorkerObservation(observation) {
 return observation !== null && typeof observation === 'object'
  && Object.keys(observation).length === 2
  && Object.hasOwn(observation, 'status') && Object.hasOwn(observation, 'summary')
  && ['ANALYZED', 'INCOMPLETE'].includes(observation.status)
  && typeof observation.summary === 'string' && observation.summary.length <= 16384;
}
// Trusted coordinator-side admission. Each instance is scoped to one protected
// tenant/revision queue. Credentials never come from customer submissions.
// Rebind live sessions only after checking identity and the original durable fence.
export function createHcieWorkerAdmission({
 queue, workers, maxActive = 32, leaseMs = 30000, maxAttemptMs = maximumHcieAttemptMs,
 checkCapacity, reviewObservation, loadSource
} = {}) {
 if (!['claim', 'renew', 'defer'].every(method => typeof queue?.[method] === 'function') ||
     !Array.isArray(workers) || workers.length < 1 || workers.length > 1024 ||
     !Number.isInteger(maxActive) || maxActive < 1 || maxActive > 1024 ||
     !Number.isInteger(leaseMs) || leaseMs < 100 || !Number.isInteger(maxAttemptMs) ||
     maxAttemptMs < leaseMs || maxAttemptMs > maximumHcieAttemptMs ||
     typeof checkCapacity !== 'function') throw Error('Invalid worker admission policy');
 if(reviewObservation!==undefined&&(typeof reviewObservation!=='function'||typeof queue.complete!=='function'))throw Error('Independent result review configuration required');
 if (loadSource !== undefined && typeof loadSource !== 'function') throw Error('Invalid worker source loader');
 const reviewing=new Set();
 const registry=new Map(),credentials=new Set(),active=new Map(),pending=new Set();
 for(const w of workers){
  if(typeof w?.workerId!=='string'||!id.test(w.workerId)||typeof w.token!=='string'||!token.test(w.token)||registry.has(w.workerId)||credentials.has(w.token))throw Error('Unique worker identities and credentials required');
  registry.set(w.workerId,hash(w.token));credentials.add(w.token);
 }
 credentials.clear();
 function authenticate(workerId,credential){
  const expected=registry.get(workerId);
  if(!expected||typeof credential!=='string'||!token.test(credential)||!timingSafeEqual(expected,hash(credential)))throw Error('Worker unauthorized');
 }
 function prune(){const now=Date.now();for(const [worker,task] of active)if(task.expiresAt<=now)active.delete(worker);}
 function owned(workerId,taskId,leaseToken){
  prune();
  let task=active.get(workerId);
  if (!task && queue.recoverWorkerLease) {
   task=queue.recoverWorkerLease({workerId,taskId,token:leaseToken});
   if (task) active.set(workerId,task);
  }
  return task&&task.taskId===taskId&&task.token===leaseToken?task:null;
 }
 return {
  async claim(workerId,credential){
   authenticate(workerId,credential);prune();
   // Review can outlive a deferred or expired lease and still consumes capacity.
   const occupied = new Set([...active.keys(), ...pending, ...reviewing]);
   if (occupied.has(workerId) || occupied.size >= maxActive) return null;
   pending.add(workerId);
   try{
    if(await checkCapacity()!==true)return null;
    const claimed = queue.claim({leaseMs,workerId,maxActive,maxAttemptMs,reviewing:[...reviewing]});
    if (!claimed) return null;
    const task = {...claimed, attemptExpiresAt: claimed.expiresAt + (maxAttemptMs - leaseMs)};
    let source;
    if (loadSource) {
     try {
      const signal = AbortSignal.timeout(Math.max(1,task.expiresAt-Date.now()));
      source = await loadSource({task: structuredClone(task), signal});
      if (signal.aborted || task.expiresAt <= Date.now()) return null;
     } catch (error) {
      queue.defer(task);
      throw error;
     }
    }
    active.set(workerId,structuredClone(task));
    return loadSource ? {...task, source} : structuredClone(task);
   }finally{pending.delete(workerId);}
  },
  async renew(workerId, credential, {taskId, token: leaseToken} = {}) {
   authenticate(workerId, credential);
   const task = owned(workerId, taskId, leaseToken);
   if (!task || await checkCapacity() !== true || owned(workerId, taskId, leaseToken) !== task) return null;
   const result = queue.renew({taskId, token: leaseToken, leaseMs, attemptExpiresAt: task.attemptExpiresAt});
   if (!result) {
    active.delete(workerId);
    return null;
   }
   task.expiresAt = result.expiresAt;
   return {...result};
  },
  async submit(workerId,credential,{taskId,token:leaseToken,observation}={}){
   authenticate(workerId,credential);
   if (!isHcieWorkerObservation(observation)) throw Error('Invalid worker observation');
   const receipt = hash(JSON.stringify([workerId, taskId, leaseToken, observation.status, observation.summary])).toString('hex');
   if (queue.hasSubmissionReceipt?.(taskId, receipt)) return true;
   const task=owned(workerId,taskId,leaseToken);
   if (!task) return false;
   if (reviewing.has(workerId)) throw Error('Worker review in progress');
   if(typeof reviewObservation!=='function')throw Error('Independent result review unavailable');
   const candidate=Object.freeze({status:observation.status,summary:observation.summary,chunkId:task.chunkId,chunkSha256:task.chunkSha256,policySha256:task.policySha256});
   reviewing.add(workerId);
   try{
    if(await checkCapacity()!==true||owned(workerId,taskId,leaseToken)!==task)return false;
    let evidence=null;
    let result = candidate;
    if(candidate.status==='ANALYZED'){
     // Only the trusted coordinator's independent reviewer can produce evidence.
     // The worker supplies neither reviewer identity nor acceptance.
     const deadline=AbortSignal.timeout(Math.max(1,task.expiresAt-Date.now()));
     const reviewed=await reviewObservation({task:structuredClone(task),observation:structuredClone(candidate),signal:deadline});
     if(deadline.aborted||owned(workerId,taskId,leaseToken)!==task)return false;
     if (reviewed === null || registry.has(reviewed?.reviewerId)) {
      result = {...candidate, status: 'INCOMPLETE', summary: 'Independent review did not accept observation.'};
     } else {
      evidence=canonicalReviewEvidence(task,candidate,reviewed);
     }
    }
    // A review may take the rest of a lease. Recheck both capacity and
    // ownership after the asynchronous work and before writing a receipt.
    if(await checkCapacity()!==true||owned(workerId,taskId,leaseToken)!==task)return false;
    const completed=queue.complete({taskId,token:leaseToken,receipt,result:{...result,reviewEvidence:evidence}});
    if(active.get(workerId)===task)active.delete(workerId);
    return completed;
   }finally{reviewing.delete(workerId);}
  },
  defer(workerId,credential,{taskId,token:leaseToken}={}){
   authenticate(workerId,credential);if(!owned(workerId,taskId,leaseToken))return false;
   const result=queue.defer({taskId,token:leaseToken});active.delete(workerId);return result;
  }
 };
}
