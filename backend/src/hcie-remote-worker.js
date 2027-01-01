import {createHash} from 'node:crypto';
import {setTimeout as delay} from 'node:timers/promises';
import {isHcieWorkerObservation, maximumHcieAttemptMs} from './hcie-worker-admission.js';

const sha = /^[a-f0-9]{64}$/;
const uuid = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;
const digest = value => createHash('sha256').update(value).digest('hex');
// Allow the bounded source plus both JSON-escaped copies of its path.
const maxResponseBytes = 144 * 1024;

async function readResult(response) {
 if (!response.ok || !response.body) {
  await response.body?.cancel();
  const error = Error('Worker transport request failed: ' + response.status);
  error.retryable = [429, 502, 503, 504].includes(response.status);
  throw error;
 }
 const reader = response.body.getReader();
 const chunks = [];
 let size = 0;
 try {
  while (true) {
   const {done, value} = await reader.read();
   if (done) break;
   size += value.byteLength;
   if (size > maxResponseBytes) throw Error('Worker response exceeded its byte budget');
   chunks.push(Buffer.from(value));
  }
 } finally {
  await reader.cancel().catch(() => {});
  reader.releaseLock();
 }
 const payload = JSON.parse(Buffer.concat(chunks).toString('utf8'));
 if (!payload || !Object.hasOwn(payload, 'result')) throw Error('Invalid worker response');
 return payload.result;
}

function decodeClaim(task, revisionSha256, policySha256) {
 const source = task?.source;
 if (!source?.descriptor || typeof source.bytes !== 'string' || source.bytes.length > 87384 ||
     typeof task.taskId !== 'string' || !sha.test(task.taskId) ||
     typeof task.token !== 'string' || !uuid.test(task.token) ||
     !Number.isSafeInteger(task.expiresAt) ||
     task.revisionSha256 !== revisionSha256 || task.policySha256 !== policySha256) {
  throw Error('Invalid worker claim');
 }
 const attemptExpiresAt = task.attemptExpiresAt === undefined ? task.expiresAt : task.attemptExpiresAt;
 if (!Number.isSafeInteger(attemptExpiresAt) || attemptExpiresAt < task.expiresAt ||
     attemptExpiresAt - task.expiresAt > maximumHcieAttemptMs) throw Error('Invalid worker claim deadline');
 const {id, ...body} = source.descriptor;
 const bytes = Buffer.from(source.bytes, 'base64');
 if (bytes.length === 0 || bytes.length > 65536 || bytes.toString('base64') !== source.bytes ||
     id !== task.chunkId || id !== digest(JSON.stringify(body)) ||
     body.revisionSha256 !== revisionSha256 || body.sourcePath !== task.path || body.index !== task.index ||
     body.endByte - body.startByte !== bytes.length ||
     body.chunkSha256 !== task.chunkSha256 || task.chunkSha256 !== digest(bytes)) {
  throw Error('Worker source binding mismatch');
 }
 return {descriptor: Object.freeze(source.descriptor), bytes, attemptExpiresAt};
}

// Invoke from an approved worker on the coordinator host or through a private
// loopback forward. The supplied analyzer still owns execution isolation.
export async function runHcieRemoteWorkerOnce({
 origin, workerId, credential, revisionSha256, policySha256, analyze, signal
} = {}) {
 const url = new URL(origin);
 if (url.protocol !== 'http:' || url.hostname !== '127.0.0.1' || !url.port ||
     url.pathname !== '/' || url.search || url.hash || url.username || url.password ||
     typeof workerId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(workerId) ||
     typeof credential !== 'string' || !sha.test(credential) ||
     typeof revisionSha256 !== 'string' || !sha.test(revisionSha256) ||
     typeof policySha256 !== 'string' || !sha.test(policySha256) || typeof analyze !== 'function') {
  throw Error('Invalid remote worker configuration');
 }

 async function request(operation, body, requestSignal) {
  const response = await fetch(new URL('/hcie/' + operation, url), {
   method: 'POST', redirect: 'error', signal: requestSignal,
   headers: {'content-type': 'application/json', 'x-worker-id': workerId, authorization: 'Bearer ' + credential},
   body: JSON.stringify(body)
  });
  return readResult(response);
 }

 if (signal?.aborted) return {status: 'INTERRUPTED'};
 const claimTimeout = AbortSignal.timeout(10000);
 const task = await request('claim', {}, signal ? AbortSignal.any([signal, claimTimeout]) : claimTimeout);
 if (task === null) return {status: 'IDLE'};
 const {descriptor, bytes, attemptExpiresAt} = decodeClaim(task, revisionSha256, policySha256);
 const {taskId, token} = task;
 const lease = new AbortController();
 const stop = signal ? AbortSignal.any([lease.signal, signal]) : lease.signal;
 const localDeadline = performance.now() + maximumHcieAttemptMs;
 let expiresAt = task.expiresAt;
 let expiryTimer;
 const remaining = () => Math.min(expiresAt - Date.now(), localDeadline - performance.now());
 const expired = () => stop.aborted || remaining() <= 0;
 function trackExpiry() {
  clearTimeout(expiryTimer);
  expiryTimer = setTimeout(() => lease.abort(), Math.max(0, remaining()));
  expiryTimer.unref();
 }
 if (expired()) return {taskId, status: 'INTERRUPTED'};

 const renewal = new AbortController();
 const renewalSignal = AbortSignal.any([stop, renewal.signal]);
 async function renewWhileAnalyzing() {
  try {
   while (expiresAt < attemptExpiresAt && !renewalSignal.aborted) {
    const wait = Math.floor(remaining() / 2);
    if (wait > 0) await delay(wait, undefined, {signal: renewalSignal});
    if (renewalSignal.aborted) return;
    // A slow renew must not be cancelled by the previous lease timer.
    // The server still rejects an expired lease. The attempt ceiling remains the bound.
    if (remaining() <= 0 || Date.now() >= attemptExpiresAt) {
     lease.abort();
     return;
    }
    clearTimeout(expiryTimer);
    const renewTimeout = AbortSignal.timeout(Math.max(1, Math.ceil(Math.min(
     attemptExpiresAt - Date.now(), localDeadline - performance.now()
    ))));
    const renewBound = AbortSignal.any([stop, renewTimeout]);
    // Analysis completion must not cancel a renew the server is already judging.
    // The attempt ceiling still bounds the wait, and an expired lease is still rejected.
    let updated;
    try {
     updated = await request('renew', {taskId, token}, renewBound);
    } catch {
     // Normal shutdown may cancel the sleep between requests. It must never
     // mask failure of a renewal already sent to the coordinator.
     lease.abort();
     return;
    }
    const accepted = Number.isSafeInteger(updated?.expiresAt) && updated.expiresAt > Date.now() &&
     updated.expiresAt >= expiresAt && updated.expiresAt <= attemptExpiresAt;
    if (!accepted) {
     lease.abort();
     return;
    }
    if (updated.expiresAt === expiresAt) {
     trackExpiry();
     return;
    }
    expiresAt = updated.expiresAt;
    trackExpiry();
   }
  } catch {
   if (!renewalSignal.aborted) lease.abort();
  }
 }

 trackExpiry();
 const scope = Object.freeze({taskId, revisionSha256, policySha256, descriptor});
 try {
  const renewals = renewWhileAnalyzing();
  let observation = null;
  try {
   const candidate = await analyze({scope, bytes, signal: stop});
   if (isHcieWorkerObservation(candidate)) observation = candidate;
  } catch {
   // Analyzer failures use the normal bounded deferral path.
  } finally {
   // Stop future renewals and settle any pending request before submitting.
   // Only an affirmative reply extends the last confirmed lease.
   renewal.abort();
   await renewals;
  }
  if (expired()) return {taskId, status: 'INTERRUPTED'};
  if (observation === null) {
   const deferred = await request('defer', {taskId, token}, stop);
   return {taskId, status: deferred === true ? 'DEFERRED' : 'STALE'};
  }
  for (let attempt = 0; ; attempt++) {
   try {
    const recorded = await request('submit', {taskId, token, observation}, stop);
    if (typeof recorded !== 'boolean') throw Error('Invalid worker submission response');
    return {taskId, status: recorded ? 'RECORDED' : 'STALE'};
   } catch (error) {
    // Only repeat the identical, fenced submission. An acknowledged receipt
    // survives coordinator restart and never invokes the reviewer a second time.
    if (stop.aborted || attempt === 2 || (!error.retryable && !(error instanceof TypeError))) throw error;
    await delay(100 * (attempt + 1), undefined, {signal: stop});
   }
  }
 } finally {
  clearTimeout(expiryTimer);
 }
}
