import {readVerifiedChunk} from './hcie-chunk-reader.js';
import {HcieCoordinator} from './hcie-coordinator.js';
import {createHcieIncrementalReuse} from './hcie-incremental-reuse.js';
import {verifySignedHcieMapReview} from './hcie-review-evidence.js';
import {reviewMapObservation} from './hcie-map-review.js';
import {createHcieWorkerAdmission} from './hcie-worker-admission.js';
import {createHcieWorkerService} from './hcie-worker-transport.js';
import {createReviewedGrammarPolicy} from './reviewed-grammar-policy.js';

// The supervisor supplies dedicated, operator-owned stores for one tenant and
// revision. Forward the loopback listener only through a trusted tunnel.
export function createHcieDistributedRun({
 runId, coordinatorPath, options, inventory, store, chunks, queue, workers, runAdmission, incremental, dependencyTrust,
 review, checkCapacity, maxActive = 32, leaseMs, maxAttemptMs, maxRequests, reviewedGrammar,mapReviewAuthority,requirePrivateObjects=false
} = {}) {
 const policy = {...options, runId, maxTasks: options?.maxTasks ?? 1000000, workerMode: 'remote'};
 if (typeof review !== 'function' || typeof checkCapacity !== 'function' || typeof runAdmission?.reserve !== 'function') {
  throw Error('Distributed run requires review, admission, and capacity policies');
 }
 queue.assertWorkerScope(policy);
 if (reviewedGrammar !== undefined) {
  if (policy.grammarEvidence !== undefined) throw Error('Conflicting reviewed grammar policies');
  policy.grammarEvidence = createReviewedGrammarPolicy({
   ...reviewedGrammar, store, tenantId: policy.tenantId, revisionSha256: policy.revisionSha256
  });
 }

 const retrieve = async (task, signal) => {
  const source = await readVerifiedChunk({
   store, chunks, path: task.path, index: task.index,
   expectedRevisionSha256: task.revisionSha256,
   expectedManifestSha256: task.manifestSha256,signal,requirePrivateLink:requirePrivateObjects
  });
  if (source.descriptor.id !== task.chunkId || source.descriptor.chunkSha256 !== task.chunkSha256) {
   throw Error('Task source mismatch');
  }
  return source;
 };
 const workerIds = new Set(Array.isArray(workers) ? workers.map(worker => worker?.workerId) : []);
 const reviewObservation = async ({task, observation, signal}) => {
  const source = await retrieve(task, signal);
  const scope = Object.freeze({
   taskId: task.taskId, revisionSha256: task.revisionSha256, policySha256: task.policySha256,tenantId:policy.tenantId,runId,
   descriptor: source.descriptor
  });
  const evidence = await reviewMapObservation({scope, observation, review, signal, readAgain: () => source});
  // Includes reused observations that bypass remote admission.
  return workerIds.has(evidence?.reviewerId)||mapReviewAuthority!==undefined&&!verifySignedHcieMapReview(evidence,scope,mapReviewAuthority) ? null : evidence;
 };
 const reuse = incremental && createHcieIncrementalReuse({
  baseline: incremental.baseline, dependencies: incremental.dependencies,
  target: policy, inventory, chunks, queue, reviewObservation, trust: dependencyTrust, signature: incremental.signature
 });
 policy.incrementalSha256 = reuse?.digest;
 const coordinator = new HcieCoordinator(coordinatorPath, policy);
 try {
  const checkpoint = coordinator.status();
  if (checkpoint.phase !== 'INDEX' || checkpoint.cursor !== '') reuse?.assertReady();
  const acceptsWork = () => ['ANALYZE', 'REDUCE'].includes(coordinator.status().phase);
  const admission = createHcieWorkerAdmission({
   queue, workers, maxActive, leaseMs, maxAttemptMs,
   checkCapacity: async () => acceptsWork() && await checkCapacity() === true && acceptsWork(),
   async loadSource({task, signal}) {
    const {descriptor, bytes} = await retrieve(task, signal);
    return {descriptor, bytes: bytes.toString('base64')};
   },
   reviewObservation
  });
  const service = createHcieWorkerService({admission, maxRequests});
  runAdmission.reserve({...policy, runId, coordinatorPath, maxActive});
  return {
   service,
   status: () => coordinator.status(),
   async step({signal} = {}) {
    reuse?.assertReady();
    return coordinator.step({inventory, store, chunks, queue, checkCapacity, signal, incremental: reuse});
   },
   close: () => coordinator.close()
  };
 } catch (error) {
  coordinator.close();
  throw error;
 }
}
