import {createHash} from 'node:crypto';

const sha = /^[a-f0-9]{64}$/;
const isDigest = value => typeof value === 'string' && sha.test(value);
const validPath = path => typeof path === 'string' && path.length > 0 && path.length <= 4096 &&
 !path.includes('\\') && !path.includes('\0') && path.split('/').every(part => part && part !== '.' && part !== '..');
const hash = data => createHash('sha256').update(JSON.stringify(data)).digest('hex');
const maxClosure = 4096;

// Each row names every direct analysis input for one file. A missing row
// means dependency coverage is unknown, including for transitively read files.
function dependencyGraph(rows) {
 if (!Array.isArray(rows) || rows.length > 1000000) throw Error('Invalid incremental dependency manifest');
 const graph = new Map();
 let edges = 0;
 let pathBytes = 0;
 for (const row of rows) {
  const {path, dependencies} = row ?? {};
  if (!validPath(path) || graph.has(path) || !Array.isArray(dependencies) ||
      dependencies.length > maxClosure || !dependencies.every(validPath) ||
      (edges += dependencies.length) > 1000000) {
   throw Error('Invalid incremental dependencies');
  }
  pathBytes += Buffer.byteLength(path);
  for (const dependency of dependencies) pathBytes += Buffer.byteLength(dependency);
  if (pathBytes > 64 * 1024 * 1024) throw Error('Incremental dependency manifest byte budget exceeded');
  const sorted = [...new Set(dependencies)].sort();
  if (sorted.length !== dependencies.length) throw Error('Duplicate incremental dependency');
  graph.set(path, sorted);
 }
 const digest = createHash('sha256');
 for (const path of [...graph.keys()].sort()) digest.update(JSON.stringify([path, graph.get(path)]) + '\n');
 return {graph, digest: digest.digest('hex')};
}

function equivalentFiles(path, before, after) {
 const pending = [path];
 const visited = new Set(pending);
 for (let index = 0; index < pending.length; index++) {
  const current = pending[index];
  const priorEdges = before.graph.get(current);
  const currentEdges = after.graph.get(current);
  if (!priorEdges || !currentEdges || priorEdges.length !== currentEdges.length ||
      priorEdges.some((dependency, i) => dependency !== currentEdges[i])) return false;
  const oldFile = before.inventory.get(current);
  const newFile = after.inventory.get(current);
  if (oldFile?.status !== 'INDEXED' || newFile?.status !== 'INDEXED' ||
      oldFile.path !== current || newFile.path !== current || !isDigest(oldFile.sha256) ||
      oldFile.sha256 !== newFile.sha256 || oldFile.bytes !== newFile.bytes) return false;
  for (const dependency of currentEdges) {
   if (!visited.has(dependency)) {
    if (visited.size === maxClosure) return false;
    visited.add(dependency);
    pending.push(dependency);
   }
  }
 }
 return true;
}

// Only opt in for a reviewed policy whose observation is portable when all
// declared analysis inputs are unchanged. Existing review remains mandatory.
export function createHcieIncrementalReuse({
 baseline, dependencies, target, inventory, chunks, queue, reviewObservation
}) {
 const {report, runId, maxTasks} = baseline ?? {};
 if (report?.status !== 'REDUCED' || report.mapCoverageComplete !== true ||
     report.policySha256 !== target.policySha256 || !isDigest(report.revisionSha256) ||
     !isDigest(report.inventoryDigest) || !isDigest(report.rootId) || report.revisionSha256 === target.revisionSha256 ||
     runId === target.runId || typeof reviewObservation !== 'function') throw Error('Invalid incremental baseline');
 baseline.queue.assertWorkerScope({
  tenantId: target.tenantId, runId, maxTasks, revisionSha256: report.revisionSha256, policySha256: report.policySha256
 });
 baseline.inventory.assertSealed(report);
 const before = {...dependencyGraph(baseline.dependencies), inventory: baseline.inventory};
 const after = {...dependencyGraph(dependencies), inventory};
 const digest = hash({
  version: 1, tenantId: target.tenantId, runId: target.runId, baselineRunId: runId,
  baselineRevisionSha256: report.revisionSha256, baselineInventoryDigest: report.inventoryDigest,
  baselineRootId: report.rootId, revisionSha256: target.revisionSha256,
  inventoryDigest: target.expectedInventoryDigest, policySha256: target.policySha256,
  baselineDependencies: before.digest, dependencies: after.digest
 });
 let lastPath;
 let lastMatch;
 return {
  digest,
  async apply(task, signal) {
   inventory.assertSealed({revisionSha256: target.revisionSha256, inventoryDigest: target.expectedInventoryDigest});
   if (lastPath !== task.path) {
    lastMatch = equivalentFiles(task.path, before, after);
    lastPath = task.path;
   }
   if (!lastMatch) return;
   const prior = baseline.chunks.page({path: task.path, after: task.index - 1, limit: 1});
   const current = chunks.page({path: task.path, after: task.index - 1, limit: 1});
   const oldChunk = prior.entries[0];
   const newChunk = current.entries[0];
   if (!oldChunk || !newChunk || newChunk.id !== task.chunkId ||
       current.manifestSha256 !== task.manifestSha256 || oldChunk.chunkSha256 !== task.chunkSha256 ||
       oldChunk.sourceHash !== newChunk.sourceHash || newChunk.sourceHash !== inventory.get(task.path)?.sha256 ||
       ['index', 'startByte', 'endByte', 'startLine', 'endLine'].some(field => oldChunk[field] !== newChunk[field])) return;
   const oldTask = baseline.queue.taskForChunk(oldChunk, prior.manifestSha256);
   if (oldTask?.state !== 'ANALYZED' || oldTask.result?.status !== 'ANALYZED') return;
   const timeout = AbortSignal.timeout(30000);
   const stop = signal ? AbortSignal.any([signal, timeout]) : timeout;
   const observation = {status: 'ANALYZED', summary: oldTask.result.summary};
   let reviewEvidence;
   try {
    reviewEvidence = await reviewObservation({task, observation, signal: stop});
   } catch (error) {
    if (stop.aborted) return;
    throw error;
   }
   if (stop.aborted || !reviewEvidence) return;
   queue.recordReviewedReuse({
    taskId: task.taskId, summary: observation.summary, reviewEvidence,
    reuseEvidence: {
     baselineRunId: runId, baselineRevisionSha256: oldTask.revisionSha256, baselineTaskId: oldTask.taskId,
     baselineObservationSha256: oldTask.result.reviewEvidence.observationSha256, dependencyPlanSha256: digest
    }
   });
  }
 };
}
