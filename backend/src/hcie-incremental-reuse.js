import {createHash, createPublicKey, verify} from 'node:crypto';

const sha = /^[a-f0-9]{64}$/;
const isDigest = value => typeof value === 'string' && sha.test(value);
const validPath = path => typeof path === 'string' && path.length > 0 && path.length <= 4096 &&
 !path.includes('\\') && !/[\x00-\x1f\x7f]/.test(path) && path.split('/').every(part => part && part !== '.' && part !== '..');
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
  const {path, dependencies, unresolvedExternal = [], coverage} = row ?? {};
  if (!validPath(path) || graph.has(path) || !Array.isArray(dependencies) ||
      dependencies.length > maxClosure || !dependencies.every(validPath) ||
      !Array.isArray(unresolvedExternal) || unresolvedExternal.length > maxClosure ||
      !['COMPLETE', 'UNKNOWN'].includes(coverage) ||
      !unresolvedExternal.every(value => typeof value === 'string' && value.length > 0 &&
       value.length <= 2048 && !/[\x00-\x1f\x7f]/.test(value)) ||
      (edges += dependencies.length + unresolvedExternal.length) > 1000000) {
   throw Error('Invalid incremental dependencies');
  }
  pathBytes += Buffer.byteLength(path);
  for (const dependency of dependencies) pathBytes += Buffer.byteLength(dependency);
  for (const external of unresolvedExternal) pathBytes += Buffer.byteLength(external);
  if (pathBytes > 64 * 1024 * 1024) throw Error('Incremental dependency manifest byte budget exceeded');
  const sorted = [...new Set(dependencies)].sort();
  const external = [...new Set(unresolvedExternal)].sort();
  if (sorted.length !== dependencies.length || external.length !== unresolvedExternal.length) {
   throw Error('Duplicate incremental dependency');
  }
  graph.set(path, {dependencies: sorted, unresolvedExternal: external, coverage});
 }
 const digest = createHash('sha256');
 for (const path of [...graph.keys()].sort()) {
  const row = graph.get(path);
  digest.update(JSON.stringify([path, row.dependencies, row.unresolvedExternal, row.coverage]) + '\n');
 }
 return {graph, digest: digest.digest('hex')};
}

const contextFields = Object.freeze([
 'analyzerSha256', 'manifestProducerSha256', 'runtimeSha256', 'resolverSha256', 'configurationSha256', 'externalInputsSha256'
]);

export function hcieAnalysisContextDigest(context) {
 if (!context || !contextFields.every(field => isDigest(context[field]))) {
  throw Error('Complete analyzer, runtime, resolver, configuration and external-input fingerprints required');
 }
 return hash({domain: 'testlab-hcie-analysis-context-v1',
  ...Object.fromEntries(contextFields.map(field => [field, context[field]]))});
}

function manifestPayload({tenantId, revisionSha256, inventoryDigest, policySha256,
 analyzerSha256, analysisContextSha256}, graphDigest) {
 if (typeof tenantId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/.test(tenantId) ||
     ![revisionSha256, inventoryDigest, policySha256, analyzerSha256, analysisContextSha256].every(isDigest)) {
  throw Error('Invalid dependency manifest scope');
 }
 return Buffer.from(JSON.stringify({
  domain: 'testlab-hcie-dependency-manifest-v2', tenantId, revisionSha256, inventoryDigest,
  policySha256, analyzerSha256, analysisContextSha256, graphDigest
 }));
}

export function hcieDependencyManifestPayload(scope, dependencies) {
 return manifestPayload(scope, dependencyGraph(dependencies).digest);
}

function verifyGraphs(trust, before, after, baseline, target, signature) {
 const key = trust.publicKey?.type === 'public' ? trust.publicKey : createPublicKey(trust.publicKey);
 if (key.asymmetricKeyType !== 'ed25519') throw Error('Unsupported dependency signer key');
 const signerSha256 = createHash('sha256').update(key.export({type: 'spki', format: 'der'})).digest('hex');
 if (!isDigest(trust.signerSha256) || signerSha256 !== trust.signerSha256) {
  throw Error('Dependency signer not enrolled');
 }
 if (!isDigest(trust.analyzerSha256) || !isDigest(trust.analysisContextSha256) ||
     baseline.analyzerSha256 !== trust.analyzerSha256 || target.analyzerSha256 !== trust.analyzerSha256 ||
     !isDigest(baseline.analysisContextSha256) ||
     baseline.analysisContextSha256 !== target.analysisContextSha256 ||
     target.analysisContextSha256 !== trust.analysisContextSha256) {
  throw Error('Dependency analyzer or analysis-context mismatch');
 }
 const scope = {
  tenantId: target.tenantId, policySha256: target.policySha256,
  analyzerSha256: trust.analyzerSha256, analysisContextSha256: trust.analysisContextSha256
 };
 const valid = (identity, graph, signed) => typeof signed === 'string' &&
  /^[A-Za-z0-9+/]{86}==$/.test(signed) &&
  verify(null, manifestPayload({...scope, ...identity}, graph.digest), key, Buffer.from(signed, 'base64'));
 if (!valid({revisionSha256: baseline.report.revisionSha256, inventoryDigest: baseline.report.inventoryDigest},
            before, baseline.signature) ||
     !valid({revisionSha256: target.revisionSha256, inventoryDigest: target.expectedInventoryDigest}, after, signature)) {
  throw Error('Dependency manifest signature or scope mismatch');
 }
 return {
  analyzerSha256: trust.analyzerSha256, analysisContextSha256: trust.analysisContextSha256,
  signerSha256
 };
}

function validateDependencyGraphCoverage(graph, inventory, expectedFileCount, revision, expectedDigest, pending = false) {
 const digest = createHash('sha256').update(revision + '\n');
 let after = '', indexed = 0, seen = 0;
 for (let pageNumber = 0; pageNumber < 1000000; pageNumber++) {
  const page = inventory.page({after, limit: 256});
  if (!Array.isArray(page.entries) || typeof page.hasMore !== 'boolean') {
   throw Error('Invalid dependency inventory page');
  }
  for (const entry of page.entries) {
   seen++;
   digest.update(JSON.stringify(entry) + '\n');
   const present = graph.has(entry.path);
   if (entry.status === 'INDEXED') {
    indexed++;
    if (!present) throw Error('Dependency manifest coverage mismatch');
   } else if (present) {
    throw Error('Dependency manifest includes a non-indexed input');
   }
  }
  if (!page.hasMore) break;
  if (!page.nextCursor || page.nextCursor === after) throw Error('Dependency inventory cursor did not advance');
  after = page.nextCursor;
  if (pageNumber === 999999) throw Error('Dependency inventory page limit exceeded');
 }
 if (pending && seen < expectedFileCount) return false;
 if (graph.size !== indexed || seen === 0 || (expectedFileCount !== undefined && seen !== expectedFileCount)) {
  throw Error('Dependency manifest coverage mismatch');
 }
 if (digest.digest('hex') !== expectedDigest) throw Error('Dependency inventory digest mismatch');
 return true;
}

function equivalentFiles(path, before, after) {
 const pending = [path];
 const visited = new Set(pending);
 for (let index = 0; index < pending.length; index++) {
  const current = pending[index];
  const priorEdges = before.graph.get(current);
  const currentEdges = after.graph.get(current);
  if (!priorEdges || !currentEdges || priorEdges.coverage !== 'COMPLETE' || currentEdges.coverage !== 'COMPLETE' ||
      priorEdges.unresolvedExternal.length || currentEdges.unresolvedExternal.length ||
      priorEdges.dependencies.length !== currentEdges.dependencies.length ||
      priorEdges.dependencies.some((dependency, i) => dependency !== currentEdges.dependencies[i])) return false;
  const oldFile = before.inventory.get(current);
  const newFile = after.inventory.get(current);
  if (oldFile?.status !== 'INDEXED' || newFile?.status !== 'INDEXED' ||
      oldFile.path !== current || newFile.path !== current || !isDigest(oldFile.sha256) ||
      oldFile.sha256 !== newFile.sha256 || oldFile.bytes !== newFile.bytes) return false;
  for (const dependency of currentEdges.dependencies) {
   if (!visited.has(dependency)) {
    if (visited.size === maxClosure) return false;
    visited.add(dependency);
    pending.push(dependency);
   }
  }
 }
 return true;
}

export function isChunkAnalysisContextEquivalent(previous,current){
 if(!previous||!current)return false;
 return ['index','startByte','endByte','startLine','endLine','partitionMode',
  'parserEvidenceSha256','runtimeSha256','grammarSha256','language','languageVersion',
  'parserReviewerId','parserReviewerDefinitionSha256']
  .every(field=>previous[field]===current[field]);
}

// Only opt in for a reviewed policy whose observation is portable when all
// declared analysis inputs are unchanged. Existing review remains mandatory.
export function createHcieIncrementalReuse({
 baseline, dependencies, target, inventory, chunks, queue, reviewObservation, trust, signature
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
 validateDependencyGraphCoverage(before.graph, baseline.inventory, report.fileCount,
  report.revisionSha256, report.inventoryDigest);
 // Quota-bound runs must reserve the volume before intake. Verify signatures
 // now, then finish matching the graph before allowing the first index step.
 const validateTarget = pending => validateDependencyGraphCoverage(after.graph, inventory, target.expectedFileCount,
  target.revisionSha256, target.expectedInventoryDigest, pending);
 let ready = validateTarget(target.maxStorageBytes !== undefined);
 if (!trust || typeof signature !== 'string' || typeof baseline.signature !== 'string') {
  throw Error('Incremental reuse requires an enrolled signer and signed manifests');
 }
 const attestation = verifyGraphs(trust, before, after, baseline, target, signature);
 const digest = hash({
  version: 2, tenantId: target.tenantId, runId: target.runId, baselineRunId: runId,
  baselineRevisionSha256: report.revisionSha256, baselineInventoryDigest: report.inventoryDigest,
  baselineRootId: report.rootId, revisionSha256: target.revisionSha256,
  inventoryDigest: target.expectedInventoryDigest, policySha256: target.policySha256,
  baselineDependencies: before.digest, dependencies: after.digest,
  analyzerSha256: target.analyzerSha256, analysisContextSha256: target.analysisContextSha256, attestation
 });
 let lastPath;
 let lastMatch;
 return {
  digest,
  assertReady() {
   if (!ready) ready = validateTarget(false);
  },
  async apply(task, signal, checkCapacity) {
   if (!ready) throw Error('Pending dependency inventory');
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
       !isChunkAnalysisContextEquivalent(oldChunk,newChunk)) return;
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
   // Capacity loss must not publish a reused result or advance its checkpoint.
   if (await checkCapacity() !== true || signal?.aborted) return 'PAUSED';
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
