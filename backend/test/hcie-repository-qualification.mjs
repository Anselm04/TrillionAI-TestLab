import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {createHash, randomBytes} from 'node:crypto';
import {createReadStream} from 'node:fs';
import {lstat, mkdir, open, readdir, realpath, statfs, writeFile} from 'node:fs/promises';
import {join, relative, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHcieDistributedRun} from '../src/hcie-distributed-run.js';
import {runHcieRemoteWorkerOnce} from '../src/hcie-remote-worker.js';
import {HcieChunkStore} from '../src/hcie-chunk-store.js';
import {readVerifiedChunk} from '../src/hcie-chunk-reader.js';
import {ingestSourceInventory} from '../src/hcie-ingestion.js';
import {HcieInventoryStore} from '../src/hcie-inventory-store.js';
import {HcieMapQueue} from '../src/hcie-map-queue.js';
import {HcieRunAdmission} from '../src/hcie-run-admission.js';
import {HcieReductionStore} from '../src/hcie-reduction-store.js';
import {HcieSourceStore} from '../src/hcie-source-store.js';

const chunkBytes = 65536;
const workerCount = 8;
const policySha256 = createHash('sha256').update('qualification:count-and-hash-source-bytes:v1').digest('hex');
const summarize = bytes => bytes.length + ':' + createHash('sha256').update(bytes).digest('hex');

async function worker(origin, workerId, revisionSha256) {
 let recorded = 0;
 while (true) {
  const result = await runHcieRemoteWorkerOnce({
   origin, workerId, revisionSha256, policySha256, credential: process.env.HCIE_QUALIFICATION_TOKEN,
   analyze: ({bytes}) => ({status: 'ANALYZED', summary: summarize(bytes)})
  });
  if (result.status === 'IDLE') return {recorded, maxRssKiB: process.resourceUsage().maxRSS};
  assert.equal(result.status, 'RECORDED');
  recorded++;
 }
}

async function expectedInventory(root, revisionSha256, maxBytes) {
 const files = [];
 async function walk(directory) {
  for (const name of await readdir(directory)) {
   const full = join(directory, name);
   const info = await lstat(full);
   if (info.isDirectory()) await walk(full);
   else {
    if (files.length >= 100000) throw Error('Qualification file bound exceeded');
    files.push({full, path: relative(root, full), info});
   }
  }
 }
 await walk(root);
 files.sort((a, b) => Buffer.compare(Buffer.from(a.path), Buffer.from(b.path)));
 const inventory = createHash('sha256').update(revisionSha256 + '\n');
 let sourceBytes = 0;
 for (const {full, path, info} of files) {
  let row;
  if (info.isFile()) {
   sourceBytes += info.size;
   assert.ok(sourceBytes <= maxBytes, 'Qualification source byte bound exceeded');
   assert.ok(info.size <= chunkBytes * 1024, 'Qualification file size bound exceeded');
   const hash = createHash('sha256');
   for await (const bytes of createReadStream(full)) hash.update(bytes);
   row = {path, sha256: hash.digest('hex'), bytes: info.size, status: 'INDEXED', reason: null};
  } else {
   row = {path, sha256: null, bytes: null, status: 'UNSUPPORTED', reason: info.isSymbolicLink() ? 'SYMLINK' : 'SPECIAL_FILE'};
  }
  inventory.update(JSON.stringify(row) + '\n');
 }
 return {expectedFileCount: files.length, expectedDigest: inventory.digest('hex'), sourceBytes};
}

function startWorker(origin, {workerId, token}, revisionSha256, signal) {
 return new Promise((yes, no) => {
  const child = spawn(process.execPath, [fileURLToPath(import.meta.url), '--worker', origin, workerId, revisionSha256], {
   stdio: ['ignore', 'pipe', 'inherit'], signal, env: {...process.env, HCIE_QUALIFICATION_TOKEN: token}
  });
  let output = '';
  child.stdout.setEncoding('utf8').on('data', data => { output += data; });
  child.once('error', no);
  child.once('close', code => {
   if (code !== 0) return no(Error('Qualification worker failed: ' + code));
   try {
    const result = JSON.parse(output);
    assert.ok(Number.isSafeInteger(result.recorded) && result.recorded >= 0);
    assert.ok(Number.isSafeInteger(result.maxRssKiB) && result.maxRssKiB > 0);
    yes(result);
   } catch (error) { no(error); }
  });
 });
}

async function compareOriginalChunk({node, report, sourceRoot, store, chunks, signal}) {
 const {descriptor, bytes} = await readVerifiedChunk({
  store, chunks, path: node.path, index: node.index,
  expectedRevisionSha256: report.revisionSha256, expectedManifestSha256: node.manifestSha256, signal
 });
 assert.equal(node.chunkId, descriptor.id);
 const original = await open(join(sourceRoot, node.path), 'r');
 try {
  const buffer = Buffer.alloc(bytes.length);
  let read = 0;
  while (read < buffer.length) {
   if (signal?.aborted) throw signal.reason;
   const {bytesRead} = await original.read(buffer, read, buffer.length - read, descriptor.startByte + read);
   assert.ok(bytesRead, 'Original source ended before the declared chunk');
   read += bytesRead;
  }
  assert.deepEqual(buffer, bytes);
  const originalSha256 = createHash('sha256').update(buffer).digest('hex');
  assert.equal(originalSha256, descriptor.chunkSha256);
  assert.equal(node.summary, `${buffer.length}:${originalSha256}`);
 } finally {
  await original.close();
 }
 return {path: node.path, index: node.index, chunkSha256: descriptor.chunkSha256};
}

async function verifySourceTrace({report, reductionPath, sourceRoot, store, chunks, fullReplay, checkCapacity, signal}) {
 const reduction = new HcieReductionStore(reductionPath, report);
 try {
  if (fullReplay) {
   const counts = await reduction.verifyCoverage(report.rootId, {
    maxNodes: 20000, checkCapacity, signal,
    async reviewLeaf(node, leafSignal) {
     if (node.status !== 'ANALYZED') return false;
     await compareOriginalChunk({node, report, sourceRoot, store, chunks, signal: leafSignal});
     return true;
    },
   });
   return {sourceReplay: {mode: 'ALL_LEAVES', ...counts}};
  }
  const traceSamples = [];
  for (const position of new Set([0, Math.floor(report.analyzed / 2), report.analyzed - 1])) {
   let node = reduction.getNode(report.rootId);
   let index = position;
   while (node.kind === 'GROUP') {
    let child;
    for (const id of node.children) {
     child = reduction.getNode(id);
     if (index < child.analyzed) break;
     index -= child.analyzed;
     child = null;
    }
    assert.ok(child, 'Missing leaf in reduction hierarchy');
    node = child;
   }
   traceSamples.push(await compareOriginalChunk({node, report, sourceRoot, store, chunks, signal}));
  }
  return {traceSamples};
 } finally {
  reduction.close();
 }
}

async function qualify([source, output, revisionSha256, byteLimit, replayOption, ...unexpected]) {
 const maxSourceBytes = Number(byteLimit);
 if (!source || !output || !/^[a-f0-9]{64}$/.test(revisionSha256 ?? '') ||
     !Number.isSafeInteger(maxSourceBytes) || maxSourceBytes < 1 ||
     (replayOption !== undefined && replayOption !== '--full-replay') || unexpected.length > 0) {
  throw Error('Required arguments: source directory, new evidence directory, SHA-256 revision, source byte limit, optionally --full-replay');
 }
 const started = performance.now();
 const milliseconds = since => Math.round(performance.now() - since);
 const phases = {};
 const sourceRoot = await realpath(source);
 const evidence = resolve(output);
 const rel = relative(sourceRoot, evidence);
 assert.ok(rel.startsWith('../'), 'Use a separate evidence directory outside the source tree');
 await mkdir(evidence, {mode: 0o700});
 const path = name => join(evidence, name + '.sqlite');
 const expected = await expectedInventory(sourceRoot, revisionSha256, maxSourceBytes);
 phases.independentInventory = milliseconds(started);
 const scope = {tenantId: 'qualification', runId: 'qualification', revisionSha256, policySha256, maxTasks: 150000};
 const budget = {runs: 1, sourceBytes: maxSourceBytes, tasks: scope.maxTasks, workers: workerCount};
 const store = new HcieSourceStore(join(evidence, 'objects'));
 const inventory = new HcieInventoryStore(path('inventory'), {revisionSha256, maxEntries: 100000});
 const chunks = new HcieChunkStore(path('chunks'), {revisionSha256});
 const queue = new HcieMapQueue(path('queue'), scope);
 const runAdmission = new HcieRunAdmission(path('admission'), {tenant: budget, global: budget});
 const workers = Array.from({length: workerCount}, (_, index) => ({
  workerId: 'worker-' + index, token: randomBytes(32).toString('hex')
 }));
 let sampledAt = -Infinity;
 let capacity = false;
 async function checkCapacity() {
  const now = performance.now();
  if (now - sampledAt > 1000) {
   const {bavail, bsize} = await statfs(evidence);
   capacity = bavail * bsize > 512 * 1024 * 1024;
   sampledAt = now;
  }
  return capacity;
 }
 const stop = new AbortController();
 let run;
 try {
  console.error('Independent inventory:', expected);
  let phaseStarted = performance.now();
  const ingest = await ingestSourceInventory({
   inventory, store, sourceRoot, checkCapacity, expectedManifest: expected,
   limits: {maxTotalBytes: maxSourceBytes}
  });
  assert.equal(ingest.status, 'INVENTORY_SEALED', JSON.stringify(ingest));
  assert.equal(ingest.knownBytes, String(expected.sourceBytes));
  phases.ingest = milliseconds(phaseStarted);
  let paused = false;
  const createRun = () => createHcieDistributedRun({
   runId: 'qualification', runAdmission, coordinatorPath: path('coordinator'),
   options: {...scope, expectedInventoryDigest: expected.expectedDigest, expectedFileCount: expected.expectedFileCount,
    reductionPath: path('reduction'), maxChunkBytes: chunkBytes, maxSourceBytes},
   inventory, store, chunks, queue, workers, checkCapacity: async () => !paused && await checkCapacity(), maxActive: workerCount,
   review({scope: item, bytes, observation, observationSha256}) {
    return {accepted: observation.summary === summarize(bytes), observationSha256,
     chunkSha256: item.descriptor.chunkSha256, reviewerId: 'qualification-reviewer', reviewerDefinitionSha256: policySha256};
   }
  });
  run = createRun();
  console.error('Indexing and scheduling sealed sources');
  phaseStarted = performance.now();
  assert.equal((await run.step()).status, 'PROGRESS');
  const checkpoint = run.status();
  paused = true;
  assert.equal((await run.step()).status, 'PAUSED');
  assert.deepEqual(run.status(), checkpoint);
  const recoveryStarted = performance.now();
  run.close();
  run = null;
  paused = false;
  run = createRun();
  assert.deepEqual(run.status(), checkpoint);
  phases.checkpointReopen = milliseconds(recoveryStarted);
  for (const [phase, metric] of [['INDEX', 'index'], ['MANIFEST', 'schedulingManifest'], ['SCHEDULE', 'schedule']]) {
   while (run.status().phase === phase) assert.equal((await run.step()).status, 'PROGRESS');
   phases[metric] = milliseconds(phaseStarted);
   phaseStarted = performance.now();
  }
  assert.equal(run.status().phase, 'ANALYZE');
  const address = await run.service.listen();
  const origin = 'http://127.0.0.1:' + address.port;
  console.error('Running', workerCount, 'separate loopback worker processes');
  const measurements = await Promise.all(workers.map(entry => startWorker(origin, entry, revisionSha256, stop.signal)));
  const counts = measurements.map(worker => worker.recorded);
  phases.workers = milliseconds(phaseStarted);
  phaseStarted = performance.now();
  console.error('Reducing', counts.reduce((total, count) => total + count, 0), 'reviewed observations');
  while (run.status().phase !== 'DONE') {
   const result = await run.step();
   assert.equal(result.status, run.status().phase === 'DONE' ? 'REDUCED' : 'PROGRESS');
  }
  phases.reduction = milliseconds(phaseStarted);
  phaseStarted = performance.now();
  const report = run.status().report;
  assert.equal(report.status, 'REDUCED');
  assert.equal(report.incomplete, 0);
  assert.equal(report.analyzed, report.expectedCount);
  assert.equal(report.analyzed, counts.reduce((total, count) => total + count, 0));
  assert.equal(report.testingComplete, false);
  const trace = await verifySourceTrace({
   report, reductionPath: path('reduction'), sourceRoot, store, chunks,
   fullReplay: replayOption === '--full-replay', checkCapacity, signal: stop.signal,
  });
  phases.reverseTrace = milliseconds(phaseStarted);
  const elapsedMilliseconds = milliseconds(started);
  const results = {
   ...report, sourceBytes: expected.sourceBytes, workerCount, workerCompletions: counts,
   ...trace, elapsedSeconds: Math.round(elapsedMilliseconds / 1000), elapsedMilliseconds,
   phaseMilliseconds: phases, capacityPauseAndReopenVerified: true,
   sourceBytesPerSecond: Math.round(expected.sourceBytes * 1000 / Math.max(1, elapsedMilliseconds)),
   scheduledChunksPerSecond: Math.round(report.expectedCount * 1000 / Math.max(1, phases.schedule)),
   workerMaxRssKiB: measurements.map(worker => worker.maxRssKiB),
   coordinatorMaxRssKiB: process.resourceUsage().maxRSS
  };
  await writeFile(join(evidence, 'qualification.json'), JSON.stringify(results, null, 2) + '\n');
  console.log(JSON.stringify(results));
 } finally {
  stop.abort();
  if (run?.service.server.listening) {
   run.service.server.closeAllConnections();
   await new Promise(resolveClose => run.service.server.close(resolveClose));
  }
  run?.close();
  runAdmission.close();
  queue.close();
  chunks.close();
  inventory.close();
 }
}

const args = process.argv.slice(2);
if (args[0] === '--worker') console.log(JSON.stringify(await worker(...args.slice(1))));
else await qualify(args);
