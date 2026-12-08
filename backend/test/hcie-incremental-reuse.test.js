import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {mkdtemp, mkdir, rm, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import assert from 'node:assert/strict';
import {test} from 'node:test';
import {HcieChunkStore} from '../src/hcie-chunk-store.js';
import {createHcieDistributedRun} from '../src/hcie-distributed-run.js';
import {hcieDependencyManifestPayload,isChunkAnalysisContextEquivalent} from '../src/hcie-incremental-reuse.js';
import {HcieInventoryStore} from '../src/hcie-inventory-store.js';
import {HcieMapQueue} from '../src/hcie-map-queue.js';
import {HcieReductionStore} from '../src/hcie-reduction-store.js';
import {runHcieRemoteWorkerOnce} from '../src/hcie-remote-worker.js';
import {HcieRunAdmission} from '../src/hcie-run-admission.js';
import {HcieSourceStore} from '../src/hcie-source-store.js';

const policySha256 = 'c'.repeat(64);
const worker = {workerId: 'worker', token: 'd'.repeat(64)};
const maxTasks = 24;
const hash = value => createHash('sha256').update(value).digest('hex');

async function fixture(t, root, runAdmission, runId, files) {
 const dir = join(root, runId);
 await mkdir(dir);
 const revisionSha256 = hash(JSON.stringify(files));
 const store = new HcieSourceStore(join(dir, 'objects'));
 const inventory = new HcieInventoryStore(join(dir, 'inventory.sqlite'), {revisionSha256});
 const chunks = new HcieChunkStore(join(dir, 'chunks.sqlite'), {revisionSha256});
 const settings = {tenantId: 'tenant', runId, revisionSha256, policySha256, maxTasks};
 const queue = new HcieMapQueue(join(dir, 'queue.sqlite'), settings);
 t.after(() => {queue.close(); chunks.close(); inventory.close();});
 const entries = [];
 for (const [path, contents] of Object.entries(files)) {
  const input = join(dir, path);
  await writeFile(input, contents);
  entries.push({path, sha256: hash(contents), bytes: Buffer.byteLength(contents), status: 'INDEXED', reason: null});
  assert.deepEqual(await store.capture(input), {sha256: hash(contents), bytes: Buffer.byteLength(contents)});
 }
 inventory.append(entries);
 const sorted = entries.sort((a, b) => Buffer.compare(Buffer.from(a.path), Buffer.from(b.path)));
 const expectedInventoryDigest = hash(revisionSha256 + '\n' + sorted.map(entry => JSON.stringify(entry) + '\n').join(''));
 const config = {
  runId, coordinatorPath: join(dir, 'coordinator.sqlite'), inventory, store, chunks, queue, runAdmission,
  options: {...settings, expectedInventoryDigest, expectedFileCount: entries.length,
   maxSourceBytes: 1024, reductionPath: join(dir, 'reduction.sqlite'), fanout: 2},
  workers: [worker], maxActive: 1, checkCapacity: () => true,
  review({scope, bytes, observation, observationSha256}) {
   return {accepted: observation.summary === bytes.toString(), observationSha256,
    chunkSha256: scope.descriptor.chunkSha256, reviewerId: 'reviewer', reviewerDefinitionSha256: 'e'.repeat(64)};
  }
 };
 return config;
}

async function until(run, phase) {
 for (let i = 0; i < 100 && run.status().phase !== phase; i++) await run.step();
 assert.equal(run.status().phase, phase);
}

async function drain(run, config, analyze) {
 const {port} = await run.service.listen();
 try {
  for (let count = 0; count <= maxTasks; count++) {
   const result = await runHcieRemoteWorkerOnce({
    origin: 'http://127.0.0.1:' + port, workerId: worker.workerId, credential: worker.token,
    revisionSha256: config.options.revisionSha256, policySha256, analyze
   });
   if (result.status === 'IDLE') return count;
   assert.equal(result.status, 'RECORDED');
  }
  assert.fail('Worker did not run out of tasks');
 } finally {
  run.service.server.closeAllConnections();
  await new Promise(resolve => run.service.server.close(resolve));
 }
}

test('incremental reuse requires identical parser, grammar, language and reviewer provenance',()=>{
 const base={index:0,startByte:0,endByte:10,startLine:1,endLine:1,partitionMode:'AST_BOUNDARY',
  parserEvidenceSha256:hash('a'),runtimeSha256:hash('d'),grammarSha256:hash('b'),language:'typescript',languageVersion:'5.9.3',
  parserReviewerId:'reviewer-a',parserReviewerDefinitionSha256:hash('c')};
 assert.equal(isChunkAnalysisContextEquivalent(base,{...base}),true);
 for(const field of ['partitionMode','parserEvidenceSha256','runtimeSha256','grammarSha256','language','languageVersion','parserReviewerId','parserReviewerDefinitionSha256']){
  assert.equal(isChunkAnalysisContextEquivalent(base,{...base,[field]:field==='languageVersion'?'5.10.0':'changed'}),false,field);
 }
 assert.equal(isChunkAnalysisContextEquivalent(base,{...base,endByte:11}),false);
});

test('incremental scheduling reuses only unchanged complete dependency closures with fresh review', async t => {
 const root = await mkdtemp(join(tmpdir(), 'hcie-incremental-'));
 t.after(() => rm(root, {recursive: true, force: true}));
 const budget = {runs: 2, sourceBytes: 2048, tasks: maxTasks * 2, workers: 2};
 const admission = new HcieRunAdmission(join(root, 'budgets.sqlite'), {tenant: budget, global: budget});
 t.after(() => admission.close());
 const before = {a: 'keep', b: 'dependent', c: 'bridge', d: 'old', e: 'reject', f: 'unknown',
  g: 'changes edges', h: 'removed', j: 'lost dependency'};
 const after = {a: 'keep', b: 'dependent', c: 'bridge', d: 'new', e: 'reject', f: 'unknown',
  g: 'changes edges', i: 'added', j: 'lost dependency'};
 const old = await fixture(t, root, admission, 'old', before);
 const current = await fixture(t, root, admission, 'new', after);
 const oldGraph = Object.keys(before).map(path => ({
  path, dependencies: {a: ['a'], b: ['c'], c: ['d'], g: ['h'], j: ['h']}[path] ?? []
 }));
 const newGraph = Object.keys(after).filter(path => path !== 'f').map(path => ({
  path, dependencies: {a: ['a'], b: ['c'], c: ['d'], g: ['i'], j: ['h']}[path] ?? []
 }));
 let previousReport;
 const previous = createHcieDistributedRun(old);
 const analyze = ({bytes}) => ({status: 'ANALYZED', summary: bytes.toString()});
 try {
  await until(previous, 'ANALYZE');
  assert.equal(await drain(previous, old, analyze), 9);
  await until(previous, 'DONE');
  previousReport = previous.status().report;
 } finally { previous.close(); }
 const oldA = old.queue.page().entries[0];
 const baseline = {
  runId: old.runId, maxTasks, report: previousReport, inventory: old.inventory,
  chunks: old.chunks, queue: old.queue, dependencies: oldGraph
 };
 const reviewed = [];
 const {publicKey, privateKey} = generateKeyPairSync('ed25519');
 const analyzerSha256 = hash('fixture-analyzer-v1');
 function signed(config, rows) {
  const {tenantId, revisionSha256, expectedInventoryDigest} = config.options;
  const payload = hcieDependencyManifestPayload({
   tenantId, revisionSha256, inventoryDigest: expectedInventoryDigest, policySha256, analyzerSha256
  }, rows);
  return sign(null, payload, privateKey).toString('base64');
 }
 baseline.signature = signed(old, oldGraph);
 current.dependencyTrust = {publicKey, analyzerSha256};
 current.incremental = {baseline, dependencies: newGraph};
 current.incremental.signature = signed(current, newGraph);
 const review = current.review;
 current.review = args => {
  reviewed.push(args.scope.descriptor.sourcePath);
  if (args.scope.descriptor.sourcePath === 'e') {
   const accepted = args.observation.summary === 'fresh:' + args.bytes.toString();
   return {...review(args), accepted};
  }
  return review(args);
 };
 assert.throws(() => createHcieDistributedRun({
  ...current, incremental: {...current.incremental, baseline: {...baseline, runId: 'another-run'}}
 }), /Worker queue scope mismatch/);
 assert.throws(() => createHcieDistributedRun({
  ...current, incremental: {...current.incremental, baseline: {...baseline, report: {...previousReport, policySha256: hash('other-policy')}}}
 }), /Invalid incremental baseline/);
 assert.throws(() => createHcieDistributedRun({
  ...current, dependencyTrust: {...current.dependencyTrust, analyzerSha256: hash('another-analyzer')}
 }), /signature or scope mismatch/);
 assert.throws(() => createHcieDistributedRun({...current, dependencyTrust: undefined}), /require an enrolled signer/);
 assert.throws(() => createHcieDistributedRun({
  ...current, incremental: {...current.incremental, signature: baseline.signature}
 }), /signature or scope mismatch/);
 assert.throws(() => createHcieDistributedRun({
  ...current, incremental: {...current.incremental, dependencies: []}
 }), /signature or scope mismatch/);
 let run = createHcieDistributedRun(current);
 try {
  await until(run, 'REUSE');
  assert.equal(await drain(run, current, () => assert.fail('Claimed during reuse')), 0);
  await run.step();
  assert.deepEqual(reviewed, ['a']);
  run.close();
  assert.throws(() => createHcieDistributedRun({
   ...current, incremental: {...current.incremental, dependencies: [], signature: signed(current, [])}
  }), /Coordinator policy mismatch/);
  run = createHcieDistributedRun(current);
  await until(run, 'ANALYZE');
  assert.deepEqual(reviewed, ['a', 'e']);
  const {entries} = current.queue.page();
  const cached = entries.filter(entry => entry.result?.reuseEvidence);
  assert.equal(cached.length, 1);
  const [reused] = cached;
  assert.equal(reused.path, 'a');
  assert.equal(reused.attempt, 0);
  assert.equal(reused.result.reuseEvidence.baselineTaskId, oldA.taskId);
  assert.equal(reused.result.reuseEvidence.baselineObservationSha256, oldA.result.reviewEvidence.observationSha256);
  assert.notEqual(reused.result.reviewEvidence.observationSha256, oldA.result.reviewEvidence.observationSha256);
  assert.ok(entries.slice(1).every(entry => entry.state === 'QUEUED' && entry.attempt === 0));
  const analyzed = [];
  assert.equal(await drain(run, current, ({scope, bytes}) => {
   const path = scope.descriptor.sourcePath;
   analyzed.push(path);
   return {status: 'ANALYZED', summary: path === 'e' ? 'fresh:' + bytes : bytes.toString()};
  }), 8);
  assert.deepEqual(analyzed, ['b', 'c', 'd', 'e', 'f', 'g', 'i', 'j']);
  await until(run, 'DONE');
  const report = run.status().report;
  assert.equal(report.reused, 1);
  assert.equal(report.analyzed, 9);
  assert.equal(report.incomplete, 0);
  assert.equal(report.testingComplete, false);
  const reduction = new HcieReductionStore(current.options.reductionPath, {...report, fanout: 2});
  try {
   let node = reduction.getNode(report.rootId);
   while (node.kind === 'GROUP') node = reduction.getNode(node.children[0]);
   assert.deepEqual(node.reuseEvidence, reused.result.reuseEvidence);
  } finally { reduction.close(); }
 } finally { run.close(); }
});
