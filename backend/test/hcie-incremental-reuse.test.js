import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {mkdtemp, mkdir, rm, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {DatabaseSync} from 'node:sqlite';
import {join} from 'node:path';
import assert from 'node:assert/strict';
import {test} from 'node:test';
import {HcieChunkStore} from '../src/hcie-chunk-store.js';
import {createHcieDistributedRun} from '../src/hcie-distributed-run.js';
import {hcieAnalysisContextDigest, hcieDependencyManifestPayload, isChunkAnalysisContextEquivalent} from '../src/hcie-incremental-reuse.js';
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
const analysisContext = Object.freeze({
 analyzerSha256: hash('fixture-analyzer-v1'),
 manifestProducerSha256: hash('fixture-manifest-producer-v1'),
 runtimeSha256: hash('node-runtime-v22-pinned'),
 resolverSha256: hash('typescript-resolver-v5-pinned'),
 configurationSha256: hash('build-and-runtime-configuration-v1'),
 externalInputsSha256: hash('external-input-lock-manifest-v1')
});
const analysisContextSha256 = hcieAnalysisContextDigest(analysisContext);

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
 for (const [sourcePath, contents] of Object.entries(files)) {
  const input = join(dir, sourcePath);
  await writeFile(input, contents);
  entries.push({path: sourcePath, sha256: hash(contents), bytes: Buffer.byteLength(contents), status: 'INDEXED', reason: null});
  assert.deepEqual(await store.capture(input), {sha256: hash(contents), bytes: Buffer.byteLength(contents)});
 }
 inventory.append(entries);
 const sorted = entries.sort((a, b) => Buffer.compare(Buffer.from(a.path), Buffer.from(b.path)));
 const expectedInventoryDigest = hash(revisionSha256 + '\n' + sorted.map(entry => JSON.stringify(entry) + '\n').join(''));
 const config = {
  runId, coordinatorPath: join(dir, 'coordinator.sqlite'), inventory, store, chunks, queue, runAdmission,
  options: {...settings, expectedInventoryDigest, expectedFileCount: entries.length,
   maxSourceBytes: 2048, reductionPath: join(dir, 'reduction.sqlite'), fanout: 2,
   analyzerSha256: analysisContext.analyzerSha256, analysisContextSha256},
  workers: [worker], maxActive: 1, checkCapacity: () => true,
  review({scope, bytes, observation, observationSha256}) {
   return {accepted: observation.summary === bytes.toString(), observationSha256,
    chunkSha256: scope.descriptor.chunkSha256, reviewerId: 'reviewer', reviewerDefinitionSha256: 'e'.repeat(64)};
  }
 };
 return config;
}

async function until(run, phase) {
 for (let i = 0; i < 160 && run.status().phase !== phase; i++) await run.step();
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

function graphRows(files, variant) {
 const edges = {
  a: ['a'], b: ['c'], c: ['d'], g: [variant === 'old' ? 'h' : 'i'],
  j: ['h'], k: ['package-lock.json'], m: ['tsconfig.json']
 };
 return Object.keys(files).map(path => ({
  path, dependencies: edges[path] ?? [],
  unresolvedExternal: path === 'u' ? ['npm:missing-package'] : [],
  coverage: variant === 'new' && path === 'f' ? 'UNKNOWN' : 'COMPLETE'
 }));
}

test('signed incremental manifests bind analyzer, runtime, resolver, configuration and external inputs', () => {
 assert.throws(() => hcieAnalysisContextDigest({...analysisContext, runtimeSha256: undefined}), /Complete analyzer/);
 assert.throws(() => hcieAnalysisContextDigest({...analysisContext, resolverSha256: 'bad'}), /Complete analyzer/);
 assert.notEqual(analysisContextSha256, hcieAnalysisContextDigest({
  ...analysisContext, runtimeSha256: hash('different-runtime')
 }));
 assert.notEqual(analysisContextSha256, hcieAnalysisContextDigest({
  ...analysisContext, manifestProducerSha256: hash('different-manifest-producer')
 }));
 assert.notEqual(analysisContextSha256, hcieAnalysisContextDigest({
  ...analysisContext, resolverSha256: hash('different-resolver')
 }));
 assert.notEqual(analysisContextSha256, hcieAnalysisContextDigest({
  ...analysisContext, configurationSha256: hash('different-configuration')
 }));
 assert.notEqual(analysisContextSha256, hcieAnalysisContextDigest({
  ...analysisContext, externalInputsSha256: hash('different-external-inputs')
 }));
});

test('incremental scheduling reuses only complete signed closures and matches independent full reanalysis', async t => {
 const root = await mkdtemp(join(tmpdir(), 'hcie-incremental-'));
 t.after(() => rm(root, {recursive: true, force: true}));
 const budget = {runs: 3, sourceBytes: 6144, tasks: maxTasks * 3, workers: 3};
 const admission = new HcieRunAdmission(join(root, 'budgets.sqlite'), {tenant: budget, global: budget});
 t.after(() => admission.close());
 const before = {
  a: 'keep', b: 'dependent', c: 'bridge', d: 'old', e: 'reject', f: 'unknown',
  g: 'changes edges', h: 'removed', j: 'lost dependency', k: 'lockfile dependent',
  m: 'configuration dependent', 'tsconfig.json': '{"strict":true}',
  'package-lock.json': '{"lockfileVersion":3}', u: 'external import'
 };
 const after = {
  a: 'keep', b: 'dependent', c: 'bridge', d: 'new', e: 'reject', f: 'unknown',
  g: 'changes edges', i: 'added', j: 'lost dependency', k: 'lockfile dependent',
  m: 'configuration dependent', 'tsconfig.json': '{"strict":false}',
  'package-lock.json': '{"lockfileVersion":3}', u: 'external import'
 };
 const old = await fixture(t, root, admission, 'old', before);
 const current = await fixture(t, root, admission, 'new', after);
 const oldGraph = graphRows(before, 'old');
 const newGraph = graphRows(after, 'new');
 let previousReport;
 const previous = createHcieDistributedRun(old);
 const analyzeBaseline = ({bytes}) => ({status: 'ANALYZED', summary: bytes.toString()});
 try {
  await until(previous, 'ANALYZE');
  assert.equal(await drain(previous, old, analyzeBaseline), Object.keys(before).length);
  await until(previous, 'DONE');
  previousReport = previous.status().report;
 } finally { previous.close(); }
 const baseline = {
  runId: old.runId, maxTasks, report: previousReport, inventory: old.inventory,
  chunks: old.chunks, queue: old.queue, dependencies: oldGraph,
  analyzerSha256: analysisContext.analyzerSha256, analysisContextSha256
 };
 const reviewed = [];
 const {publicKey, privateKey} = generateKeyPairSync('ed25519');
 function signed(config, rows) {
  const {tenantId, revisionSha256, expectedInventoryDigest, analyzerSha256} = config.options;
  const payload = hcieDependencyManifestPayload({
   tenantId, revisionSha256, inventoryDigest: expectedInventoryDigest, policySha256,
   analyzerSha256, analysisContextSha256
  }, rows);
  return sign(null, payload, privateKey).toString('base64');
 }
 baseline.signature = signed(old, oldGraph);
 const signerSha256 = hash(publicKey.export({type: 'spki', format: 'der'}));
 current.dependencyTrust = {publicKey, signerSha256, analyzerSha256: analysisContext.analyzerSha256, analysisContextSha256};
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
  ...current, incremental: {...current.incremental, baseline: {...baseline,
   report: {...previousReport, revisionSha256: hash('wrong-revision')}}}
 }), /Worker queue scope mismatch/);
 assert.throws(() => createHcieDistributedRun({
  ...current, incremental: {...current.incremental, baseline: {...baseline, report: {...previousReport, policySha256: hash('other-policy')}}}
 }), /Invalid incremental baseline/);
 assert.throws(() => createHcieDistributedRun({
  ...current, dependencyTrust: {...current.dependencyTrust, analyzerSha256: hash('another-analyzer')}
 }), /analyzer or analysis-context mismatch|signature or scope mismatch/);
 assert.throws(() => createHcieDistributedRun({
  ...current, dependencyTrust: {...current.dependencyTrust, signerSha256: hash('untrusted-signer')}
 }), /signer not enrolled/);
 const changedRuntime = hcieAnalysisContextDigest({...analysisContext, runtimeSha256: hash('runtime-v2')});
 assert.throws(() => createHcieDistributedRun({
  ...current, options: {...current.options, analysisContextSha256: changedRuntime}
 }), /analyzer or analysis-context mismatch/);
 assert.throws(() => createHcieDistributedRun({
  ...current, dependencyTrust: {...current.dependencyTrust, analysisContextSha256: changedRuntime}
 }), /analyzer or analysis-context mismatch/);
 assert.throws(() => createHcieDistributedRun({...current, dependencyTrust: undefined}), /enrolled signer and signed manifests/);
 assert.throws(() => createHcieDistributedRun({
  ...current, dependencyTrust: undefined,
  incremental: {...current.incremental, signature: undefined, baseline: {...baseline, signature: undefined}}
 }), /enrolled signer and signed manifests/);
 assert.throws(() => createHcieDistributedRun({
  ...current, incremental: {...current.incremental, signature: baseline.signature}
 }), /signature or scope mismatch/);
 assert.throws(() => createHcieDistributedRun({
  ...current, incremental: {...current.incremental, dependencies: []}
 }), /Dependency manifest coverage mismatch/);
 // Quota-bound composition reserves before ingesting a target inventory.
 // Reopen with a partial inventory, retaining its exact original reservation.
 const physical = {...budget,storageBytes:100};
 const storageLedger = new HcieRunAdmission(join(root,'quota.sqlite'), {tenant:physical,global:physical});
 t.after(() => storageLedger.close());
 const pending = await fixture(t,root,storageLedger,'pending',after);
 const rows = pending.inventory.page().entries;
 pending.inventory = new HcieInventoryStore(join(root,'pending-intake.sqlite'),pending.options);
 t.after(() => pending.inventory.close());
 pending.options.maxStorageBytes = 100;
 pending.dependencyTrust = current.dependencyTrust;
 pending.incremental = current.incremental;
 assert.throws(() => createHcieDistributedRun({...pending,incremental:{...pending.incremental,signature:baseline.signature}}),
  /signature or scope mismatch/);
 assert.equal(storageLedger.inspectCapacity('tenant').used.global.storageBytes,0);
 let pendingCapacity = true;
 const pendingReview = pending.review;
 pending.checkCapacity = () => pendingCapacity;
 pending.review = input => {
  pendingCapacity = false;
  return pendingReview(input);
 };
 let intake = createHcieDistributedRun(pending);
 try {
  assert.equal(storageLedger.inspectCapacity('tenant').available.storageBytes,0);
  await assert.rejects(intake.step(), /Dependency manifest coverage mismatch/);
  pending.inventory.append(rows.slice(0,3));
  intake.close();
  intake = createHcieDistributedRun(pending);
  await assert.rejects(intake.step(), /Dependency manifest coverage mismatch/);
  assert.equal(intake.status().cursor,'');
  pending.inventory.append(rows.slice(3));
  await until(intake,'REUSE');
  const checkpoint = intake.status();
  assert.deepEqual(await intake.step(),{status:'PAUSED',phase:'REUSE'});
  assert.deepEqual(intake.status(),checkpoint);
  assert.equal(pending.queue.page().entries[0].state,'QUEUED');
  assert.equal(pending.queue.page().entries[0].result,null);
  intake.close();
  pendingCapacity = true;
  pending.review = pendingReview;
  intake = createHcieDistributedRun(pending);
  assert.deepEqual(intake.status(),checkpoint);
  await intake.step();
  const [reused] = pending.queue.page().entries;
  assert.equal(reused.state,'ANALYZED');
  assert.equal(reused.attempt,0);
  assert.equal(reused.result.reuseEvidence.baselineRunId,baseline.runId);
  assert.equal(storageLedger.inspectCapacity('tenant').used.global.runs,1);
 } finally { intake.close(); }
 let run = createHcieDistributedRun(current);
 let cached = [];
 let report;
 try {
  await until(run, 'REUSE');
  assert.equal(await drain(run, current, () => assert.fail('Claimed during reuse')), 0);
  await run.step();
  assert.deepEqual(reviewed, ['a']);
  run.close();
  // A seal row alone does not establish that both inventories still match
  // the signed scope on restart.
  for (const dir of ['old','new']) {
   const db = new DatabaseSync(join(root,dir,'inventory.sqlite'));
   try {
    const original = db.prepare("SELECT entry FROM hcie_files WHERE path='d'").get().entry;
    const update = db.prepare("UPDATE hcie_files SET entry=? WHERE path='d'");
    update.run(JSON.stringify({...JSON.parse(original),sha256:hash('corrupted')}));
    assert.throws(() => createHcieDistributedRun(current), /Dependency inventory digest mismatch/);
    update.run(original);
   } finally { db.close(); }
  }
  const changedExternalGraph = newGraph.map(row => row.path === 'u' ? {...row, unresolvedExternal: ['npm:other-package']} : row);
  assert.throws(() => createHcieDistributedRun({
   ...current, incremental: {...current.incremental, dependencies: changedExternalGraph,
    signature: signed(current, changedExternalGraph)}
  }), /Coordinator policy mismatch/);
  run = createHcieDistributedRun(current);
  await until(run, 'ANALYZE');
  assert.ok(reviewed.includes('e'));
  assert.equal(reviewed.includes('u'), false);
  assert.equal(reviewed.includes('m'), false);
  const {entries} = current.queue.page();
  cached = entries.filter(entry => entry.result?.reuseEvidence);
  assert.equal(cached.length, 3);
  assert.deepEqual(cached.map(entry => entry.path).sort(), ['a', 'k', 'package-lock.json']);
  for (const entry of cached) {
   const prior = old.queue.page().entries.find(candidate => candidate.path === entry.path);
   assert.ok(prior);
   assert.equal(entry.attempt, 0);
   assert.equal(entry.result.reuseEvidence.baselineTaskId, prior.taskId);
   assert.equal(entry.result.reuseEvidence.baselineObservationSha256, prior.result.reviewEvidence.observationSha256);
   assert.notEqual(entry.result.reviewEvidence.observationSha256, prior.result.reviewEvidence.observationSha256);
  }
  assert.ok(entries.filter(entry => !entry.result?.reuseEvidence).every(entry => entry.state === 'QUEUED' && entry.attempt === 0));
  const analyzed = [];
  const analyzeCurrent = ({scope, bytes}) => {
   const sourcePath = scope.descriptor.sourcePath;
   analyzed.push(sourcePath);
   return {status: 'ANALYZED', summary: sourcePath === 'e' ? 'fresh:' + bytes.toString() : bytes.toString()};
  };
  assert.equal(await drain(run, current, analyzeCurrent), Object.keys(after).length - cached.length);
  assert.deepEqual(analyzed.sort(), ['b', 'c', 'd', 'e', 'f', 'g', 'i', 'j', 'm', 'tsconfig.json', 'u'].sort());
  await until(run, 'DONE');
  report = run.status().report;
  assert.equal(report.reused, cached.length);
  assert.equal(report.analyzed, Object.keys(after).length);
  assert.equal(report.incomplete, 0);
  assert.equal(report.testingComplete, false);
  const reduction = new HcieReductionStore(current.options.reductionPath, {...report, fanout: 2});
  try {
   const collectReuse = id => {
    const node = reduction.getNode(id);
    return node.kind === 'GROUP' ? node.children.flatMap(collectReuse) : node.reuseEvidence ? [node.reuseEvidence] : [];
   };
   const reduced = collectReuse(report.rootId).sort((a, b) => a.baselineTaskId.localeCompare(b.baselineTaskId));
   const expected = cached.map(entry => entry.result.reuseEvidence).sort((a, b) => a.baselineTaskId.localeCompare(b.baselineTaskId));
   assert.deepEqual(reduced, expected);
  } finally { reduction.close(); }

  const full = await fixture(t, root, admission, 'full', after);
  full.review = current.review;
  const fullRun = createHcieDistributedRun(full);
  try {
   await until(fullRun, 'ANALYZE');
   const fullCount = await drain(fullRun, full, ({scope, bytes}) => ({
    status: 'ANALYZED',
    summary: scope.descriptor.sourcePath === 'e' ? 'fresh:' + bytes.toString() : bytes.toString()
   }));
   assert.equal(fullCount, Object.keys(after).length);
   await until(fullRun, 'DONE');
   const fullEntries = full.queue.page().entries;
   for (const reused of cached) {
    const independentlyAnalyzed = fullEntries.find(entry => entry.path === reused.path && entry.index === reused.index);
    assert.equal(independentlyAnalyzed?.result?.status, 'ANALYZED');
    assert.deepEqual(
     {status: reused.result.status, summary: reused.result.summary, chunkId: reused.result.chunkId,
      chunkSha256: reused.result.chunkSha256, policySha256: reused.result.policySha256},
     {status: independentlyAnalyzed.result.status, summary: independentlyAnalyzed.result.summary,
      chunkId: independentlyAnalyzed.result.chunkId, chunkSha256: independentlyAnalyzed.result.chunkSha256,
      policySha256: independentlyAnalyzed.result.policySha256}
    );
   }
  } finally { fullRun.close(); }
 } finally { run.close(); }
});
