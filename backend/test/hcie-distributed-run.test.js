import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {hcieMapReviewPayload,hcieMapReviewerKeySha256} from '../src/hcie-review-evidence.js';
import {createServer} from 'node:http';
import {mkdtemp, rename, rm, writeFile, copyFile, link} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join,dirname} from 'node:path';
import {setTimeout as delay} from 'node:timers/promises';
import {DatabaseSync} from 'node:sqlite';
import {createHcieDistributedRun} from '../src/hcie-distributed-run.js';
import {runHcieRemoteWorkerOnce} from '../src/hcie-remote-worker.js';
import {HcieChunkStore} from '../src/hcie-chunk-store.js';
import {HcieInventoryStore} from '../src/hcie-inventory-store.js';
import {HcieMapQueue} from '../src/hcie-map-queue.js';
import {HcieRunAdmission} from '../src/hcie-run-admission.js';
import {HcieSourceStore} from '../src/hcie-source-store.js';
import {createHcieCoverageProfile} from '../src/hcie-coverage-profile.js';
import {DurableExecution} from '../src/durable-execution.js';
import {createTraceabilityPlan} from '../src/requirement-traceability.js';
import {runWholeSystemAssurance} from '../src/whole-system-assurance.js';

const revisionSha256 = 'a'.repeat(64);
const policySha256 = 'b'.repeat(64);
const firstWorker = {workerId: 'worker-a', token: 'c'.repeat(64)};
const nextWorker = {workerId: 'worker-b', token: 'd'.repeat(64)};

async function fixture(t, {runId = 'run-one', tenantId = 'test-tenant', contents = 'one two thrd', maxTasks = 3, maxSourceBytes = 12, ...overrides} = {}) {
 const root = await mkdtemp(join(tmpdir(), 'hcie-distributed-'));
 const store = new HcieSourceStore(join(root, 'objects'));
 const inventory = new HcieInventoryStore(join(root, 'inventory.sqlite'), {revisionSha256});
 const chunks = new HcieChunkStore(join(root, 'chunks.sqlite'), {revisionSha256});
 const queuePath = join(root, 'queue.sqlite');
 const queuePolicy = {tenantId, runId, revisionSha256, policySha256, maxTasks, maxAttempts: 2};
 const queue = new HcieMapQueue(queuePath, queuePolicy);
 const budget = {runs: 1, sourceBytes: maxSourceBytes, tasks: maxTasks, workers: 2};
 const runAdmission = new HcieRunAdmission(join(root, 'budgets.sqlite'), {tenant: budget, global: budget});
 t.after(async () => {
  runAdmission.close();
  queue.close();
  chunks.close();
  inventory.close();
  await rm(root, {recursive: true, force: true});
 });
 const source = join(root, 'source');
 await writeFile(source, contents);
 inventory.append([{path: 'src/input', ...await store.capture(source), status:'INDEXED', reason:null}]);
 const expectedInventoryDigest = createHash('sha256')
  .update(revisionSha256 + '\n' + JSON.stringify(inventory.page().entries[0]) + '\n').digest('hex');
 const options = {
  ...queuePolicy, reductionPath: join(root, 'reduction.sqlite'), expectedInventoryDigest,
  expectedFileCount: 1, maxChunkBytes: 4, maxSourceBytes, fanout: 2, ...overrides
 };
 const reviewed = [];
 const config = {
  runId, coordinatorPath: join(root, 'coordinator.sqlite'), options, inventory, store, chunks, queue,
  workers: [firstWorker, nextWorker], maxActive: 2, runAdmission, checkCapacity: () => true,
  review({scope, bytes, observation, observationSha256}) {
   reviewed.push(bytes.toString());
   return {
    accepted: observation.summary === bytes.toString(),
    observationSha256, chunkSha256: scope.descriptor.chunkSha256,
    reviewerId: 'test-reviewer', reviewerDefinitionSha256: 'e'.repeat(64)
   };
  }
 };
 return {config, queue, queuePath, queuePolicy, reviewed};
}

async function start(config) {
 const run = createHcieDistributedRun(config);
 const address = await run.service.listen();
 return {
  run,
  origin: 'http://127.0.0.1:' + address.port,
  async close() {
   run.service.server.closeAllConnections();
   await new Promise(resolve => run.service.server.close(resolve));
   run.close();
  }
 };
}

function work(origin, worker, analyze) {
 return runHcieRemoteWorkerOnce({origin, workerId: worker.workerId, credential: worker.token, revisionSha256, policySha256, analyze});
}

async function until(run, phase) {
 for (let i = 0; i < 40 && run.status().phase !== phase; i++) await run.step();
 assert.equal(run.status().phase, phase);
}

test('distributed indexing consumes reviewed native grammar and binds it across restart', async t => {
 const {config} = await fixture(t);
 const [entry] = config.inventory.page().entries;
 const report = {schemaVersion: 1, status: 'PARSED', executed: false, productionReady: false,
  semanticAnalysis: 'NOT_IMPLEMENTED', language: 'julia', sourcePath: entry.path,
  sourceSha256: entry.sha256, sourceBytes: entry.bytes, toolchainSha256: 'f'.repeat(64),
  nodes: [[-1, 0, 12, 'source_file'], [0, 0, 4, 'identifier']]};
 let reads = 0;
 let trusted = true;
 const reviewedGrammar = {
  policySha256: '1'.repeat(64),
  lookup(scope) {
   assert.equal(scope.tenantId, config.options.tenantId);
   assert.equal(scope.revisionSha256, revisionSha256);
   assert.deepEqual(scope.entry, entry);
   return {
    observation: {status: 'PASSED'},
    expected: {runId: 'parser-run', profileId: 'grammar-syntax:julia', revisionSha256, definitionSha256: '2'.repeat(64)},
    runtime: {
     readBundle: async () => {
      reads++;
      return {report, decision: {body: {reviewerKeyId: 'independent-parser'}}};
     },
     verifyStored: async () => trusted,
    },
   };
  },
 };
 const options = {...config, reviewedGrammar};
 let run = createHcieDistributedRun(options);
 try {
  report.sourcePath = 'different/file';
  await assert.rejects(run.step(), /does not match inventory/);
  assert.throws(() => config.chunks.page({path: entry.path}), /not sealed/);
  report.sourcePath = entry.path;
  trusted = false;
  await assert.rejects(run.step(), /Reviewed native grammar/);
  assert.equal(run.status().cursor, '');
  run.close();
  run = null;
  assert.throws(() => createHcieDistributedRun({...options, reviewedGrammar: {
   ...reviewedGrammar, policySha256: '3'.repeat(64),
  }}), /policy mismatch/);
  run = createHcieDistributedRun(options);
  trusted = true;
  await until(run, 'ANALYZE');
  assert.equal(reads, 4);
  const {entries} = config.chunks.page({path: entry.path});
  assert.deepEqual(entries.map(chunk => chunk.partitionMode), ['AST_BOUNDARY', 'BYTE_FALLBACK', 'BYTE_FALLBACK']);
  assert.ok(entries.every(chunk => chunk.parserReviewerId === 'independent-parser'));
 } finally {
  run?.close();
 }
});

test('distributed grammar lookup requires explicit fallback and stops on lost capacity', async t => {
 const {config} = await fixture(t);
 let fallback;
 let capacity = true;
 let run = createHcieDistributedRun({...config, checkCapacity: () => capacity, reviewedGrammar: {
  policySha256: '1'.repeat(64),
  lookup() {
   if (fallback === null) capacity = false;
   return fallback;
  },
 }});
 try {
  await assert.rejects(run.step(), /does not match inventory/);
  fallback = null;
  assert.deepEqual(await run.step(), {status: 'PAUSED', phase: 'INDEX'});
  assert.equal(run.status().cursor, '');
  capacity = true;
  const reopened = {...config, reviewedGrammar: {policySha256: '1'.repeat(64), lookup: () => null}};
  run.close();
  run = null;
  run = createHcieDistributedRun(reopened);
  await until(run, 'ANALYZE');
  assert.ok(config.chunks.page({path: 'src/input'}).entries.every(chunk => !chunk.partitionMode));
 } finally {
  run?.close();
 }
});

test('coverage registration binds both independent runs to the same reviewed grammar policy', async t => {
 const {config: collector} = await fixture(t, {runId: 'grammar-collector'});
 const {config: reviewer} = await fixture(t, {runId: 'grammar-reviewer'});
 const registration = {
  collector, reviewer, profileId: 'repository-coverage', environmentId: 'hcie-loopback',
  checkCapacity: () => true, driveWorker: () => {},
 };
 assert.throws(() => createHcieCoverageProfile(registration), /Separate bounded HCIE/);
 collector.workers = [firstWorker];
 reviewer.workers = [{...nextWorker, token: firstWorker.token}];
 assert.throws(() => createHcieCoverageProfile(registration), /Separate bounded HCIE/);
 reviewer.workers = [{...nextWorker, workerId: firstWorker.workerId}];
 assert.throws(() => createHcieCoverageProfile(registration), /Separate bounded HCIE/);
 reviewer.workers = [nextWorker];
 reviewer.incremental = {};
 assert.throws(() => createHcieCoverageProfile(registration), /Separate bounded HCIE/);
 delete reviewer.incremental;
 const plain = createHcieCoverageProfile(registration);
 reviewer.workers = [{...nextWorker, workerId:'different-review-worker'}];
 assert.notEqual(createHcieCoverageProfile(registration).definitionSha256, plain.definitionSha256);
 reviewer.workers = [nextWorker];
 collector.reviewedGrammar = {policySha256: '1'.repeat(64), lookup: () => null};
 assert.throws(() => createHcieCoverageProfile(registration), /Separate bounded HCIE/);
 reviewer.reviewedGrammar = {policySha256: '2'.repeat(64), lookup: () => null};
 assert.throws(() => createHcieCoverageProfile(registration), /Separate bounded HCIE/);
 reviewer.reviewedGrammar.policySha256 = collector.reviewedGrammar.policySha256;
 const enrolled = createHcieCoverageProfile(registration);
 assert.notEqual(enrolled.definitionSha256, plain.definitionSha256);
 delete collector.reviewedGrammar;
 collector.options.grammarEvidence = {policySha256: '1'.repeat(64), resolve: () => null};
 assert.throws(() => createHcieCoverageProfile(registration), /Separate bounded HCIE/);
 delete reviewer.reviewedGrammar;
 reviewer.options.grammarEvidence = {...collector.options.grammarEvidence};
 const custom = createHcieCoverageProfile(registration);
 assert.notEqual(custom.definitionSha256, plain.definitionSha256);
 assert.notEqual(custom.definitionSha256, enrolled.definitionSha256);
});

test('whole-system journal independently verifies distributed repository coverage', async t => {
 for (const scenario of ['complete', 'incomplete', 'disagreement']) {
  const {config:collector}=await fixture(t, {runId:'collect-'+scenario});
  const {config:reviewer}=await fixture(t, {runId:'review-'+scenario});
  collector.workers = [firstWorker];
  reviewer.workers = [nextWorker];
  const profileId='repository-coverage',environmentId='hcie-loopback',componentId='source-inventory';
  const profile=createHcieCoverageProfile({profileId,environmentId,collector,reviewer,checkCapacity:()=>true,
   maxSteps:40,driveWorker:({origin,role})=>work(origin,role==='reviewer'?nextWorker:firstWorker,({bytes})=>({
    status:'ANALYZED',
    summary:scenario==='incomplete'||(scenario==='disagreement'&&bytes.toString()===(role==='reviewer'?'thrd':'one '))
     ?'incorrect':bytes.toString(),
   })),
  });
  const {definitionSha256}=profile;
  const plan=createTraceabilityPlan({revisionSha256,requirements:[{id:profileId,title:'All scheduled source chunks independently reviewed'}],
   tests:[{id:profileId,environmentId,definitionSha256,requirementIds:[profileId]}]});
  const component={id:componentId,revisionSha256,runStatus:'NOT_EXECUTED',semanticAnalysis:'NOT_IMPLEMENTED',proof:'NOT_A_PROOF',wholeSystem:'NOT_ASSURED'};
  const input={catalogSemanticAnalysis:'NOT_IMPLEMENTED',components:[component],propertyManifest:{
   revisionSha256,properties:[{id:profileId,componentIds:[componentId],assumptions:[]}],
  }};
  const journal=new DurableExecution(collector.coordinatorPath+'.journal',{profiles:[profile]});
  try{
   const execute=()=>runWholeSystemAssurance(input,{journal,plan,cycleId:'coverage',checkCapacity:()=>true,
    bindings:[{testId:profileId,profileId,environmentId,definitionSha256,componentId}]});
   const report=await execute();
   const [property]=report.propertyTrace.properties;
   assert.equal(property.evidenceStatus, {complete:'DECLARED_CHECKS_REVIEWED',incomplete:'REVIEWED_FINDING',
    disagreement:'UNRESOLVED'}[scenario]);
   assert.equal(report.wholeSystem,'NOT_ASSURED');
   if(scenario==='complete'){
    const [job]=journal.historyPage().entries;
    assert.equal(job.result.observation.report.expectedCount,3);
    assert.equal(job.result.observation.report.testingComplete,false);
    const reduction=new DatabaseSync(collector.options.reductionPath);
    try{
     reduction.prepare("UPDATE reduce_nodes SET body='{}' WHERE level=0 AND position=0").run();
    }finally{reduction.close();}
    const stale=await execute();
    assert.equal(stale.propertyTrace.properties[0].evidenceStatus,'UNRESOLVED');
    assert.equal(stale.execution.attempts,0);
   }
  }finally{journal.close();}
 }
});

test('remote workers resume durable scheduling and reduce independently reviewed evidence', async t => {
 const {config, queue, queuePath, reviewed} = await fixture(t);
 let server = await start(config);
 const analyzer = ({bytes}) => ({status: 'ANALYZED', summary: bytes.toString()});
 try {
  assert.deepEqual(await work(server.origin, firstWorker, analyzer), {status: 'IDLE'});
  await until(server.run, 'ANALYZE');
  await server.run.step();
  assert.equal((await server.run.step()).status, 'WAITING');

  // Simulate a worker losing its process after receiving the first durable lease.
  const claim = await fetch(server.origin + '/hcie/claim', {
   method: 'POST',
   headers: {'content-type': 'application/json', 'x-worker-id': firstWorker.workerId, authorization: 'Bearer ' + firstWorker.token},
   body: '{}'
  });
  const abandoned = (await claim.json()).result;
  assert.equal(abandoned.attempt, 1);
  assert.equal(Buffer.from(abandoned.source.bytes, 'base64').toString(), 'one ');
  await server.close();
  server = await start(config);
  const db = new DatabaseSync(queuePath);
  try {
   // Deterministic elapsed-lease fixture.
   db.prepare('UPDATE map_tasks SET until_ms=0 WHERE id=?').run(abandoned.taskId);
  } finally { db.close(); }
  await server.run.step();
  assert.equal(queue.page().entries[0].state, 'QUEUED');
  await assert.rejects(work(server.origin, {...firstWorker, token: nextWorker.token}, analyzer), /401/);
  const recovered = await work(server.origin, nextWorker, analyzer);
  assert.deepEqual(recovered, {taskId: abandoned.taskId, status: 'RECORDED'});
  assert.equal(queue.page().entries[0].attempt, 2);

  const results = await Promise.all([
   work(server.origin, firstWorker, analyzer),
   work(server.origin, nextWorker, () => ({status: 'ANALYZED', summary: 'unverified interpretation'}))
  ]);
  assert.ok(results.every(result => result.status === 'RECORDED'));
  assert.deepEqual(reviewed.sort(), ['one ', 'thrd', 'two ']);
  await until(server.run, 'DONE');
  assert.equal(server.run.status().report.analyzed, 2);
  assert.equal(server.run.status().report.incomplete, 1);
  assert.equal(server.run.status().report.testingComplete, false);
  assert.deepEqual(await work(server.origin, nextWorker, analyzer), {status: 'IDLE'});
 } finally { await server.close(); }
});

test('a remote worker renews through the transport and commits after the original lease', {timeout: 15000}, async t => {
 const {config, queue, reviewed} = await fixture(t);
 const leaseMs = 700;
 const server = await start({...config, leaseMs, maxAttemptMs: 4000});
 try {
  await until(server.run, 'ANALYZE');
  // The analyzer outlives the first lease. An in-flight renew must not be
  // aborted by the worker's previous expiry timer; the server remains the authority.
  const outcome = await work(server.origin, firstWorker, async ({bytes, signal}) => {
   await delay(leaseMs + 400, undefined, {signal});
   return {status: 'ANALYZED', summary: bytes.toString()};
  });
  assert.equal(outcome.status, 'RECORDED');
  assert.deepEqual(reviewed, ['one ']);
  const [entry] = queue.page().entries;
  assert.equal(entry.taskId, outcome.taskId);
  assert.equal(entry.attempt, 1);
  assert.equal(entry.state, 'ANALYZED');
 } finally { await server.close(); }
});

test('a renew response delivered after the previous local deadline still commits', {timeout: 20000}, async t => {
 const {config, queue, reviewed} = await fixture(t);
 const leaseMs = 2000;
 const server = await start({...config, leaseMs, maxAttemptMs: 12000});
 const originalFetch = globalThis.fetch;
 let delayedRenewals = 0;
 globalThis.fetch = async (input, init) => {
  const response = await originalFetch(input, init);
  const target = typeof input === 'string' ? input : input instanceof URL ? input.href : input?.url;
  // The server has already extended the lease. Deliver that response only after
  // the previous local deadline, and leave later renewals on the normal path.
  if (delayedRenewals === 0 && typeof target === 'string' && target.endsWith('/hcie/renew')) {
   delayedRenewals++;
   await delay(Math.floor(leaseMs / 2) + 200);
  }
  return response;
 };
 try {
  await until(server.run, 'ANALYZE');
  const outcome = await work(server.origin, firstWorker, async ({bytes, signal}) => {
   await delay(leaseMs + 700, undefined, {signal});
   return {status: 'ANALYZED', summary: bytes.toString()};
  });
  assert.equal(delayedRenewals, 1);
  assert.equal(outcome.status, 'RECORDED');
  assert.deepEqual(reviewed, ['one ']);
  const [entry] = queue.page().entries;
  assert.equal(entry.taskId, outcome.taskId);
  assert.equal(entry.attempt, 1);
  assert.equal(entry.state, 'ANALYZED');
 } finally {
  globalThis.fetch = originalFetch;
  await server.close();
 }
});

test('a renewal the server rejects does not record an observation', {timeout: 15000}, async t => {
 const {config, queue, reviewed} = await fixture(t);
 const server = await start({...config, leaseMs: 800, maxAttemptMs: 4000});
 const originalFetch = globalThis.fetch;
 let rejectedRenewals = 0;
 globalThis.fetch = async (input, init) => {
  const target = typeof input === 'string' ? input : input instanceof URL ? input.href : input?.url;
  if (typeof target === 'string' && target.endsWith('/hcie/renew')) {
   rejectedRenewals++;
   return new Response(JSON.stringify({result: null}), {status: 200, headers: {'content-type': 'application/json'}});
  }
  return originalFetch(input, init);
 };
 try {
  await until(server.run, 'ANALYZE');
  const outcome = await work(server.origin, firstWorker, async ({bytes, signal}) => {
   await delay(3000, undefined, {signal});
   return {status: 'ANALYZED', summary: bytes.toString()};
  });
  assert.ok(rejectedRenewals >= 1);
  assert.equal(outcome.status, 'INTERRUPTED');
  assert.deepEqual(reviewed, []);
  const [entry] = queue.page().entries;
  assert.equal(entry.taskId, outcome.taskId);
  assert.equal(entry.result, null);
  assert.notEqual(entry.state, 'ANALYZED');
 } finally {
  globalThis.fetch = originalFetch;
  await server.close();
 }
});

test('a different worker cannot renew a lease it does not own', {timeout: 15000}, async t => {
 const {config, queue, queuePath, reviewed} = await fixture(t);
 const server = await start({...config, leaseMs: 2000, maxAttemptMs: 8000});
 let claimed;
 let release = () => {};
 const held = new Promise(resolve => { release = resolve; });
 try {
  await until(server.run, 'ANALYZE');
  const running = work(server.origin, firstWorker, async ({bytes, signal}) => {
   const db = new DatabaseSync(queuePath, {readOnly: true, timeout: 2000});
   try {
    claimed = db.prepare("SELECT id AS taskId, token FROM map_tasks WHERE state='LEASED'").get();
   } finally { db.close(); release(); }
   await delay(1200, undefined, {signal});
   return {status: 'ANALYZED', summary: bytes.toString()};
  });
  await Promise.race([held, delay(3000).then(() => { throw Error('leased task was not observed'); })]);
  assert.equal(typeof claimed?.taskId, 'string');
  assert.equal(typeof claimed?.token, 'string');
  const response = await fetch(server.origin + '/hcie/renew', {
   method: 'POST',
   headers: {
    'content-type': 'application/json',
    'x-worker-id': nextWorker.workerId,
    authorization: 'Bearer ' + nextWorker.token,
   },
   body: JSON.stringify({taskId: claimed.taskId, token: claimed.token}),
  });
  assert.equal(response.status, 200);
  assert.equal((await response.json()).result, null);
  const outcome = await running;
  assert.equal(outcome.status, 'RECORDED');
  assert.deepEqual(reviewed, ['one ']);
  const entry = queue.page().entries.find(item => item.taskId === claimed.taskId);
  assert.equal(entry.attempt, 1);
  assert.equal(entry.state, 'ANALYZED');
 } finally { await server.close(); }
});

test('capacity loss stops remote analysis without submitting an observation', {timeout: 15000}, async t => {
 const {config, queue, reviewed} = await fixture(t);
 let ready = true;
 let refusedCapacityChecks = 0;
 const server = await start({...config, leaseMs: 700, maxAttemptMs: 4000, checkCapacity: () => {
  if (!ready) refusedCapacityChecks++;
  return ready;
 }});
 try {
  await until(server.run, 'ANALYZE');
  const outcome = await work(server.origin, firstWorker, async ({bytes, signal}) => {
   ready = false;
   await delay(5000, undefined, {signal}).catch(() => {});
   assert.equal(signal.aborted, true);
   // Even if the callback returns an observation after interruption, it cannot be submitted.
   return {status: 'ANALYZED', summary: bytes.toString()};
  });
  assert.equal(outcome.status, 'INTERRUPTED');
  assert.equal(refusedCapacityChecks, 1);
  assert.deepEqual(reviewed, []);
  const [entry] = queue.page().entries;
  assert.equal(entry.taskId, outcome.taskId);
  assert.equal(entry.result, null);
  ready = true;
  // The next worker can reclaim the original bounded attempt after expiry.
  await delay(800);
  assert.equal((await work(server.origin, nextWorker, ({bytes}) =>
   ({status: 'ANALYZED', summary: bytes.toString()}))).status, 'RECORDED');
  assert.equal(queue.page().entries[0].attempt, 2);
 } finally { await server.close(); }
});

test('tenant binding and source and task budgets fail closed', async t => {
 const {config, queue, queuePath, queuePolicy} = await fixture(t, {maxSourceBytes: 11});
 const wrongScope = {...config.options, tenantId: 'other-tenant'};
 assert.throws(() => new HcieMapQueue(queuePath, {...queuePolicy, tenantId: 'other-tenant'}), /Queue policy mismatch/);
 assert.throws(() => createHcieDistributedRun({...config, options: wrongScope}), /scope mismatch/);
 assert.throws(() => createHcieDistributedRun({...config, runId: 'other-run'}), /scope mismatch/);
 assert.throws(() => createHcieDistributedRun({...config, options: {...config.options, maxTasks: 4}}), /scope mismatch/);
 const run = createHcieDistributedRun(config);
 try {
  assert.throws(() => createHcieDistributedRun(config), /coordinator lock unavailable/);
  await assert.rejects(run.step(), /source byte budget exceeded/);
  assert.equal(run.status().phase, 'INDEX');
  assert.deepEqual(queue.page().entries, []);
 } finally { run.close(); }
});

test('per-tenant and fleet reservations survive reopen and reject changed reservations', async t => {
 const root = await mkdtemp(join(tmpdir(), 'hcie-budget-'));
 t.after(() => rm(root, {recursive: true, force: true}));
 const path = join(root, 'budgets.sqlite');
 const tenant = {runs: 4, sourceBytes: 10, tasks: 10, workers: 4};
 const global = {runs: 8, sourceBytes: 20, tasks: 20, workers: 8};
 const request = {
  runId: 'run-one', tenantId: 'tenant-one', coordinatorPath: join(root, 'coordinator1.sqlite'),
  revisionSha256, policySha256, maxSourceBytes: 10, maxTasks: 5, maxActive: 2
 };
 const initial = new HcieRunAdmission(path, {tenant, global});
 try { initial.reserve(request); } finally { initial.close(); }
 const reopened = new HcieRunAdmission(path, {tenant, global});
 try {
  reopened.reserve(request);
  assert.throws(() => reopened.reserve({...request, maxActive: 3}), /reservation mismatch/);
  const second = {...request, runId: 'run-two', coordinatorPath: join(root, 'coordinator2.sqlite')};
  assert.throws(() => reopened.reserve(second), /run budget exceeded/);
  reopened.reserve({...second, tenantId: 'tenant-two'});
  assert.throws(() => reopened.reserve({
   ...request, tenantId: 'tenant-three', runId: 'run-three', coordinatorPath: join(root, 'coordinator3.sqlite')
  }), /run budget exceeded/);
 } finally { reopened.close(); }
});

test('distributed supervisors share tenant-specific fleet limits and review only scoped source', async t => {
 const root = await mkdtemp(join(tmpdir(), 'hcie-shared-capacity-'));
 t.after(() => rm(root, {recursive: true, force: true}));
 const path = join(root, 'budgets.sqlite');
 const tenant = {runs: 1, sourceBytes: 12, tasks: 3, workers: 2};
 const global = {runs: 3, sourceBytes: 36, tasks: 9, workers: 5};
 const tenantOverrides = {'batch-tenant': {...tenant, runs: 2, sourceBytes: 24, tasks: 6, workers: 4}};
 const budget = {tenant, global, tenantOverrides};
 const ledgers = [new HcieRunAdmission(path, budget), new HcieRunAdmission(path, budget)];
 t.after(() => ledgers.forEach(ledger => ledger.close()));
 const one = await fixture(t, {runId: 'one', tenantId: 'batch-tenant', contents: 'one two thrd'});
 const two = await fixture(t, {runId: 'two', tenantId: 'default-tenant', contents: 'red blue grn'});
 const spareBatch = await fixture(t, {runId: 'spare-batch', tenantId: 'batch-tenant'});
 const spareDefault = await fixture(t, {runId: 'spare-default', tenantId: 'default-tenant'});
 const analyzer = ({bytes}) => ({status: 'ANALYZED', summary: bytes.toString()});
 const otherWorker = {workerId: 'worker-c', token: 'f'.repeat(64)};
 const active = [];
 try {
  active.push(await start({...one.config, runAdmission: ledgers[0], workers: [firstWorker]}));
  active.push(await start({...two.config, runAdmission: ledgers[1], workers: [otherWorker]}));
  assert.throws(() => createHcieDistributedRun({...spareDefault.config, runAdmission: ledgers[0], maxActive: 1}), /run budget exceeded/);
  assert.throws(() => createHcieDistributedRun({...spareBatch.config, runAdmission: ledgers[1]}), /run budget exceeded/);
  const remaining = ledgers[1].inspectCapacity('batch-tenant');
  assert.deepEqual(remaining.available, {runs: 1, sourceBytes: 12, tasks: 3, workers: 1});
  const reduced = createHcieDistributedRun({...spareBatch.config, runAdmission: ledgers[1], maxActive: 1});
  reduced.close();
  assert.deepEqual(ledgers[0].inspectCapacity('default-tenant').available, {runs: 0, sourceBytes: 0, tasks: 0, workers: 0});
  await Promise.all(active.map(async ({run}) => {
   await until(run, 'ANALYZE');
   await run.step();
  }));
  const results = await Promise.all([
   work(active[0].origin, firstWorker, analyzer),
   work(active[1].origin, otherWorker, analyzer),
  ]);
  assert.deepEqual(results.map(result => result.status), ['RECORDED', 'RECORDED']);
  assert.deepEqual(one.reviewed, ['one ']);
  assert.deepEqual(two.reviewed, ['red ']);
 } finally {
  await Promise.all(active.map(server => server.close()));
 }

 const reopened = new HcieRunAdmission(path, budget);
 try {
  assert.deepEqual(reopened.inspectCapacity('batch-tenant').used, {
   tenant: {runs: 2, sourceBytes: 24, tasks: 6, workers: 3},
   global: {runs: 3, sourceBytes: 36, tasks: 9, workers: 5},
  });
  assert.throws(() => new HcieRunAdmission(path, {tenant, global}), /budget policy mismatch/);
 } finally { reopened.close(); }
});

test('a lost submit response is recovered over a private link after coordinator restart', async t => {
 const {config, queue, queuePath, queuePolicy, reviewed} = await fixture(t);
 let server = await start(config);
 let replacement;
 let dropped = false;
 const proxy = createServer(async (req, res) => {
  try {
   const payload = [];
   for await (const bytes of req) payload.push(bytes);
   const result = await fetch(server.origin + req.url, {
    method: 'POST',
    headers: {'x-worker-id': req.headers['x-worker-id'], authorization: req.headers.authorization,
     'content-type': 'application/json'},
    body: Buffer.concat(payload)
   });
   const body = await result.text();
   if (req.url === '/hcie/submit' && !dropped && result.ok && JSON.parse(body).result === true) {
    dropped = true;
    await server.close();
    replacement = new HcieMapQueue(queuePath, queuePolicy);
    server = await start({...config, queue: replacement});
    res.destroy();
    return;
   }
   res.writeHead(result.status, {'content-type': 'application/json'});
   res.end(body);
  } catch { res.destroy(); }
 });
 await new Promise(resolve => proxy.listen(0, '127.0.0.1', resolve));
 try {
  await until(server.run, 'ANALYZE');
  const outcome = await work('http://127.0.0.1:' + proxy.address().port, firstWorker,
   ({bytes}) => ({status: 'ANALYZED', summary: bytes.toString()}));
  assert.equal(outcome.status, 'RECORDED');
  assert.equal(dropped, true);
  assert.deepEqual(reviewed, ['one ']);
  const [entry] = queue.page().entries;
  assert.equal(entry.taskId, outcome.taskId);
  assert.equal(entry.attempt, 1);
  assert.equal(entry.state, 'ANALYZED');
 } finally {
  proxy.closeAllConnections();
  await new Promise(resolve => proxy.close(resolve));
  await server.close();
  replacement?.close();
 }
});

test('physical quota reservations survive reopen and enforce tenant and fleet limits separately', async t => {
 const dir = await mkdtemp(join(tmpdir(), 'hcie-physical-budget-'));
 t.after(() => rm(dir, {recursive: true, force: true}));
 const path = join(dir, 'ledger.sqlite');
 const common = {runs: 8, sourceBytes: 100, tasks: 100, workers: 8};
 const budget = {tenant:{...common, storageBytes:10}, global:{...common, storageBytes:15}};
 const first = new HcieRunAdmission(path, budget);
 const scoped = {tenantId:'tenant-a', coordinatorPath:join(dir, 'first.sqlite'), runId:'first',
  revisionSha256, policySha256, maxSourceBytes:1, maxTasks:1, maxActive:1};
 try {
  assert.throws(() => first.reserve(scoped), /reservation policy mismatch/);
  first.reserve({...scoped, maxStorageBytes: 10});
 } finally { first.close(); }
 const reopened = new HcieRunAdmission(path, budget);
 try {
  reopened.reserve({...scoped, maxStorageBytes: 10});
  const next = {...scoped, coordinatorPath:join(dir, 'second.sqlite'), runId:'second'};
  assert.throws(() => reopened.reserve({...next, maxStorageBytes: 1}), /storage budget exceeded/);
  assert.throws(() => reopened.reserve({...next, tenantId:'tenant-b', maxStorageBytes: 6}), /storage budget exceeded/);
  reopened.reserve({...next, tenantId:'tenant-b', maxStorageBytes: 5});
 } finally { reopened.close(); }
});

test('reopening preserves worker slots and lets only the original worker finish a live attempt', async t => {
 const {config, queue, queuePath, queuePolicy, reviewed} = await fixture(t);
 const workers = [firstWorker, nextWorker];
 const settings = {...config, workers, maxActive: 1, leaseMs: 15000, maxAttemptMs: 30000};
 let server = await start(settings);
 async function request(worker, operation, body = {}) {
  const response = await fetch(server.origin + '/hcie/' + operation, {
   method: 'POST',
   headers: {'content-type': 'application/json', 'x-worker-id': worker.workerId, authorization: 'Bearer ' + worker.token},
   body: JSON.stringify(body),
  });
  assert.equal(response.status, 200);
  return (await response.json()).result;
 }
 await until(server.run, 'ANALYZE');
 const claim = await request(firstWorker, 'claim');
 const fence = {taskId: claim.taskId, token: claim.token};
 const submission = {...fence, observation: {status: 'ANALYZED', summary: 'one '}};
 await server.close();
 const reopened = new HcieMapQueue(queuePath, queuePolicy);
 // Changing the configured renewal window cannot extend an existing attempt.
 server = await start({...settings, queue: reopened, leaseMs: 60000, maxAttemptMs: 120000});
 try {
  for (const worker of workers) assert.equal(await request(worker, 'claim'), null);
  assert.equal(await request(nextWorker, 'renew', fence), null);
  assert.equal(await request(nextWorker, 'submit', submission), false);
  assert.equal(await request(nextWorker, 'defer', fence), false);
  assert.equal(await request(firstWorker, 'renew', {...fence, token: '0'.repeat(36)}), null);
  assert.deepEqual(reviewed, []);
  assert.deepEqual(await request(firstWorker, 'renew', fence), {expiresAt: claim.attemptExpiresAt});
  assert.equal(await request(firstWorker, 'submit', submission), true);
  assert.equal(await request(firstWorker, 'submit', submission), true);
  assert.deepEqual(reviewed, ['one ']);
  assert.equal(await request(firstWorker, 'renew', fence), null);
  assert.equal(queue.page().entries[0].attempt, 1);
  assert.equal(queue.page().entries[0].state, 'ANALYZED');
  assert.ok(await request(nextWorker, 'claim'));
 } finally { await server.close(); reopened.close(); }
});

test('an enrolled map worker cannot serve as the coordinator reviewer', async t => {
 const {config,queue}=await fixture(t);
 const server=await start({...config,review: input=>({...config.review(input),reviewerId:firstWorker.workerId})});
 try {
  await until(server.run,'ANALYZE');
  for (const worker of [firstWorker,nextWorker]) {
   const recorded=await work(server.origin,worker,({bytes})=>({status:'ANALYZED',summary:bytes.toString()}));
   assert.equal(recorded.status,'RECORDED');
   const task=queue.page().entries.find(entry=>entry.taskId===recorded.taskId);
   assert.equal(task.state,'INCOMPLETE');
   assert.equal(task.result.reviewEvidence,null);
  }
 } finally { await server.close(); }
});

test('coverage reopens both retained source stores and rejects orphaned map evidence', async t => {
 const collector = await fixture(t, {runId: 'collector-source'});
 const reviewer = await fixture(t, {runId: 'reviewer-source'});
 collector.config.workers = [firstWorker];
 reviewer.config.workers = [nextWorker];
 const profile = createHcieCoverageProfile({
  profileId: 'source-replay', environmentId: 'loopback',
  collector: collector.config, reviewer: reviewer.config, checkCapacity: () => true,
  driveWorker: ({origin,role}) => work(origin, role==='collector' ? firstWorker : nextWorker,
   ({bytes}) => ({status: 'ANALYZED', summary: bytes.toString()})),
 });
 const context = {profileId: profile.id, runId: 'evidence-replay', revisionSha256, definitionSha256: profile.definitionSha256};
 const observation = await profile.execute(context);
 assert.equal(await profile.verify(observation,context), true);
 for (const extra of [{testingComplete: true},{productionReady: true},{reused: 3}]) {
  const conflicting = {...observation, report: {...observation.report, ...extra}};
  conflicting.evidenceId = createHash('sha256').update(JSON.stringify({runId: context.runId, report: conflicting.report})).digest('hex');
  assert.equal(await profile.verify(conflicting,context), false);
 }
 for (const [role, worker] of [[collector,firstWorker],[reviewer,nextWorker]]) {
  assert.ok(role.queue.page().entries.every(task => task.result.workerId === worker.workerId));
 }
 const reassigned = createHcieCoverageProfile({
  profileId: profile.id, environmentId:'loopback',
  collector:{...collector.config,workers:[nextWorker]},
  reviewer:{...reviewer.config,workers:[firstWorker]}, checkCapacity:()=>true,
  driveWorker:()=>assert.fail('An existing run must not need new work'),
 });
 await assert.rejects(reassigned.execute({...context,definitionSha256:reassigned.definitionSha256}),/leaf review refused/);
 for (const {config,queuePath} of [collector,reviewer]) {
  const [entry] = config.inventory.page().entries;
  const object = join(await config.store.root(),entry.sha256);
  await rename(object, object + '.unavailable');
  assert.equal(await profile.verify(observation,context), false);
  await rename(object + '.unavailable',object);
  assert.equal(await profile.verify(observation,context), true);
  const db = new DatabaseSync(queuePath);
  try {
   db.exec("UPDATE map_tasks SET state='INCOMPLETE' WHERE seq=2");
   assert.equal(await profile.verify(observation,context), false);
   db.exec("UPDATE map_tasks SET state='ANALYZED' WHERE seq=2");
   assert.equal(await profile.verify(observation,context), true);
  } finally { db.close(); }
 }
});

test('analyzer completion while renewal is in flight cannot mask capacity refusal', {timeout: 12000}, async t => {
 const {config,queue,reviewed} = await fixture(t);
 const renewal = Promise.withResolvers();
 const release = Promise.withResolvers();
 let analyzing = false;
 const server = await start({...config, leaseMs: 1600, maxAttemptMs: 6000, checkCapacity() {
  if (!analyzing) return true;
  analyzing = false;
  renewal.resolve();
  return release.promise;
 }});
 try {
  await until(server.run,'ANALYZE');
  const result = await work(server.origin, firstWorker, async ({bytes}) => {
   analyzing = true;
   await renewal.promise;
   // The analyzer finishes before the capacity result reaches the worker.
   setImmediate(() => release.resolve(false));
   return {status: 'ANALYZED', summary: bytes.toString()};
  });
  assert.equal(result.status,'INTERRUPTED');
  assert.deepEqual(reviewed,[]);
  assert.equal(queue.page().entries[0].result,null);
 } finally { release.resolve(false); await server.close(); }
});

test('caller interruption aborts a pending renewal before the capacity gate reopens', {timeout: 10000}, async t => {
 const {config,queue,reviewed} = await fixture(t);
 const renewal = Promise.withResolvers();
 const release = Promise.withResolvers();
 const stop = new AbortController();
 let analyzing = false;
 const server = await start({...config, leaseMs: 1600, maxAttemptMs: 20000, checkCapacity() {
  if (!analyzing) return true;
  analyzing = false;
  renewal.resolve();
  return release.promise;
 }});
 try {
  await until(server.run,'ANALYZE');
  const result = await runHcieRemoteWorkerOnce({
   origin:server.origin, workerId:firstWorker.workerId, credential:firstWorker.token, revisionSha256, policySha256,
   signal:stop.signal, async analyze({bytes}) {
    analyzing = true;
    await renewal.promise;
    stop.abort();
    return {status:'ANALYZED',summary:bytes.toString()};
   }
  });
  assert.equal(result.status,'INTERRUPTED');
  assert.deepEqual(reviewed,[]);
  assert.equal(queue.page().entries[0].result,null);
 } finally { release.resolve(false); await server.close(); }
});

test('damaged retained accounting cannot create worker or storage capacity on restart', async t => {
 const dir = await mkdtemp(join(tmpdir(),'hcie-accounting-'));
 t.after(() => rm(dir,{recursive:true,force:true}));
 const budget = {runs:4,workers:2,tasks:3,sourceBytes:20,storageBytes:10};
 const policy = {tenant:budget,global:budget};
 const run = {runId:'one',tenantId:'t',coordinatorPath:join(dir,'coordinator'),revisionSha256,policySha256,
  maxActive:2,maxTasks:1,maxSourceBytes:3,maxStorageBytes:10};
 const other = {...run,runId:'two',tenantId:'other',coordinatorPath:join(dir,'other'),maxActive:1,maxStorageBytes:1};
 for (const [i, query] of [
  'UPDATE hcie_runs SET workers=1',
  'UPDATE hcie_runs SET source_bytes=1',
  'UPDATE hcie_runs SET tasks=2',
  'DELETE FROM hcie_run_storage',
  'UPDATE hcie_run_storage SET bytes=1',
  'DELETE FROM hcie_runs',
 ].entries()) {
  const path=join(dir,i+'.sqlite');
  const ledger=new HcieRunAdmission(path,policy);
  try {
   ledger.reserve(run);
   assert.equal(ledger.inspectCapacity('t').available.workers,0);
  } finally { ledger.close(); }
  const db=new DatabaseSync(path);
  try { db.exec(query); } finally { db.close(); }
  const restarted=new HcieRunAdmission(path,policy);
  try {
   assert.throws(()=>restarted.inspectCapacity('other'),/accounting mismatch/);
   assert.throws(()=>restarted.reserve(run),/accounting mismatch/);
   assert.throws(()=>restarted.reserve(other),/accounting mismatch/);
  } finally { restarted.close(); }
 }
});

test('capacity loss during remote review blocks completion and receipt until a fresh review',async t=>{
 const {config,queue,reviewed} = await fixture(t);
 let ready=true;
 const server=await start({...config,checkCapacity:()=>ready,async review(input){
  const accepted=await config.review(input);
  if (reviewed.length===1) ready=false;
  return accepted;
 }});
 async function request(operation,body) {
  const response=await fetch(server.origin+'/hcie/'+operation,{
   method:'POST', body:JSON.stringify(body),
   headers:{'content-type':'application/json','x-worker-id':firstWorker.workerId,authorization:'Bearer '+firstWorker.token},
  });
  assert.equal(response.status,200);
  return (await response.json()).result;
 }
 try {
  await until(server.run,'ANALYZE');
  const claim=await request('claim',{});
  const submission={taskId:claim.taskId,token:claim.token,observation:{status:'ANALYZED',summary:'one '}};
  assert.equal(await request('submit',submission),false);
  assert.equal(await request('submit',submission),false);
  assert.equal(queue.page().entries[0].state,'LEASED');
  assert.equal(queue.page().entries[0].result,null);
  assert.deepEqual(reviewed,['one ']);
  ready=true;
  assert.equal(await request('submit',submission),true);
  ready=false;
  assert.equal(await request('submit',submission),true);
  assert.deepEqual(reviewed,['one ','one ']);
  assert.equal(queue.page().entries[0].state,'ANALYZED');
 } finally { await server.close(); }
});


test('whole-system coverage independently replays over 1,000 distributed tasks using bounded queue pages',async t=>{
 const count=1025,contents='abcd'.repeat(count);
 const {config:collector}=await fixture(t,{runId:'large-collector',contents,maxTasks:count,maxSourceBytes:contents.length});
 const {config:reviewer}=await fixture(t,{runId:'large-reviewer',contents,maxTasks:count,maxSourceBytes:contents.length});
 collector.workers=[firstWorker];reviewer.workers=[nextWorker];
 // Exercise actual signed independent reviewer authorities at journal scale,
 // not only the three-task synthetic control above.
 configureSignedMapReview({config:collector},'large-collector-review',generateKeyPairSync('ed25519'));
 configureSignedMapReview({config:reviewer},'large-reviewer-review',generateKeyPairSync('ed25519'));
 const analyzed={collector:0,reviewer:0},singlePages={collector:0,reviewer:0};
 for(const [role,configuration] of [['collector',collector],['reviewer',reviewer]]){
  const page=configuration.queue.page.bind(configuration.queue);
  configuration.queue.page=options=>{
   if(options?.limit===1)singlePages[role]++;
   return page(options);
  };
 }
 const profile=createHcieCoverageProfile({profileId:'repository-scale',environmentId:'hcie-loopback',
  collector,reviewer,checkCapacity:()=>true,maxSteps:1500,timeoutMs:120000,
  driveWorker:({origin,role})=>work(origin,role==='reviewer'?nextWorker:firstWorker,({bytes})=>{
   analyzed[role]++;
   return {status:'ANALYZED',summary:bytes.toString()};
  }),
 });
 const context={runId:'large-coverage',profileId:profile.id,definitionSha256:profile.definitionSha256,revisionSha256};
 const observed=await profile.execute(context);
 assert.equal(observed.status,'PASSED');
 assert.equal(observed.reviewAuthority,'DISTINCT_ENROLLED_MAP_SIGNATURES_VERIFIED');
 assert.equal(observed.report.expectedCount,count);
 assert.equal(observed.report.analyzed,count);
 assert.equal(observed.report.testingComplete,false);
 assert.equal(observed.report.productCertified,false);
 assert.deepEqual(analyzed,{collector:count,reviewer:0});
 assert.equal(await profile.verify(observed,context),true);
 assert.deepEqual(analyzed,{collector:count,reviewer:count});
 // The former per-leaf lookup used at least 1,025 one-row pages per role.
 assert.ok(singlePages.collector<30&&singlePages.reviewer<30,JSON.stringify(singlePages));
});

test('independent HCIE coverage refuses separately constructed aliases of inventory, chunk and source backing stores',async t=>{
 const collector=await fixture(t,{runId:'store-collector'}),reviewer=await fixture(t,{runId:'store-reviewer'});
 collector.config.workers=[firstWorker];reviewer.config.workers=[nextWorker];
 const registration={profileId:'backing-separation',environmentId:'loopback',collector:collector.config,reviewer:reviewer.config,checkCapacity:()=>true,driveWorker:()=>assert.fail('Aliased evidence must be refused before worker dispatch')};
 for(const key of ['inventory','chunks','store','queue'])assert.throws(()=>createHcieCoverageProfile({...registration,reviewer:{...reviewer.config,[key]:collector.config[key]}}),/Separate bounded HCIE/);
 const root=dirname(collector.config.coordinatorPath),aliases=[
  ['inventory',new HcieInventoryStore(join(root,'inventory.sqlite'),{revisionSha256})],
  ['chunks',new HcieChunkStore(join(root,'chunks.sqlite'),{revisionSha256})],
  ['store',new HcieSourceStore(await collector.config.store.root())]
 ];
 try{
  for(const [key,alias] of aliases){
   const profile=createHcieCoverageProfile({...registration,reviewer:{...reviewer.config,[key]:alias}});
   const context={profileId:profile.id,runId:'same-store',revisionSha256,definitionSha256:profile.definitionSha256};
   await assert.rejects(profile.execute(context),/aliased/);
  }
 }finally{for(const [key,alias] of aliases)if(key!=='store')alias.close();}
 const linkPath=join(root,'inventory-alias.sqlite');await link(join(root,'inventory.sqlite'),linkPath);
 try{
  const profile=createHcieCoverageProfile(registration);
  await assert.rejects(profile.execute({profileId:profile.id,runId:'hardlink',revisionSha256,definitionSha256:profile.definitionSha256}),/aliased/);
 }finally{await rm(linkPath);}
});

test('independent HCIE coverage refuses identical bytes moved into a replacement reduction file after verified collection',async t=>{
 const collector=await fixture(t,{runId:'replacement-collector'}),reviewer=await fixture(t,{runId:'replacement-reviewer'});
 collector.config.workers=[firstWorker];reviewer.config.workers=[nextWorker];
 const profile=createHcieCoverageProfile({profileId:'backing-replacement',environmentId:'loopback',collector:collector.config,reviewer:reviewer.config,checkCapacity:()=>true,
  driveWorker:({origin,role})=>work(origin,role==='collector'?firstWorker:nextWorker,({bytes})=>({status:'ANALYZED',summary:bytes.toString()}))});
 const context={profileId:profile.id,runId:'replacement',revisionSha256,definitionSha256:profile.definitionSha256},observation=await profile.execute(context);
 assert.equal(await profile.verify(observation,context),true);
 const filename=collector.config.options.reductionPath,backup=filename+'.original';await rename(filename,backup);await copyFile(backup,filename);
 try{assert.equal(await profile.verify(observation,context),false);}finally{await rm(filename);await rename(backup,filename);}
 assert.equal(await profile.verify(observation,context),true);
});

function configureSignedMapReview(f,reviewerId,key,{wrongRun=false,wrongKey}={}){
 const reviewerDefinitionSha256=createHash('sha256').update('definition-'+reviewerId).digest('hex'),reviewerKeySha256=hcieMapReviewerKeySha256(key.publicKey);
 f.config.mapReviewAuthority={reviewerId,reviewerDefinitionSha256,publicKey:key.publicKey};
 f.config.review=({scope,bytes,observation,observationSha256})=>{
  const signedScope=wrongRun?{...scope,runId:'another-authentic-run'}:scope,chunkSha256=scope.descriptor.chunkSha256;
  const payload=hcieMapReviewPayload({scope:signedScope,reviewerId,reviewerDefinitionSha256,reviewerKeySha256,observationSha256,chunkSha256});
  return {accepted:observation.summary===bytes.toString(),observationSha256,chunkSha256,reviewerId,reviewerDefinitionSha256,signedReview:{tenantId:scope.tenantId,runId:scope.runId,reviewerKeySha256,signature:sign(null,payload,wrongKey??key.privateKey).toString('base64')}};
 };
}
test('actual two independent HCIE runs reproduce complete coverage with separately enrolled signed map reviewer keys',async t=>{
 const a=await fixture(t,{runId:'signed-collector'}),b=await fixture(t,{runId:'signed-reviewer'}),ka=generateKeyPairSync('ed25519'),kb=generateKeyPairSync('ed25519');
 a.config.workers=[firstWorker];b.config.workers=[nextWorker];configureSignedMapReview(a,'collector-map-review',ka);configureSignedMapReview(b,'independent-map-review',kb);
 const reg={profileId:'signed-map-coverage',environmentId:'loopback',collector:a.config,reviewer:b.config,checkCapacity:()=>true,
 driveWorker:({origin,role})=>work(origin,role==='collector'?firstWorker:nextWorker,({bytes})=>({status:'ANALYZED',summary:bytes.toString()}))};
 assert.throws(()=>createHcieCoverageProfile({...reg,reviewer:{...b.config,mapReviewAuthority:{...b.config.mapReviewAuthority,publicKey:ka.publicKey}}}),/Distinct signed/);
 assert.throws(()=>createHcieCoverageProfile({...reg,reviewer:{...b.config,mapReviewAuthority:undefined}}),/Both independent/);
 const profile=createHcieCoverageProfile(reg),context={profileId:profile.id,runId:'signed-coverage',revisionSha256,definitionSha256:profile.definitionSha256},observation=await profile.execute(context);
 assert.equal(observation.status,'PASSED');assert.equal(observation.reviewAuthority,'DISTINCT_ENROLLED_MAP_SIGNATURES_VERIFIED');assert.equal(await profile.verify(observation,context),true);
 assert.equal(await profile.verify({...observation,reviewAuthority:'UNSIGNED'},context),false);
 for(const [f,key] of [[a,ka],[b,kb]])for(const task of f.queue.page().entries){
  assert.equal(task.result.reviewEvidence.signedReview.reviewerKeySha256,hcieMapReviewerKeySha256(key.publicKey));assert.equal(task.result.reviewEvidence.signedReview.runId,f.config.runId);
 }
 const db=new DatabaseSync(a.queuePath);
 try{
  const row=db.prepare('SELECT result FROM map_tasks WHERE seq=1').get(),changed=JSON.parse(row.result);changed.reviewEvidence.signedReview.signature=Buffer.alloc(64).toString('base64');
  db.prepare('UPDATE map_tasks SET result=? WHERE seq=1').run(JSON.stringify(changed));assert.equal(await profile.verify(observation,context),false);
  db.prepare('UPDATE map_tasks SET result=? WHERE seq=1').run(row.result);assert.equal(await profile.verify(observation,context),true);
 }finally{db.close();}
});

for(const scenario of ['wrong-run','wrong-key','missing-signature'])test('signed HCIE map review refuses '+scenario+' before accepting any candidate observation',async t=>{
 const f=await fixture(t,{runId:'signature-'+scenario}),key=generateKeyPairSync('ed25519'),other=generateKeyPairSync('ed25519');
 configureSignedMapReview(f,'registered-map-reviewer',key,{wrongRun:scenario==='wrong-run',wrongKey:scenario==='wrong-key'?other.privateKey:undefined});
 if(scenario==='missing-signature'){const previous=f.config.review;f.config.review=input=>{const decision=previous(input);delete decision.signedReview;return decision;};}
 const server=await start({...f.config,workers:[firstWorker]});
 try{
  await until(server.run,'ANALYZE');
  const result=await work(server.origin,firstWorker,({bytes})=>({status:'ANALYZED',summary:bytes.toString()}));
  assert.equal(result.status,'RECORDED');const task=f.queue.page().entries.find(x=>x.taskId===result.taskId);
  assert.equal(task.state,'INCOMPLETE');assert.equal(task.result.reviewEvidence,null);
 }finally{await server.close();}
});

test('separate source directory names cannot qualify hard-linked identical source objects',async t=>{
 const a=await fixture(t,{runId:'source-link-collector'}),b=await fixture(t,{runId:'source-link-reviewer'});
 a.config.workers=[firstWorker];b.config.workers=[nextWorker];
 const profile=createHcieCoverageProfile({profileId:'source-link-coverage',environmentId:'loopback',collector:a.config,reviewer:b.config,checkCapacity:()=>true,driveWorker:({origin,role})=>work(origin,role==='collector'?firstWorker:nextWorker,({bytes})=>({status:'ANALYZED',summary:bytes.toString()}))});
 const context={profileId:profile.id,runId:'source-link',revisionSha256,definitionSha256:profile.definitionSha256},observation=await profile.execute(context);assert.equal(await profile.verify(observation,context),true);
 const [entry]=a.config.inventory.page().entries,collectorObject=join(await a.config.store.root(),entry.sha256),reviewerObject=join(await b.config.store.root(),entry.sha256),old=reviewerObject+'.original';
 await rename(reviewerObject,old);await link(collectorObject,reviewerObject);
 try{assert.equal(await profile.verify(observation,context),false);}finally{await rm(reviewerObject);await rename(old,reviewerObject);}
 assert.equal(await profile.verify(observation,context),true);
});

test('actual signed independent HCIE map coverage remains scoped in whole-system evidence and rechecks changed retained signatures',async t=>{
 const a=await fixture(t,{runId:'whole-signed-a'}),b=await fixture(t,{runId:'whole-signed-b'}),ka=generateKeyPairSync('ed25519'),kb=generateKeyPairSync('ed25519');
 a.config.workers=[firstWorker];b.config.workers=[nextWorker];configureSignedMapReview(a,'whole-a-review',ka);configureSignedMapReview(b,'whole-b-review',kb);
 const profileId='whole-signed-map',environmentId='hcie-loopback',componentId='source-inventory';
 const profile=createHcieCoverageProfile({profileId,environmentId,collector:a.config,reviewer:b.config,checkCapacity:()=>true,
 driveWorker:({origin,role})=>work(origin,role==='collector'?firstWorker:nextWorker,({bytes})=>({status:'ANALYZED',summary:bytes.toString()}))});
 const {definitionSha256}=profile;
 const plan=createTraceabilityPlan({revisionSha256,requirements:[{id:profileId,title:'Independently signed map coverage'}],tests:[{id:profileId,environmentId,definitionSha256,requirementIds:[profileId]}]});
 const input={catalogSemanticAnalysis:'NOT_IMPLEMENTED',components:[{id:componentId,revisionSha256,runStatus:'NOT_EXECUTED',semanticAnalysis:'NOT_IMPLEMENTED',proof:'NOT_A_PROOF',wholeSystem:'NOT_ASSURED'}],propertyManifest:{revisionSha256,properties:[{id:profileId,componentIds:[componentId],assumptions:['Fixed source inventory only']}]}};
 const journal=new DurableExecution(a.config.coordinatorPath+'.journal',{profiles:[profile]});
 const run=()=>runWholeSystemAssurance(input,{plan,bindings:[{testId:profileId,environmentId,profileId,definitionSha256,componentId}],journal,cycleId:'signed-map-whole',checkCapacity:()=>true});
 try{
  const r=await run(),p=r.propertyTrace.properties[0];assert.equal(r.wholeSystem,'NOT_ASSURED');assert.equal(p.evidenceStatus,'DECLARED_CHECKS_REVIEWED');
  const e=p.reviewedRuntime.tests[0].evidence;assert.equal(e.evidenceKind,'STATIC_SIGNED_HCIE_MAP_COVERAGE');assert.equal(e.executedCustomerSource,false);assert.equal(e.reviewAuthority,'DISTINCT_ENROLLED_MAP_SIGNATURES_VERIFIED');
  const raw=new DatabaseSync(a.queuePath);try{const row=raw.prepare('SELECT result FROM map_tasks WHERE seq=1').get();const changed=JSON.parse(row.result);changed.reviewEvidence.signedReview.signature=Buffer.alloc(64).toString('base64');raw.prepare('UPDATE map_tasks SET result=? WHERE seq=1').run(JSON.stringify(changed));assert.equal((await run()).propertyTrace.properties[0].evidenceStatus,'UNRESOLVED');}finally{raw.close();}
 }finally{journal.close();}
});

test('live HCIE capacity refuses coherent over-budget reservation and changed enrolled policy without releasing custody',async t=>{
 const {mkdtemp,rm}=await import('node:fs/promises'),{tmpdir}=await import('node:os');
 const dir=await mkdtemp(join(tmpdir(),'testlab-hcie-coherent-drift-'));t.after(()=>rm(dir,{recursive:true,force:true}));
 const path=join(dir,'admission.sqlite'),budget={runs:4,workers:4,tasks:4,sourceBytes:40,storageBytes:10},policy={tenant:budget,global:budget},run={runId:'one',tenantId:'tenant',coordinatorPath:join(dir,'coordinator'),revisionSha256,policySha256,maxActive:1,maxTasks:1,maxSourceBytes:5,maxStorageBytes:6};
 const ledger=new HcieRunAdmission(path,policy);t.after(()=>ledger.close());ledger.reserve(run);
 const db=new DatabaseSync(path);t.after(()=>db.close());
 db.exec("UPDATE hcie_run_storage SET bytes=11; UPDATE hcie_runs SET binding=json_set(binding,'$.requested.storageBytes',11)");
 assert.throws(()=>ledger.inspectCapacity('tenant'),/accounting mismatch/);
 assert.throws(()=>ledger.reserve({...run,runId:'two',coordinatorPath:join(dir,'two')}),/accounting mismatch/);
 assert.equal(db.prepare('SELECT COUNT(*) AS n FROM hcie_runs').get().n,1);
 db.exec("UPDATE hcie_run_storage SET bytes=6; UPDATE hcie_runs SET binding=json_set(binding,'$.requested.storageBytes',6)");
 assert.equal(ledger.inspectCapacity('tenant').available.storageBytes,4);
 db.exec("UPDATE hcie_run_budget SET policy=json_set(policy,'$.global.storageBytes',20)");
 assert.throws(()=>ledger.inspectCapacity('tenant'),/accounting mismatch/);
 assert.equal(db.prepare('SELECT bytes FROM hcie_run_storage').get().bytes,6);
});
