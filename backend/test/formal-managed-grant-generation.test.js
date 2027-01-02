import assert from 'node:assert/strict';
import {createHash, generateKeyPairSync} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {mkdir, mkdtemp, rename, rm, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {test} from 'node:test';
import {ApiResources} from '../src/api-resources.js';
import {DurableExecution} from '../src/durable-execution.js';
import {createExecutionApi} from '../src/execution-api.js';
import {maximumGuestMilliseconds} from '../src/execution-credits.js';
import {openManagedApiGrants, prepareManagedGrantDatabase} from '../src/managed-api-grants.js';
import {managedGrantGenerationModel} from '../src/formal-managed-grant-generation.js';
import {checkReachability, normalizeFormalModel} from '../src/formal-model.js';
import {checkFormalTransitionWitnesses} from '../src/formal-transition-witnesses.js';
import {createRegisteredFormalVerifier} from '../src/registered-formal-verifier.js';
import {createFormalEvidenceWorker, createFormalEvidenceReviewer} from '../src/formal-evidence.js';
import {openSourceLinkedModels} from '../src/source-linked-formal-model.js';
import {TLC_SHA256} from '../src/tlc-formal-verification.js';

const digest = value => createHash('sha256').update(value).digest('hex');
const files = ['api-access.js', 'protected-config.js', 'managed-api-grants.js', 'api-resources.js',
  'execution-api.js', 'execution-credits.js', 'durable-execution.js', 'server.js'];
const revisionSha256 = digest(JSON.stringify(files.map(path =>
  [path, digest(readFileSync(new URL('../src/' + path, import.meta.url)))])));
const definitionSha256 = digest(JSON.stringify([
  digest(readFileSync(new URL(import.meta.url))),
  digest(readFileSync(new URL('../src/formal-managed-grant-generation.js', import.meta.url))),
]));
const tenantA = 'grant-tenant-a', tenantB = 'grant-tenant-b', project = 'fixture-project';
const a = {userId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', tenantId: tenantA,
  projects: [project], permissions: ['runs:read', 'runs:submit'], requireMfa: true};
const b = {...a, userId: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', tenantId: tenantB};
const principals = [a, b].map((grant, index) =>
  ({...grant, local: false, aal2: true, sessionSha256: String(index + 1).repeat(64)}));
const documents = {
  baseline: {version: 1, generation: 1, grants: [a, b]},
  advanced: {version: 1, generation: 2, grants: [b]},
  conflict1: {version: 1, generation: 1, grants: [a]},
  conflict2: {version: 1, generation: 2, grants: [a]},
};
const policyDigest = name => digest(JSON.stringify(documents[name].grants));
const profile = {id: 'fixture-profile', project, revisionSha256, definitionSha256};
const units = maximumGuestMilliseconds + 17, charge = 17;

async function observeTransition(root, trace, action) {
  await mkdir(root, {mode: 0o700});
  const workspaceRoot = join(root, 'submitted');
  await mkdir(workspaceRoot, {mode: 0o700});
  const path = join(root, 'resources.sqlite'), journalPath = join(root, 'journal.sqlite');
  const grantPath = join(root, 'private-grants.json');
  await prepareManagedGrantDatabase(path, workspaceRoot);
  await writeFile(journalPath, '', {mode: 0o600, flag: 'wx'});
  let resources, journal, api, source, selected = 'baseline';
  let highestGeneration = 0, rolledBack = false, livePumpDenied = false;
  const executionIds = [], executions = new Map();
  const now = Date.now();
  const fixtureProfile = {...profile,
    async execute(context) {
      const authority = resources.executionAuthority(context.runId);
      assert.equal(await source.mayDispatch(authority, project), true);
      executions.set(context.runId, (executions.get(context.runId) ?? 0) + 1);
      return {...context, evidenceId: context.runId, status: 'PASSED'};
    },
    async verify(observation, context) {
      return observation.runId === context.runId && observation.status === 'PASSED';
    },
  };
  function pinned() {
    const db = new DatabaseSync(path, {readOnly: true});
    try { return db.prepare('SELECT generation,digest FROM api_grant_revision WHERE id=1').get(); }
    finally { db.close(); }
  }
  async function publish(name) {
    await writeFile(grantPath + '.next', JSON.stringify(documents[name]), {mode: 0o600, flag: 'wx'});
    await rename(grantPath + '.next', grantPath);
    selected = name;
  }
  async function open() {
    resources = new ApiResources(path);
    resources.configureExecutionCredits(true);
    resources.configureSessionRevocation(true);
    journal = new DurableExecution(journalPath, {profiles: [fixtureProfile]});
    try {
      source = await openManagedApiGrants({path: grantPath, workspaceRoot, resources});
    } catch (error) {
      assert.match(error.message, /Grant revision rollback or conflict/);
      source = null;
      return;
    }
    api = createExecutionApi({journal, resources, profiles: [profile], creditMode: true,
      runtime: {profiles: [fixtureProfile], verifyStored: async (observation, context) =>
        observation.runId === context.runId && observation.status === 'PASSED',
      readBundle: async runId => ({report: {id: 'report-' + runId, execution: {guestMilliseconds: charge}}})},
      checkCapacity: async () => true, now: () => now, schedule: () => {},
      mayDispatch: async (authority, approvedProject) =>
        await source.mayDispatch(authority, approvedProject) && resources.hasActiveSession(authority.sessionSha256),
    });
  }
  async function close() {
    if (api) {
      if (livePumpDenied) await api.stop().catch(error => assert.equal(error.code, 'GRANTS_UNAVAILABLE'));
      else await api.stop();
      api = null; livePumpDenied = false;
    }
    if (journal) { journal.close(); journal = null; }
    if (resources) { resources.close(); resources = null; }
    source = null;
  }
  async function reopen() { await close(); await open(); }
  async function state() {
    const row = pinned();
    assert.ok([1, 2].includes(row?.generation));
    assert.equal(row.digest, policyDigest(row.generation === 2 ? 'advanced' : 'baseline'));
    rolledBack ||= row.generation < highestGeneration;
    highestGeneration = Math.max(highestGeneration, row.generation);
    const advanced = row.generation === 2;
    assert.throws(() => resources.assertGrantSource(false), /Managed Identity grants required/);
    const stale = advanced && selected === 'baseline', conflict = selected.startsWith('conflict');
    const available = Boolean(source);
    const allowedA = available && await source.mayDispatch(principals[0], project);
    const allowedB = available && await source.mayDispatch(principals[1], project);
    if (available) {
      assert.equal(await source.mayDispatch({...principals[1], tenantId: tenantA}, project), false);
    }
    for (const [index, runId] of executionIds.entries()) {
      assert.equal(journal.get(runId).state, 'QUEUED');
      const owner = principals[index];
      assert.equal(resources.owns('execution', runId, owner.tenantId), true);
      assert.equal(resources.owns('execution', runId, principals[1-index].tenantId), false);
      assert.equal(resources.executionCreditUsage(owner.tenantId, now).held, maximumGuestMilliseconds);
      assert.equal(resources.executionCreditUsage(owner.tenantId, now).spent, 0);
    }
    return {advanced, stale, conflict, available, allowedA, allowedB, rolledBack};
  }
  async function failClosedWhileLive() {
    // If a trusted controller is already open, the now-untrusted file must
    // stop it before any queued job enters the deterministic execution stub.
    if (source) {
      await assert.rejects(source.loadGrants(), /GRANTS_UNAVAILABLE/);
      await assert.rejects(api.pump(), /GRANTS_UNAVAILABLE/);
      livePumpDenied = true;
      assert.equal(executions.size, 0);
    }
  }
  async function apply(id) {
    const current = await state();
    switch (id) {
      case 'advance':
        if (current.advanced) return false;
        await publish('advanced');
        return true;
      case 'stalePolicy':
        if (!current.advanced) return false; // old generation only after migration
        await publish('baseline');
        await failClosedWhileLive();
        return !current.stale;
      case 'conflictingPolicy':
        await publish(current.advanced ? 'conflict2' : 'conflict1');
        await failClosedWhileLive();
        return !current.conflict;
      case 'restore':
        await publish(current.advanced ? 'advanced' : 'baseline');
        return current.stale || current.conflict;
      case 'reopen':
        await reopen();
        return true;
      default:
        throw Error('Unexpected managed grant transition');
    }
  }
  async function checkQueuedDispatch(snapshot) {
    if (snapshot.available) await api.pump();
    else assert.equal(api, null, 'No controller may start with an unavailable policy');
    for (const [index, runId] of executionIds.entries()) {
      const allowed = index ? snapshot.allowedB : snapshot.allowedA;
      const actual = journal.get(runId);
      const owner = principals[index], usage = resources.executionCreditUsage(owner.tenantId, now);
      assert.equal(actual.state, !snapshot.available ? 'QUEUED' : allowed ? 'VERIFIED' : 'BLOCKED');
      assert.equal(executions.get(runId) ?? 0, Number(allowed));
      assert.equal(usage.held, snapshot.available ? 0 : maximumGuestMilliseconds);
      assert.equal(usage.spent, allowed ? charge : 0);
      assert.equal(usage.balance, units - (allowed ? charge : 0));
      if (snapshot.available && !allowed) assert.equal(actual.result.executionStarted, false);
    }
  }
  try {
    await publish('baseline');
    await open();
    for (const principal of principals) {
      const tenant = principal.tenantId;
      resources.applyExecutionCreditEvent({id: tenant + '-entitlement', tenant, kind: 'ENTITLEMENT',
        generation: 1, expires: now + 900000, spendLimit: units, simultaneous: 1});
      resources.applyExecutionCreditEvent({id: tenant + '-credits', tenant, kind: 'CREDIT', units});
      const offer = api.catalog(principal).profiles[0];
      executionIds.push((await api.submit(principal, project, tenant + '-request', offer.approvalSha256, profile.id)).runId);
    }
    await reopen();
    assert.deepEqual(await state(), trace[0].state);
    for (const step of trace.slice(1)) {
      assert.equal(await apply(step.action), true, step.action);
      await reopen();
      assert.deepEqual(await state(), step.state);
    }
    const before = await state(), enabled = await apply(action);
    await reopen();
    const after = await state();
    await checkQueuedDispatch(after);
    return {before, enabled, state: after};
  } finally { await close(); }
}

function projection(root) {
  let count = 0;
  return {id: 'managed-grant-generation-sqlite', definitionSha256, maxTransitions: 64,
    async observe({revisionSha256: revision, trace, action}) {
      assert.equal(revision, revisionSha256);
      return observeTransition(join(root, 'witness-' + count++), trace, action);
    },
  };
}
const model = mutation => managedGrantGenerationModel(revisionSha256, mutation);
const mutations = ['allowRollback', 'failOpenConflict', 'collateralDenial'];

test('finite managed grant generation model matches protected policy pins, reopened controller and queued metering', async t => {
  const root = await mkdtemp(join(tmpdir(), 'testlab-grant-witness-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const declared = normalizeFormalModel(model()), witness = projection(root);
  const actual = await checkFormalTransitionWitnesses(declared, witness);
  assert.equal(actual.checked?.status, 'FIXED_POINT', JSON.stringify(actual));
  assert.equal(actual.implementation.transitionsChecked, actual.checked.states * declared.actions.length);
  assert.equal(actual.implementation.transitionsChecked, 25);
  for (const mutation of mutations) {
    const faulty = normalizeFormalModel(model(mutation));
    assert.equal(checkReachability(faulty).status, 'COUNTEREXAMPLE');
    assert.equal((await checkFormalTransitionWitnesses(faulty, witness)).reason, 'IMPLEMENTATION_TRANSITION_MISMATCH');
  }
});
for (const config of [
  {kind: 'z3', library: process.env.TESTLAB_Z3_LIBRARY, librarySha256: process.env.TESTLAB_Z3_SHA256,
    version: process.env.TESTLAB_Z3_VERSION},
  {kind: 'tlc', library: process.env.TESTLAB_TLC_LIBRARY, java: process.env.TESTLAB_TLC_JAVA,
    librarySha256: TLC_SHA256, version: '1.7.4'},
]) {
  test(`${config.kind} agrees with grant projection and refutes all three policy faults`, {skip: !config.library}, async t => {
    const root = await mkdtemp(join(tmpdir(), 'testlab-grant-solver-'));
    t.after(() => rm(root, {recursive: true, force: true}));
    const actual = await createRegisteredFormalVerifier(config, projection(root)).evaluate(model());
    assert.equal(actual.status, 'PROVEN_WITHIN_STATED_ASSUMPTIONS', JSON.stringify(actual));
    assert.equal(actual.implementation.transitionsChecked, 25);
    for (const mutation of mutations) {
      const faulty = await createRegisteredFormalVerifier(config).evaluate(model(mutation));
      assert.equal(faulty.status, 'DISPROVEN_WITH_COUNTEREXAMPLE', JSON.stringify(faulty));
    }
  });
}
test('real Z3 managed grant witnesses reproduce signed evidence and invalidate changed source', {skip: !process.env.TESTLAB_Z3_LIBRARY}, async t => {
  const root = await mkdtemp(join(tmpdir(), 'testlab-grant-linked-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const workerRoot = join(root, 'worker'), reviewerRoot = join(root, 'reviewer');
  await Promise.all([mkdir(workerRoot), mkdir(reviewerRoot)]);
  const config = {kind: 'z3', library: process.env.TESTLAB_Z3_LIBRARY,
    librarySha256: process.env.TESTLAB_Z3_SHA256, version: process.env.TESTLAB_Z3_VERSION};
  const scope = {runId: 'grant-link-fixture', tenantId: tenantA, solverSha256: config.librarySha256};
  const source = {kind: 'hcie', tenantId: tenantA, recordId: 'grant-implementation-fixture', revisionSha256};
  const a = generateKeyPairSync('ed25519'), b = generateKeyPairSync('ed25519');
  const worker = createFormalEvidenceWorker({database: join(root, 'worker.sqlite'),
    verifier: createRegisteredFormalVerifier(config, projection(workerRoot)), privateKey: a.privateKey});
  const reviewer = createFormalEvidenceReviewer({database: join(root, 'reviewer.sqlite'),
    verifier: createRegisteredFormalVerifier(config, projection(reviewerRoot)), workerPublicKey: a.publicKey, privateKey: b.privateKey});
  const links = openSourceLinkedModels(join(root, 'links.sqlite'));
  try {
    const observation = await worker.produce({model: model(), scope});
    const bundle = await reviewer.review({model: model(), scope, observation});
    assert.equal(observation.report.implementation.transitionsChecked, 25);
    const trust = {scope, bundle, workerPublicKey: a.publicKey, reviewerPublicKey: b.publicKey};
    links.link(model(), source);
    const checked = links.assessVerified(model(), source, trust);
    assert.equal(checked.evidenceCurrent, true);
    assert.equal(checked.evidenceReview, 'INDEPENDENTLY_REPRODUCED');
    assert.equal(checked.formalStatus, 'PROVEN_WITHIN_STATED_ASSUMPTIONS');
    assert.equal(checked.sourceProved, false);
    assert.equal(links.assessVerified(model(), {...source, revisionSha256: digest('changed-grant-source')}, trust).status, 'INVALIDATED');
    assert.equal(links.assessVerified(model(), source, trust).evidenceCurrent, false);
  } finally { links.close(); worker.close(); reviewer.close(); }
});
