import assert from 'node:assert/strict';
import {createHash, generateKeyPairSync} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {mkdir, mkdtemp, rm, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {ApiResources} from '../src/api-resources.js';
import {DurableExecution} from '../src/durable-execution.js';
import {createExecutionApi} from '../src/execution-api.js';
import {maximumGuestMilliseconds} from '../src/execution-credits.js';
import {openManagedApiGrants, prepareManagedGrantDatabase} from '../src/managed-api-grants.js';
import {executionSessionDispatchModel} from '../src/formal-session-dispatch.js';
import {checkReachability, normalizeFormalModel} from '../src/formal-model.js';
import {checkFormalTransitionWitnesses} from '../src/formal-transition-witnesses.js';
import {createRegisteredFormalVerifier} from '../src/registered-formal-verifier.js';
import {createFormalEvidenceWorker, createFormalEvidenceReviewer} from '../src/formal-evidence.js';
import {openSourceLinkedModels} from '../src/source-linked-formal-model.js';
import {TLC_SHA256} from '../src/tlc-formal-verification.js';

const digest = value => createHash('sha256').update(value).digest('hex');
const sourceFiles = ['api-access.js', 'api-resources.js', 'protected-config.js', 'managed-api-grants.js',
  'durable-execution.js', 'execution-api.js', 'execution-credits.js', 'server.js'];
const revisionSha256 = digest(JSON.stringify(sourceFiles.map(path =>
  [path, digest(readFileSync(new URL('../src/' + path, import.meta.url)))])));
const definitionSha256 = digest(JSON.stringify([
  digest(readFileSync(new URL(import.meta.url))),
  digest(readFileSync(new URL('../src/formal-session-dispatch.js', import.meta.url))),
]));
const tenant = 'formal-session-tenant', foreign = 'formal-foreign-tenant';
const account = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const sessions = ['a'.repeat(64), 'b'.repeat(64)];
const grants = [{userId: account, tenantId: tenant, projects: ['fixture-project'],
  permissions: ['runs:read', 'runs:submit'], requireMfa: true}];
const principal = sessionSha256 => ({...grants[0], local: false, aal2: true, sessionSha256});
const profile = {id: 'fixture-profile', project: 'fixture-project', revisionSha256, definitionSha256};
const units = maximumGuestMilliseconds * 2 + 34;
const charge = 17;
const fixedNow = Date.now();

async function observeTransition(root, trace, action) {
  await mkdir(root, {mode: 0o700});
  const workspaceRoot = join(root, 'submitted');
  await mkdir(workspaceRoot, {mode: 0o700});
  const resourcePath = join(root, 'resources.sqlite'), journalPath = join(root, 'jobs.sqlite');
  const grantPath = join(root, 'grants.json');
  await writeFile(grantPath, JSON.stringify({version: 1, generation: 1, grants}), {mode: 0o600});
  await prepareManagedGrantDatabase(resourcePath, workspaceRoot);
  await writeFile(journalPath, '', {mode: 0o600, flag: 'wx'});
  let resources, journal, api;
  const runs = new Map();
  const executionIds = [];
  let unsafeDispatch = false, missedActive = false;
  const fixtureProfile = {...profile,
    async execute(context) {
      const authority = resources.executionAuthority(context.runId);
      assert.equal(authority.userId, account);
      assert.ok(sessions.includes(authority.sessionSha256));
      const count = (runs.get(context.runId) ?? 0) + 1;
      runs.set(context.runId, count);
      unsafeDispatch ||= !resources.hasActiveSession(authority.sessionSha256);
      return {...context, evidenceId: context.runId, status: 'PASSED'};
    },
    async verify(observation, context) {
      return observation.runId === context.runId && observation.status === 'PASSED';
    },
  };

  async function open() {
    resources = new ApiResources(resourcePath);
    resources.configureSessionRevocation(true);
    resources.configureExecutionCredits(true);
    assert.throws(() => resources.configureSessionRevocation(false), /session revocation required/i);
    const managed = await openManagedApiGrants({path: grantPath, workspaceRoot, resources});
    journal = new DurableExecution(journalPath, {profiles: [fixtureProfile]});
    // Same production policy composition in server.js: current managed grant
    // plus the account's exact persisted session identity.
    api = createExecutionApi({journal, resources, profiles: [profile], creditMode: true,
      runtime: {profiles: [fixtureProfile], verifyStored: async (observation, context) =>
        observation.runId === context.runId && observation.status === 'PASSED',
      readBundle: async runId => ({report: {id: 'report-' + runId, execution: {guestMilliseconds: charge}}})},
      checkCapacity: async () => true, now: () => fixedNow, schedule: () => {},
      mayDispatch: async (authority, project) =>
        await managed.mayDispatch(authority, project) && resources.hasActiveSession(authority.sessionSha256),
    });
  }
  async function close() {
    if (api) { await api.stop(); api = null; }
    if (journal) { journal.close(); journal = null; }
    if (resources) { resources.close(); resources = null; }
  }
  async function reopen() { await close(); await open(); }
  function state() {
    const revokedA = !resources.hasActiveSession(sessions[0]);
    const revokedB = !resources.hasActiveSession(sessions[1]);
    const jobs = executionIds.map(runId => journal.get(runId));
    assert.ok(jobs.every(job => job?.integrity));
    const pumped = jobs.every(job => ['VERIFIED', 'BLOCKED'].includes(job.state));
    assert.ok(pumped || jobs.every(job => job.state === 'QUEUED'));
    const [ranA, ranB] = jobs.map(job => job.state === 'VERIFIED');
    const ranCount = Number(ranA) + Number(ranB);
    const usage = resources.executionCreditUsage(tenant, fixedNow);
    const untouched = resources.executionCreditUsage(foreign, fixedNow);
    assert.equal(usage.held, pumped ? 0 : 2 * maximumGuestMilliseconds);
    assert.equal(usage.spent, ranCount * charge);
    assert.equal(usage.balance, units - ranCount * charge);
    assert.equal(untouched.balance, units);
    assert.equal(untouched.spent, 0);
    assert.equal(untouched.held, 0);
    assert.equal(resources.hasUnconfirmedExecution(), false);
    for (const [index, job] of jobs.entries()) {
      const runId = job.runId;
      assert.equal(resources.owns('execution', runId, tenant), true);
      assert.equal(resources.owns('execution', runId, foreign), false);
      assert.equal(resources.executionAuthority(runId).sessionSha256, sessions[index]);
      const ran = job.state === 'VERIFIED';
      assert.equal(runs.get(runId) ?? 0, Number(ran));
      const row = usage.latestExecutions.find(value => value.jobId === runId);
      assert.equal(row?.state, pumped ? ran ? 'SETTLED' : 'RELEASED' : 'HELD');
      if (pumped && !ran) {
        assert.equal(job.result.executionStarted, false);
        assert.equal(resources.executionJob(runId).state, 'BLOCKED');
      }
    }
    return {revokedA, revokedB, pumped, ranA, ranB, unsafeDispatch, missedActive};
  }
  async function apply(id) {
    const previous = state();
    switch (id) {
      case 'revokeA':
      case 'revokeB': {
        const index = id === 'revokeA' ? 0 : 1;
        resources.revokeSession(sessions[index], fixedNow);
        return index === 0 ? !previous.revokedA : !previous.revokedB;
      }
      case 'pump': {
        await api.pump();
        if (previous.pumped) return false;
        const next = state();
        missedActive ||= (!previous.revokedA && !next.ranA) || (!previous.revokedB && !next.ranB);
        return true;
      }
      case 'reopen':
        await reopen();
        return true;
      default:
        throw Error('Unexpected session witness action');
    }
  }
  try {
    await open();
    for (const name of [tenant, foreign]) {
      resources.applyExecutionCreditEvent({id: 'entitlement-' + name, kind: 'ENTITLEMENT', tenant: name,
        generation: 1, expires: fixedNow + 900000, spendLimit: units, simultaneous: 2});
      resources.applyExecutionCreditEvent({id: 'credit-' + name, kind: 'CREDIT', tenant: name, units});
    }
    for (const [index, session] of sessions.entries()) {
      const owner = principal(session);
      const offer = api.catalog(owner).profiles[0];
      const submitted = await api.submit(owner, profile.project, 'request-' + index, offer.approvalSha256, profile.id);
      executionIds.push(submitted.runId);
    }
    await reopen();
    assert.deepEqual(state(), trace[0].state);
    for (const step of trace.slice(1)) {
      assert.equal(await apply(step.action), true, step.action);
      await reopen();
      assert.deepEqual(state(), step.state);
    }
    const before = state();
    const enabled = await apply(action);
    await reopen();
    return {before, enabled, state: state()};
  } finally { await close(); }
}

function projection(root) {
  let count = 0;
  return {id: 'managed-api-session-dispatch-sqlite', definitionSha256, maxTransitions: 64,
    async observe({revisionSha256: revision, trace, action}) {
      assert.equal(revision, revisionSha256);
      return observeTransition(join(root, 'witness-' + count++), trace, action);
    },
  };
}
const model = mutation => executionSessionDispatchModel(revisionSha256, mutation);
const mutations = ['ignoreRevocation', 'collateralDenial'];

test('finite same-account session revocation model matches SQLite queue dispatch, release and settlement across reopen', async t => {
  const root = await mkdtemp(join(tmpdir(), 'testlab-session-witness-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const checked = normalizeFormalModel(model());
  const witness = projection(root);
  const actual = await checkFormalTransitionWitnesses(checked, witness);
  assert.equal(actual.checked?.status, 'FIXED_POINT', JSON.stringify(actual));
  assert.equal(actual.implementation.transitionsChecked, actual.checked.states * checked.actions.length);
  assert.equal(actual.implementation.transitionsChecked, 52);
  for (const mutation of mutations) {
    assert.equal(checkReachability(normalizeFormalModel(model(mutation))).status, 'COUNTEREXAMPLE');
    assert.equal((await checkFormalTransitionWitnesses(normalizeFormalModel(model(mutation)), witness)).reason,
      'IMPLEMENTATION_TRANSITION_MISMATCH');
  }
});

for (const config of [
  {kind: 'z3', library: process.env.TESTLAB_Z3_LIBRARY, librarySha256: process.env.TESTLAB_Z3_SHA256,
    version: process.env.TESTLAB_Z3_VERSION},
  {kind: 'tlc', library: process.env.TESTLAB_TLC_LIBRARY, java: process.env.TESTLAB_TLC_JAVA,
    librarySha256: TLC_SHA256, version: '1.7.4'},
]) {
  test(`${config.kind} agrees with the concrete session dispatch projection and refutes both faults`, {skip: !config.library}, async t => {
    const root = await mkdtemp(join(tmpdir(), 'testlab-session-solver-'));
    t.after(() => rm(root, {recursive: true, force: true}));
    const verifier = createRegisteredFormalVerifier(config, projection(root));
    const actual = await verifier.evaluate(model());
    assert.equal(actual.status, 'PROVEN_WITHIN_STATED_ASSUMPTIONS', JSON.stringify(actual));
    assert.equal(actual.implementation.transitionsChecked, 52);
    for (const mutation of mutations) {
      const faulty = await createRegisteredFormalVerifier(config).evaluate(model(mutation));
      assert.equal(faulty.status, 'DISPROVEN_WITH_COUNTEREXAMPLE', JSON.stringify(faulty));
    }
  });
}

test('real Z3 session witnesses independently reproduce signed evidence and invalidate changed source', {skip: !process.env.TESTLAB_Z3_LIBRARY}, async t => {
  const root = await mkdtemp(join(tmpdir(), 'testlab-session-linked-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const workerRoot = join(root, 'worker'), reviewerRoot = join(root, 'reviewer');
  await Promise.all([mkdir(workerRoot), mkdir(reviewerRoot)]);
  const config = {kind: 'z3', library: process.env.TESTLAB_Z3_LIBRARY,
    librarySha256: process.env.TESTLAB_Z3_SHA256, version: process.env.TESTLAB_Z3_VERSION};
  const scope = {runId: 'session-link-fixture', tenantId: tenant, solverSha256: config.librarySha256};
  const source = {kind: 'hcie', tenantId: tenant, recordId: 'session-implementation-fixture', revisionSha256};
  const a = generateKeyPairSync('ed25519'), b = generateKeyPairSync('ed25519');
  const worker = createFormalEvidenceWorker({database: join(root, 'worker.sqlite'),
    verifier: createRegisteredFormalVerifier(config, projection(workerRoot)), privateKey: a.privateKey});
  const reviewer = createFormalEvidenceReviewer({database: join(root, 'reviewer.sqlite'),
    verifier: createRegisteredFormalVerifier(config, projection(reviewerRoot)), workerPublicKey: a.publicKey, privateKey: b.privateKey});
  const links = openSourceLinkedModels(join(root, 'links.sqlite'));
  try {
    const observation = await worker.produce({model: model(), scope});
    const bundle = await reviewer.review({model: model(), scope, observation});
    assert.equal(observation.report.implementation.transitionsChecked, 52);
    const trust = {scope, bundle, workerPublicKey: a.publicKey, reviewerPublicKey: b.publicKey};
    links.link(model(), source);
    const result = links.assessVerified(model(), source, trust);
    assert.equal(result.evidenceCurrent, true);
    assert.equal(result.evidenceReview, 'INDEPENDENTLY_REPRODUCED');
    assert.equal(result.formalStatus, 'PROVEN_WITHIN_STATED_ASSUMPTIONS');
    assert.equal(result.sourceProved, false);
    assert.equal(links.assessVerified(model(), {...source, revisionSha256: digest('changed-session-source')}, trust).status, 'INVALIDATED');
    assert.equal(links.assessVerified(model(), source, trust).evidenceCurrent, false);
  } finally { links.close(); worker.close(); reviewer.close(); }
});
