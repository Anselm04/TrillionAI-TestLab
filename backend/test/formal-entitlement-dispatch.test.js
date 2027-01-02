import assert from 'node:assert/strict';
import {createHash, generateKeyPairSync} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {mkdir, mkdtemp, rm, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {test} from 'node:test';
import {ApiResources} from '../src/api-resources.js';
import {DurableExecution} from '../src/durable-execution.js';
import {createExecutionApi} from '../src/execution-api.js';
import {maximumGuestMilliseconds} from '../src/execution-credits.js';
import {openManagedApiGrants, prepareManagedGrantDatabase} from '../src/managed-api-grants.js';
import {executionEntitlementDispatchModel} from '../src/formal-entitlement-dispatch.js';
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
  digest(readFileSync(new URL('../src/formal-entitlement-dispatch.js', import.meta.url))),
]));
const tenant = 'formal-entitlement-tenant', foreign = 'formal-other-tenant';
const account = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const grant = {userId: account, tenantId: tenant, projects: ['fixture-project'],
  permissions: ['runs:read', 'runs:submit'], requireMfa: true};
const principal = {...grant, local: false, aal2: true, sessionSha256: 'a'.repeat(64)};
const profile = {id: 'fixture-profile', project: 'fixture-project', revisionSha256, definitionSha256};
const units = maximumGuestMilliseconds + 17;
const lowerLimit = maximumGuestMilliseconds - 1;
const charge = 17;

async function observeTransition(root, trace, action) {
  await mkdir(root, {mode: 0o700});
  const workspaceRoot = join(root, 'submitted');
  await mkdir(workspaceRoot, {mode: 0o700});
  const path = join(root, 'resources.sqlite'), journalPath = join(root, 'journal.sqlite');
  const grantPath = join(root, 'grants.json');
  await writeFile(grantPath, JSON.stringify({version: 1, generation: 1, grants: [grant]}), {mode: 0o600});
  await prepareManagedGrantDatabase(path, workspaceRoot);
  await writeFile(journalPath, '', {mode: 0o600, flag: 'wx'});
  const fixedNow = Date.now(), expiry = fixedNow + 30000;
  const extendedExpiry = fixedNow + 900000;
  let now = fixedNow;
  let resources, journal, api, jobId;
  let ranCount = 0, unsafeDispatch = false, missedEligible = false, rolledBack = false;
  function creditAccount() {
    const db = new DatabaseSync(path, {readOnly: true});
    try {
      return db.prepare('SELECT generation,expires,spend_limit AS spendLimit FROM api_credit_accounts WHERE tenant=?').get(tenant);
    } finally { db.close(); }
  }
  const event = {id: 'entitlement-base', tenant, kind: 'ENTITLEMENT',
    generation: 1, expires: expiry, spendLimit: units, simultaneous: 1};
  const replacement = {...event, id: 'entitlement-advanced', generation: 2, expires: extendedExpiry, spendLimit: lowerLimit};
  const fixtureProfile = {...profile,
    async execute(context) {
      assert.equal(context.runId, jobId);
      const authority = resources.executionAuthority(context.runId);
      assert.equal(authority.tenantId, tenant);
      const current = creditAccount();
      unsafeDispatch ||= current.expires <= now || current.spendLimit < maximumGuestMilliseconds;
      ranCount++;
      return {...context, evidenceId: context.runId, status: 'PASSED'};
    },
    async verify(observation, context) {
      return observation.runId === context.runId && observation.status === 'PASSED';
    },
  };
  async function open() {
    resources = new ApiResources(path);
    resources.configureSessionRevocation(true);
    resources.configureExecutionCredits(true);
    assert.throws(() => resources.configureExecutionCredits(false), /credit enforcement required/i);
    const managed = await openManagedApiGrants({path: grantPath, workspaceRoot, resources});
    journal = new DurableExecution(journalPath, {profiles: [fixtureProfile]});
    api = createExecutionApi({journal, resources, profiles: [profile], creditMode: true,
      runtime: {profiles: [fixtureProfile], verifyStored: async (observation, context) =>
        observation.runId === context.runId && observation.status === 'PASSED',
      readBundle: async runId => ({report: {id: 'report-' + runId, execution: {guestMilliseconds: charge}}})},
      checkCapacity: async () => true, now: () => now, schedule: () => {},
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
    const current = creditAccount();
    const advanced = current.generation === 2;
    assert.equal(current.generation, advanced ? 2 : 1);
    assert.equal(current.expires, advanced ? extendedExpiry : expiry);
    assert.equal(current.spendLimit, advanced ? lowerLimit : units);
    const job = journal.get(jobId);
    assert.ok(job?.integrity);
    const pumped = ['VERIFIED', 'BLOCKED'].includes(job.state), ran = job.state === 'VERIFIED';
    assert.ok(pumped || job.state === 'QUEUED');
    const usage = resources.executionCreditUsage(tenant, now);
    const untouched = resources.executionCreditUsage(foreign, now);
    assert.equal(usage.active, current.expires > now);
    assert.equal(usage.held, pumped ? 0 : maximumGuestMilliseconds);
    assert.equal(usage.spent, ran ? charge : 0);
    assert.equal(usage.balance, units - (ran ? charge : 0));
    assert.equal(untouched.balance, units);
    assert.equal(untouched.held, 0);
    assert.equal(untouched.spent, 0);
    assert.equal(resources.hasUnconfirmedExecution(), false);
    assert.equal(resources.owns('execution', jobId, tenant), true);
    assert.equal(resources.owns('execution', jobId, foreign), false);
    assert.equal(resources.executionAuthority(jobId).sessionSha256, principal.sessionSha256);
    assert.equal(ranCount, Number(ran));
    const [row] = usage.latestExecutions;
    assert.equal(row.jobId, jobId);
    assert.equal(row.state, pumped ? ran ? 'SETTLED' : 'RELEASED' : 'HELD');
    if (pumped && !ran) {
      assert.equal(job.result.executionStarted, false);
      assert.equal(resources.executionJob(jobId).state, 'BLOCKED');
    }
    return {expired: now >= expiry, advanced, pumped, ran, unsafeDispatch, missedEligible, rolledBack};
  }
  async function apply(id) {
    const before = state();
    switch (id) {
      case 'expire':
        now = expiry;
        return !before.expired;
      case 'lowerCap': {
        const accepted = resources.applyExecutionCreditEvent(replacement);
        assert.equal(accepted, !before.advanced);
        // Replaying the new generation is idempotent. No extra event or hold.
        assert.equal(resources.applyExecutionCreditEvent(replacement), false);
        return accepted;
      }
      case 'staleRenewal': {
        // The original event may be acknowledged, but a distinct stale event
        // must never replace the current generation or extend its deadline.
        const prior = creditAccount();
        assert.equal(resources.applyExecutionCreditEvent(event), false);
        assert.throws(() => resources.applyExecutionCreditEvent({...event,
          id: 'stale-extension', expires: extendedExpiry + 1000}), /Stale execution entitlement/);
        const after = creditAccount();
        rolledBack ||= after.generation < prior.generation;
        assert.deepEqual(after, prior);
        return false;
      }
      case 'pump':
        await api.pump();
        if (before.pumped) return false;
        missedEligible ||= (!before.expired && !before.advanced && !state().ran);
        return true;
      default:
        throw Error('Unexpected entitlement witness action');
    }
  }
  try {
    await open();
    assert.equal(resources.applyExecutionCreditEvent(event), true);
    resources.applyExecutionCreditEvent({id: 'credit-main', tenant, kind: 'CREDIT', units});
    resources.applyExecutionCreditEvent({...event, id: 'entitlement-foreign', tenant: foreign});
    resources.applyExecutionCreditEvent({id: 'credit-foreign', tenant: foreign, kind: 'CREDIT', units});
    const offer = api.catalog(principal).profiles[0];
    jobId = (await api.submit(principal, profile.project, 'entitlement-request', offer.approvalSha256, profile.id)).runId;
    await reopen();
    assert.deepEqual(state(), trace[0].state);
    for (const step of trace.slice(1)) {
      assert.equal(await apply(step.action), true, step.action);
      await reopen();
      assert.deepEqual(state(), step.state);
    }
    const before = state(), enabled = await apply(action);
    await reopen();
    return {before, enabled, state: state()};
  } finally { await close(); }
}

function projection(root) {
  let count = 0;
  return {id: 'api-entitlement-generation-sqlite', definitionSha256, maxTransitions: 64,
    async observe({revisionSha256: revision, trace, action}) {
      assert.equal(revision, revisionSha256);
      return observeTransition(join(root, 'witness-' + count++), trace, action);
    },
  };
}
const model = mutation => executionEntitlementDispatchModel(revisionSha256, mutation);
const mutations = ['ignoreExpiry', 'ignoreLowerCap', 'allowRollback'];
test('finite entitlement generation and expiry model matches durable controller, metering and stale event checks', async t => {
  const root = await mkdtemp(join(tmpdir(), 'testlab-entitlement-witness-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const declared = normalizeFormalModel(model()), witness = projection(root);
  const actual = await checkFormalTransitionWitnesses(declared, witness);
  assert.equal(actual.checked?.status, 'FIXED_POINT', JSON.stringify(actual));
  assert.equal(actual.implementation.transitionsChecked, actual.checked.states * declared.actions.length);
  assert.equal(actual.implementation.transitionsChecked, 44);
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
  test(`${config.kind} agrees with entitlement projection and refutes all three faults`, {skip: !config.library}, async t => {
    const root = await mkdtemp(join(tmpdir(), 'testlab-entitlement-solver-'));
    t.after(() => rm(root, {recursive: true, force: true}));
    const actual = await createRegisteredFormalVerifier(config, projection(root)).evaluate(model());
    assert.equal(actual.status, 'PROVEN_WITHIN_STATED_ASSUMPTIONS', JSON.stringify(actual));
    assert.equal(actual.implementation.transitionsChecked, 44);
    for (const mutation of mutations) {
      const faulty = await createRegisteredFormalVerifier(config).evaluate(model(mutation));
      assert.equal(faulty.status, 'DISPROVEN_WITH_COUNTEREXAMPLE', JSON.stringify(faulty));
    }
  });
}
test('real Z3 entitlement witnesses reproduce signed evidence and invalidate changed source', {skip: !process.env.TESTLAB_Z3_LIBRARY}, async t => {
  const root = await mkdtemp(join(tmpdir(), 'testlab-entitlement-linked-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const workerRoot = join(root, 'worker'), reviewerRoot = join(root, 'reviewer');
  await Promise.all([mkdir(workerRoot), mkdir(reviewerRoot)]);
  const config = {kind: 'z3', library: process.env.TESTLAB_Z3_LIBRARY,
    librarySha256: process.env.TESTLAB_Z3_SHA256, version: process.env.TESTLAB_Z3_VERSION};
  const scope = {runId: 'entitlement-link-fixture', tenantId: tenant, solverSha256: config.librarySha256};
  const source = {kind: 'hcie', tenantId: tenant, recordId: 'entitlement-implementation-fixture', revisionSha256};
  const a = generateKeyPairSync('ed25519'), b = generateKeyPairSync('ed25519');
  const worker = createFormalEvidenceWorker({database: join(root, 'worker.sqlite'),
    verifier: createRegisteredFormalVerifier(config, projection(workerRoot)), privateKey: a.privateKey});
  const reviewer = createFormalEvidenceReviewer({database: join(root, 'reviewer.sqlite'),
    verifier: createRegisteredFormalVerifier(config, projection(reviewerRoot)), workerPublicKey: a.publicKey, privateKey: b.privateKey});
  const links = openSourceLinkedModels(join(root, 'links.sqlite'));
  try {
    const observation = await worker.produce({model: model(), scope});
    const bundle = await reviewer.review({model: model(), scope, observation});
    assert.equal(observation.report.implementation.transitionsChecked, 44);
    const trust = {scope, bundle, workerPublicKey: a.publicKey, reviewerPublicKey: b.publicKey};
    links.link(model(), source);
    const checked = links.assessVerified(model(), source, trust);
    assert.equal(checked.evidenceCurrent, true);
    assert.equal(checked.evidenceReview, 'INDEPENDENTLY_REPRODUCED');
    assert.equal(checked.formalStatus, 'PROVEN_WITHIN_STATED_ASSUMPTIONS');
    assert.equal(checked.sourceProved, false);
    assert.equal(links.assessVerified(model(), {...source, revisionSha256: digest('changed-entitlement-source')}, trust).status, 'INVALIDATED');
    assert.equal(links.assessVerified(model(), source, trust).evidenceCurrent, false);
  } finally { links.close(); worker.close(); reviewer.close(); }
});
