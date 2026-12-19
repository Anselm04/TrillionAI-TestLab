import assert from 'node:assert/strict';
import {chmod, mkdir, mkdtemp, rm} from 'node:fs/promises';
import {createServer} from 'node:http';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {test} from 'node:test';
import {DurableExecution} from '../src/durable-execution.js';
import {compareReviewedHttpRevisions, createHttpContractProfile} from '../src/http-contract-profile.js';
import {coordinateJournalTests} from '../src/journal-coordinator.js';
import {createTraceabilityPlan} from '../src/requirement-traceability.js';
import {createSqliteReferenceProfile} from '../src/sqlite-reference-profile.js';

const scope = {profileId: 'service-contracts', revisionSha256: 'a'.repeat(64),
  fixtureSha256: 'b'.repeat(64), environmentId: 'offline-api-fixture'};
const contracts = [
  {id: 'availability', route: '/health', status: 200, fields: [{name: 'ready', type: 'boolean'}]},
  {id: 'redirect', route: '/legacy', status: 302, fields: []}
];

async function listen(t, {ready = true, longBody = false, wrongRevision = false, payload,
  authorize, bearerFor, fixtureScope = scope} = {}) {
  let followed = false;
  const server = createServer((request, response) => {
    if (request.url === '/legacy') {
      response.writeHead(302, {location: '/must-not-follow'}).end();
      return;
    }
    if (request.url === '/must-not-follow') followed = true;
    const access = authorize?.(request.headers.authorization);
    if (access && access !== 200) {
      response.writeHead(access).end();
      return;
    }
    const body = longBody ? 'x'.repeat(65537) : JSON.stringify(payload ?? {ready, token: 'fixture-only-value'});
    response.writeHead(200, {'content-type': 'application/json'}).end(body);
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const close = () => new Promise(resolve => server.close(resolve));
  t.after(async () => {
    if (server.listening) await close();
    assert.equal(followed, false);
  });
  return {...fixtureScope, revisionSha256: wrongRevision ? 'c'.repeat(64) : fixtureScope.revisionSha256,
    origin: 'http://127.0.0.1:' + server.address().port, close, bearerFor};
}

async function execute(t, collection, review = collection, checks = contracts) {
  const profile = createHttpContractProfile({...scope, checks,
    openFixture: () => listen(t, collection),
    openReviewer: () => listen(t, review),
    checkCapacity: async () => true
  });
  return runProfile(profile, scope);
}

async function runProfile(profile, fixtureScope) {
  const directory = await mkdtemp(join(tmpdir(), 'testlab-contract-'));
  const journal = new DurableExecution(join(directory, 'execution.sqlite'), {profiles: [profile]});
  try {
    const job = journal.submit(fixtureScope);
    await journal.runNext({expectedRunId: job.runId, checkCapacity: () => true});
    return journal.get(job.runId);
  } finally {
    journal.close();
    await rm(directory, {recursive: true, force: true});
  }
}

test('reviewed cross-revision HTTP retests distinguish a cleared failure from a new one', async t => {
  const checks = [
    {id: 'ready', route: '/health', status: 200, fields: [{name: 'ready', type: 'boolean', equals: true}]},
    {id: 'mode', route: '/mode', status: 200, fields: [{name: 'mode', type: 'string', equals: 'active'}]}
  ];
  const profileFor = (fixtureScope, payload, registeredChecks = checks) => createHttpContractProfile({
    ...fixtureScope, checks: registeredChecks, checkCapacity: async () => true,
    openFixture: () => listen(t, {fixtureScope, payload}),
    openReviewer: () => listen(t, {fixtureScope, payload})
  });
  const next = {...scope, revisionSha256: 'e'.repeat(64), fixtureSha256: 'f'.repeat(64)};
  const baseline = profileFor(scope, {ready: false, mode: 'active'});
  const candidate = profileFor(next, {ready: true, mode: 'degraded'});
  const before = {profile: baseline, record: await runProfile(baseline, scope)};
  const after = {profile: candidate, record: await runProfile(candidate, next)};
  const result = await compareReviewedHttpRevisions({before, after});
  assert.equal(result.status, 'REVIEWED_COMPARISON');
  assert.deepEqual(result.checks, [
    {checkId: 'ready', status: 'OBSERVED_FAILURE_CLEARED'},
    {checkId: 'mode', status: 'NEW_FAILURE_OBSERVED'}
  ]);
  assert.equal(result.after.revisionSha256, next.revisionSha256);
  assert.equal(result.productionReady, false);
  assert.equal((await compareReviewedHttpRevisions({before, after: before})).status, 'DISTINCT_REVISIONS_REQUIRED');
  const changedContract = profileFor(next, {ready: true}, checks.slice(0, 1));
  assert.equal((await compareReviewedHttpRevisions({before, after: {...after, profile: changedContract}})).status, 'CONTRACT_MISMATCH');
  const tampered = structuredClone(after.record);
  tampered.result.observation.report.observations[1].issues = [];
  assert.equal((await compareReviewedHttpRevisions({before, after: {...after, record: tampered}})).status,
    'UNVERIFIED_EVIDENCE');
});

test('real loopback fixtures yield reviewed API contract results and never follow redirects', async t => {
  const passing = await execute(t, {});
  assert.equal(passing.state, 'VERIFIED');
  assert.equal(passing.result.observation.status, 'PASSED');
  const observations = passing.result.observation.report.observations;
  assert.deepEqual(observations.map(observation => observation.status), [200, 302]);
  assert.match(observations[0].bodySha256, /^[a-f0-9]{64}$/);
  assert.doesNotMatch(JSON.stringify(observations), /fixture-only-value/);

  const failing = await execute(t, {ready: 'yes'});
  assert.equal(failing.state, 'VERIFIED');
  assert.equal(failing.result.observation.status, 'FAILED');
  assert.deepEqual(failing.result.observation.report.observations[0].issues, [
    {rule: 'FIELD_TYPE_MISMATCH', field: 'ready', expected: 'boolean', observed: 'string'}
  ]);
});

test('reviewer disagreement, wrong revision and oversized fixture responses cannot verify', async t => {
  for (const result of [
    await execute(t, {}, {ready: 'incorrect'}),
    await execute(t, {}, {wrongRevision: true}),
    await execute(t, {longBody: true})
  ]) {
    assert.equal(result.state, 'BLOCKED');
    assert.equal(result.result.observation, undefined);
  }
});

test('operator registration rejects alternate origins and duplicate fields', () => {
  const options = {...scope, openFixture: () => {}, openReviewer: () => {}, checkCapacity: () => true};
  assert.throws(() => createHttpContractProfile({...options, checks: [{...contracts[0], route: '//127.0.0.1:1234'}]}), /Invalid registered HTTP contract/);
  assert.throws(() => createHttpContractProfile({...options,
    checks: [{...contracts[0], fields: [...contracts[0].fields, ...contracts[0].fields]}]
  }), /Invalid registered JSON field/);
});

test('independent fixtures verify bounded nested JSON fields without exposing values', async t => {
  const checks = [{...contracts[0], fields: [
    {name: 'service.ready', type: 'boolean'},
    {name: 'service.details.version', type: 'string'}
  ]}];
  const passing = {payload: {service: {ready: true, details: {version: 'fixture-secret'}}}};
  const result = await execute(t, passing, passing, checks);
  assert.equal(result.state, 'VERIFIED');
  assert.equal(result.result.observation.status, 'PASSED');
  assert.doesNotMatch(JSON.stringify(result.result.observation), /fixture-secret/);

  const failing = {payload: {service: {ready: 'yes', details: []}}};
  const failed = await execute(t, failing, failing, checks);
  assert.equal(failed.state, 'VERIFIED');
  assert.equal(failed.result.observation.status, 'FAILED');
  assert.deepEqual(failed.result.observation.report.observations[0].issues, [
    {rule: 'FIELD_TYPE_MISMATCH', field: 'service.ready', expected: 'boolean', observed: 'string'},
    {rule: 'FIELD_TYPE_MISMATCH', field: 'service.details.version', expected: 'string', observed: 'missing'}
  ]);
  assert.equal((await execute(t, passing, failing, checks)).state, 'BLOCKED');
});

test('rejects ambiguous and over-depth JSON paths in operator registrations', () => {
  const options = {...scope, openFixture: () => {}, openReviewer: () => {}, checkCapacity: () => true};
  for (const name of ['service..ready', 'service[0].ready', 'a.b.c.d.e.f.g.h.i']) {
    assert.throws(() => createHttpContractProfile({...options, checks: [
      {...contracts[0], fields: [{name, type: 'boolean'}]}
    ]}), /Invalid registered JSON field/);
  }
});

test('independently checks exact scalar values and keeps them out of evidence', async t => {
  const checks = [{...contracts[0], fields: [
    {name: 'service.state', type: 'string', equals: 'expected-fixture-state'},
    {name: 'service.pending', type: 'number', equals: 0},
    {name: 'service.ready', type: 'boolean', equals: false},
    {name: 'service.error', type: 'null', equals: null}
  ]}];
  const matching = {payload: {service: {state: 'expected-fixture-state', pending: 0, ready: false, error: null}}};
  const different = {payload: {service: {state: 'different-fixture-state', pending: 0, ready: false, error: null}}};
  const passed = await execute(t, matching, matching, checks);
  assert.equal(passed.state, 'VERIFIED');
  assert.equal(passed.result.observation.status, 'PASSED');

  const failed = await execute(t, different, different, checks);
  assert.equal(failed.state, 'VERIFIED');
  assert.equal(failed.result.observation.status, 'FAILED');
  assert.deepEqual(failed.result.observation.report.observations[0].issues, [
    {rule: 'FIELD_VALUE_MISMATCH', field: 'service.state'}
  ]);
  assert.doesNotMatch(JSON.stringify(failed.result.observation), /(?:expected|different)-fixture-state/);
  assert.equal((await execute(t, matching, different, checks)).state, 'BLOCKED');
});

test('pins scalar expectations to the definition and rejects invalid equality operands', () => {
  const options = {...scope, openFixture: () => {}, openReviewer: () => {}, checkCapacity: () => true};
  const register = (type, equals) => createHttpContractProfile({...options, checks: [
    {...contracts[0], fields: [{name: 'ready', type, equals}]}
  ]});
  assert.notEqual(register('boolean', true).definitionSha256, register('boolean', false).definitionSha256);
  for (const [type, equals] of [
    ['boolean', 'true'], ['number', Infinity], ['string', 'x'.repeat(1025)],
    ['object', {}], ['array', [{}]], ['array', Array(2)], ['array', Array(257).fill(0)], ['null', undefined]
  ]) assert.throws(() => register(type, equals), /Invalid registered JSON field equality/);
});

test('replays ordered event projections and rejects omitted, reordered and duplicate events', async t => {
  const events = ['fixture-created', 'fixture-confirmed', 'fixture-delivered'];
  const fixture = types => ({payload: {events: {types}}});
  const passing = fixture(events);
  const expected = [...events];
  const checks = [{...contracts[0], fields: [{name: 'events.types', type: 'array', equals: expected}]}];
  const started = execute(t, passing, passing, checks);
  expected.reverse();
  assert.equal((await started).result.observation.status, 'PASSED');
  expected.reverse();
  const accepted = await execute(t, passing, passing, checks);
  assert.equal(accepted.state, 'VERIFIED');
  assert.equal(accepted.result.observation.status, 'PASSED');

  for (const bad of [events.slice(1), [...events].reverse(), [...events, events[2]]]) {
    const broken = fixture(bad);
    const failed = await execute(t, broken, broken, checks);
    assert.equal(failed.state, 'VERIFIED');
    assert.equal(failed.result.observation.status, 'FAILED');
    assert.deepEqual(failed.result.observation.report.observations[0].issues,
      [{rule: 'FIELD_VALUE_MISMATCH', field: 'events.types'}]);
    assert.doesNotMatch(JSON.stringify(failed.result.observation), /fixture-created|fixture-confirmed|fixture-delivered/);
    assert.equal((await execute(t, passing, broken, checks)).state, 'BLOCKED');
  }
});

test('the requirement coordinator consumes only independently reviewed HTTP results', async t => {
  const {profileId, environmentId, revisionSha256} = scope;
  let ready = true;
  let reviewerReady = true;
  const profile = createHttpContractProfile({...scope,
    checks: [{...contracts[0], fields: [{name: 'ready', type: 'boolean', equals: true}]}],
    openFixture: () => listen(t, {ready}),
    openReviewer: () => listen(t, {ready: reviewerReady}),
    checkCapacity: async () => true
  });
  const binding = {testId: profileId, profileId, environmentId, definitionSha256: profile.definitionSha256};
  const plan = createTraceabilityPlan({revisionSha256,
    requirements: [{id: 'service-health', title: 'Service reports ready'}],
    tests: [{...binding, id: profileId, requirementIds: ['service-health']}]
  });
  const directory = await mkdtemp(join(tmpdir(), 'testlab-contract-trace-'));
  const journal = new DurableExecution(join(directory, 'execution.sqlite'), {profiles: [profile]});
  t.after(async () => {
    journal.close();
    await rm(directory, {recursive: true, force: true});
  });
  const coordinate = () => coordinateJournalTests({plan, journal, bindings: [binding],
    checkCapacity: async () => true,
    verifyObservation: (observation, test, revision) =>
      profile.verify(observation, {profileId, runId: observation.runId, revisionSha256: revision,
        definitionSha256: test.definitionSha256})
  });
  assert.equal((await coordinate()).coverage.requirements[0].status, 'PASSED');
  ready = reviewerReady = false;
  assert.equal((await coordinate()).coverage.requirements[0].status, 'FAILED');
  reviewerReady = true;
  const disputed = await coordinate();
  assert.equal(disputed.coverage.requirements[0].status, 'NOT_TESTED');
  assert.equal(disputed.status, 'INCOMPLETE');
});

test('registered access cases use fixture-local credentials and distinguish 401, 403 and 200', async t => {
  const checks = [
    {id: 'anonymous', route: '/private', status: 401, fields: []},
    {id: 'forbidden', route: '/private', status: 403, fields: [], credentialId: 'limited'},
    {id: 'permitted', route: '/private', status: 200, fields: contracts[0].fields, credentialId: 'reader'}
  ];
  const fixture = (prefix, acceptLimited = false) => ({
    bearerFor: scope => prefix + '-' + scope,
    authorize: authorization => {
      if (authorization === `Bearer ${prefix}-reader`) return 200;
      if (authorization === `Bearer ${prefix}-limited`) return acceptLimited ? 200 : 403;
      return 401;
    }
  });
  const result = await execute(t, fixture('collector-bearer'), fixture('review-bearer'), checks);
  assert.equal(result.state, 'VERIFIED');
  assert.equal(result.result.observation.status, 'PASSED');
  assert.deepEqual(result.result.observation.report.observations.map(item => item.status), [401, 403, 200]);
  assert.doesNotMatch(JSON.stringify(result.result.observation), /(?:collector|review)-bearer/);

  const wrongAccess = await execute(t, fixture('collector-bearer', true), fixture('review-bearer', true), checks);
  assert.equal(wrongAccess.state, 'VERIFIED');
  assert.equal(wrongAccess.result.observation.status, 'FAILED');
  assert.deepEqual(wrongAccess.result.observation.report.observations[1].issues, [
    {rule: 'STATUS_MISMATCH', expected: 403, observed: 200}
  ]);
  assert.equal((await execute(t, fixture('collector-bearer'), {}, checks)).state, 'BLOCKED');
});

test('a mixed HTTP and SQLite requirements cycle rechecks stored composite-key findings', async t => {
  const root = await mkdtemp(join(tmpdir(), 'testlab-data-cycle-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const workspaceRoot = join(root, 'source');
  await mkdir(workspaceRoot, {mode: 0o700});
  const databaseScope = {...scope, profileId: 'tenant-data', environmentId: 'offline-sqlite-fixture'};
  const references = [{checkId: 'entry-owner', table: 'entries', columns: ['tenant_id', 'owner_id'],
    parentTable: 'accounts', parentColumns: ['tenant_id', 'id']}];
  let variant = 'valid';
  let databaseCollections = 0;
  let databaseReviews = 0;
  async function fixture(role, result) {
    const path = join(root, role + '.sqlite');
    const database = new DatabaseSync(path, {enableForeignKeyConstraints: false});
    try {
      database.exec(`
        CREATE TABLE accounts(tenant_id TEXT, id TEXT, PRIMARY KEY (tenant_id, id));
        INSERT INTO accounts VALUES ('tenant-a', 'shared-owner'), ('tenant-b', 'other-owner');
        CREATE TABLE entries(tenant_id TEXT, owner_id TEXT,
          FOREIGN KEY (tenant_id, owner_id) REFERENCES accounts(${result === 'reversed' ? 'id, tenant_id' : 'tenant_id, id'}));
      `);
      database.prepare('INSERT INTO entries VALUES (?, ?)').run(
        result === 'orphan' ? 'tenant-b' : 'tenant-a', 'shared-owner');
    } finally {
      database.close();
    }
    await chmod(path, 0o600);
    return {...databaseScope, path, close: () => rm(path, {force: true})};
  }
  const sqlite = createSqliteReferenceProfile({...databaseScope, workspaceRoot, references,
    checkCapacity: () => true,
    openFixture() {
      databaseCollections++;
      return fixture('collector', variant);
    },
    openReviewer() {
      databaseReviews++;
      return fixture('reviewer', variant);
    }
  });
  const http = createHttpContractProfile({...scope, checks: contracts,
    checkCapacity: () => true, openFixture: () => listen(t), openReviewer: () => listen(t)});
  const bindings = [[scope, http], [databaseScope, sqlite]].map(([binding, profile]) => ({
    testId: profile.id, profileId: profile.id, environmentId: binding.environmentId,
    definitionSha256: profile.definitionSha256
  }));
  const plan = createTraceabilityPlan({revisionSha256: scope.revisionSha256,
    requirements: [{id: 'tenant-data-contract', title: 'Service response and tenant-scoped owner reference'}],
    tests: bindings.map(({testId, ...binding}) => ({
      ...binding, id: testId, requirementIds: ['tenant-data-contract']
    }))
  });
  const journalPath = join(root, 'cycle.sqlite');
  const reopen = () => new DurableExecution(journalPath, {profiles: [http, sqlite]});
  let journal = reopen();
  const run = (cycleId, maxTests = 2) => coordinateJournalTests({plan, journal, bindings, cycleId,
    maxTests, checkCapacity: () => true, verifyObservation: () => true});
  try {
    assert.equal((await run('data-cycle', 1)).status, 'INCOMPLETE');
    journal.close();
    journal = reopen();
    const completed = await run('data-cycle');
    assert.equal(completed.status, 'DECLARED_REQUIREMENTS_VERIFIED');
    assert.equal(completed.attempts, 1);
    assert.equal(databaseCollections, 1);
    assert.equal(databaseReviews, 1);

    variant = 'orphan';
    const disagreed = await run('data-cycle');
    assert.equal(disagreed.status, 'INCOMPLETE');
    assert.equal(disagreed.coverage.tests.find(item => item.testId === sqlite.id).status, 'UNVERIFIED');
    assert.equal(disagreed.attempts, 0);
    assert.equal(databaseCollections, 1);
    assert.equal(databaseReviews, 2);
    assert.equal(journal.historyPage().entries.length, 2);

    for (const [result, issue] of [['orphan', 'REFERENCE_VIOLATION'], ['reversed', 'REFERENCE_NOT_DECLARED']]) {
      variant = result;
      const failed = await run('data-' + result);
      assert.equal(failed.coverage.requirements[0].status, 'FAILED');
      const stored = journal.historyPage().entries.at(-1).result.observation;
      assert.deepEqual(stored.report.findings, [{checkId: 'entry-owner', issues: [issue]}]);
      assert.doesNotMatch(JSON.stringify(stored), /shared-owner|tenant-a|tenant-b/);
    }
  } finally {
    journal.close();
  }
});

test('bounded concurrent loopback samples verify performance budgets and block reviewer disagreement', async t => {
  const performance = {rounds: 2, concurrency: 2, intervalMs: 25, maxP95Ms: 1000};
  const checks = [contracts[0]];
  const peaks = [];
  async function open(latencyMs) {
    let active = 0;
    let peak = 0;
    let requests = 0;
    const server = createServer((request, response) => {
      requests++;
      peak = Math.max(peak, ++active);
      setTimeout(() => {
        active--;
        response.writeHead(200, {'content-type': 'application/json'}).end('{"ready":true}');
      }, latencyMs);
    });
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', resolve);
    });
    const close = () => new Promise(resolve => server.close(resolve));
    t.after(() => server.listening ? close() : undefined);
    return {...scope, origin: 'http://127.0.0.1:' + server.address().port, async close() {
      await close();
      peaks.push({peak, requests});
    }};
  }
  const register = (collected, reviewed, options = performance) => createHttpContractProfile({
    ...scope, checks, performance: options, checkCapacity: () => true,
    openFixture: () => open(collected), openReviewer: () => open(reviewed)
  });
  assert.throws(() => register(10, 10, {...performance, concurrency: 5}), /Invalid bounded/);

  const passing = await runProfile(register(60, 60), scope);
  assert.equal(passing.state, 'VERIFIED');
  assert.equal(passing.result.observation.status, 'PASSED');
  assert.equal(passing.result.observation.report.performance.samples, 4);
  assert.ok(passing.result.observation.report.performance.p95Ms <= 1000);
  assert.deepEqual(peaks, [{peak: 2, requests: 4}, {peak: 2, requests: 4}]);

  const slow = await runProfile(register(1200, 1200), scope);
  assert.equal(slow.state, 'VERIFIED');
  assert.equal(slow.result.observation.status, 'FAILED');
  assert.deepEqual(slow.result.observation.report.observations[0].issues,
    [{rule: 'P95_BUDGET_EXCEEDED', maxP95Ms: 1000}]);
  assert.ok(slow.result.observation.report.performance.p95Ms > 1000);

  const disagreement = await runProfile(register(60, 1200), scope);
  assert.equal(disagreement.state, 'BLOCKED');
  assert.equal(disagreement.result.observation, undefined);
});
