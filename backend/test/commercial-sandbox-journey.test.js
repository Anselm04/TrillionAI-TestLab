import assert from 'node:assert/strict';
import {execFile} from 'node:child_process';
import {createHash} from 'node:crypto';
import {mkdtemp, rm} from 'node:fs/promises';
import {createServer} from 'node:http';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {fileURLToPath} from 'node:url';
import {promisify} from 'node:util';
import {createCommercialSandboxJourney} from '../src/commercial-sandbox-journey.js';
import {DurableExecution} from '../src/durable-execution.js';

const scope = {profileId: 'commercial-sandbox', revisionSha256: 'a'.repeat(64),
  fixtureSha256: 'b'.repeat(64), environmentId: 'offline-commercial-fixture'};
const steps = [
  {id: 'register', method: 'POST', route: '/sandbox/register'},
  {id: 'verify', method: 'POST', route: '/sandbox/verify'},
  {id: 'signIn', method: 'POST', route: '/sandbox/session'},
  {id: 'plans', method: 'GET', route: '/sandbox/plans'},
  {id: 'subscribe', method: 'POST', route: '/sandbox/subscription'},
  {id: 'invoice', method: 'GET', route: '/sandbox/invoice'},
  {id: 'deliver', method: 'GET', route: '/sandbox/entitlement'},
  {id: 'refund', method: 'POST', route: '/sandbox/refund'},
  {id: 'cancel', method: 'POST', route: '/sandbox/cancel'}
];

const continuitySteps = [
  ...steps.slice(0, 7),
  {id: 'balance', method: 'GET', route: '/sandbox/balance'},
  {id: 'useCredits', method: 'POST', route: '/sandbox/usage'},
  {id: 'signOut', method: 'POST', route: '/sandbox/sign-out'},
  {id: 'signedOutBalance', method: 'GET', route: '/sandbox/balance'},
  {id: 'reauthenticate', method: 'POST', route: '/sandbox/session'},
  {id: 'revokedBalance', method: 'GET', route: '/sandbox/balance'},
  {id: 'restoredBalance', method: 'GET', route: '/sandbox/balance'},
  ...steps.slice(7)
];

const renewalSteps = [
  ...continuitySteps.slice(0, -2),
  {id: 'exhaustedUsage', method: 'POST', route: '/sandbox/usage'},
  {id: 'failedRenewal', method: 'POST', route: '/sandbox/renewal'},
  {id: 'paidRenewal', method: 'POST', route: '/sandbox/renewal'},
  {id: 'duplicateRenewal', method: 'POST', route: '/sandbox/renewal'},
  {id: 'resumeProject', method: 'POST', route: '/sandbox/resume'},
  {id: 'useRenewedCredits', method: 'POST', route: '/sandbox/usage'},
  ...continuitySteps.slice(-2),
];

function listen(t, defect, collectToken, continuity = false, cycle = false) {
  const customers = new Map();
  let followed = false;
  const server = createServer(async (request, response) => {
    if (request.url.startsWith('/sandbox/redirect')) {
      response.writeHead(302, {location: '/sandbox/must-not-follow'}).end();
      return;
    }
    if (request.url === '/sandbox/must-not-follow') followed = true;
    const url = new URL(request.url, 'http://127.0.0.1');
    let body = {};
    if (request.method === 'POST') {
      const chunks = [];
      for await (const chunk of request) chunks.push(chunk);
      body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    }
    const token = body.journeyToken ?? url.searchParams.get('journeyToken');
    collectToken?.(token);
    if (body.paymentInstrument && body.paymentInstrument !== 'SANDBOX') {
      response.writeHead(200, {'content-type': 'application/json'}).end(JSON.stringify({paymentInstrument: body.paymentInstrument}));
      return;
    }
    const customer = customers.get(token) ?? {orderRef: `sbx_${String(token).slice(0, 12)}`};
    const route = url.pathname;
    const reply = (status, document) => {
      customers.set(token, customer);
      response.writeHead(status, {'content-type': 'application/json'}).end(JSON.stringify(document));
    };
    if (route.endsWith('/register')) {
      if (defect === 'upgrade') {
        response.writeHead(101, {connection: 'Upgrade', upgrade: 'fixture'}).end();
        return;
      }
      if (continuity) {
        customer.accountRef = 'acct_' + token.slice(-12);
        customer.balance = 100;
        customer.used = 0;
        return reply(201, {state: 'ACCOUNT_CREATED', accountRef: customer.accountRef});
      }
      return reply(201, {state: 'ACCOUNT_CREATED'});
    }
    if (route.endsWith('/verify')) return reply(200, {state: 'ACCOUNT_VERIFIED'});
    if (continuity) {
      const session = request.headers['x-sandbox-session'];
      const {accountRef, orderRef} = customer;
      if (route.endsWith('/session')) {
        if (session !== undefined) return reply(400, {state: 'SESSION_PRESENT'});
        customer.session = customer.revoked && defect === 'reuse' ? customer.revoked :
          'session_' + token.slice(0, 8) + (customer.revoked ? '_new' : '_first');
        return reply(200, {state: 'SIGNED_IN', sessionRef: customer.session,
          accountRef: customer.revoked && defect === 'switch' ? 'other' : accountRef});
      }
      if (!session || session !== customer.session) {
        if (session === customer.revoked && session && route === '/sandbox/balance') {
          if (defect === 'active' || (defect === 'reactivated' && customer.session)) {
            return reply(200, {state: 'BALANCE_RECORDED'});
          }
          if (defect === 'leak') return reply(401, {state: 'SESSION_DENIED', balanceUnits: customer.balance});
          return reply(401, {state: 'SESSION_DENIED'});
        }
        return reply(403, {state: 'WRONG_SESSION'});
      }
      if (route === '/sandbox/sign-out') {
        customer.revoked = session;
        customer.session = null;
        return reply(200, {state: defect === 'logout' ? 'SIGNED_IN' : 'SIGNED_OUT'});
      }
      const projectFields = () => ({accountRef, orderRef, projectRef: customer.projectRef,
        checkpointRef: customer.checkpointRef, projectState: customer.projectState,
        balanceUnits: customer.balance, usedUnits: customer.used});
      if (cycle && route === '/sandbox/renewal') {
        if (body.cycleEvent === 'FAILED') {
          if (defect === 'failed-credit') customer.balance += 100;
          return reply(402, {state: 'RENEWAL_UNPAID', paymentInstrument: 'SANDBOX', ...projectFields()});
        }
        if (body.cycleEvent !== 'PAID' || typeof body.renewalRequestRef !== 'string') return reply(400, {state: 'MALFORMED_RENEWAL'});
        if (!customer.renewalRef || defect === 'duplicate-credit') {
          customer.balance += 100;
          customer.used = 0;
          customer.renewalRef = body.renewalRequestRef;
        }
        customer.projectState = 'RESUMABLE';
        const invoiceRef = defect === 'changed-invoice' && customer.renewalSeen ? 'invoice_changed' : 'invoice_' + token.slice(-8);
        customer.renewalSeen = true;
        return reply(200, {state: 'RENEWAL_PAID', amountMinor: 2500, paymentInstrument: 'SANDBOX',
          invoiceRef, ...projectFields()});
      }
      if (cycle && route === '/sandbox/resume') {
        customer.projectState = 'RUNNING';
        return reply(200, {state: 'PROJECT_RESUMED', ...projectFields(),
          projectRef: defect === 'new-project' ? 'project_changed' : customer.projectRef,
          checkpointRef: defect === 'lost-checkpoint' ? 'checkpoint_changed' : customer.checkpointRef});
      }
      if (route === '/sandbox/usage') {
        if (cycle && customer.balance < body.units && defect !== 'overrun') {
          customer.projectState = 'PAUSED';
          customer.checkpointRef = 'checkpoint_' + token.slice(-8);
          return reply(429, {state: 'USAGE_PAUSED', ...projectFields()});
        }
        customer.used += body.units;
        customer.balance -= body.units;
        return reply(200, {state: 'USAGE_SETTLED', accountRef, orderRef, usedUnits: customer.used,
          balanceUnits: defect === 'debit' ? 100 : customer.balance, ...(cycle ? projectFields() : {})});
      }
      if (route === '/sandbox/balance') {
        return reply(200, {state: 'BALANCE_RECORDED', accountRef,
          orderRef: customer.revoked && defect === 'swapped-order' ? 'other' : orderRef,
          balanceUnits: customer.revoked && defect === 'reset' ? 100 : customer.balance,
          usedUnits: customer.revoked && defect === 'lost-usage' ? 0 : customer.used});
      }
    }
    if (route.endsWith('/session')) return reply(200, {state: 'SIGNED_IN'});
    if (route.endsWith('/plans')) return reply(200, {state: 'PLANS_LISTED', amountMinor: 2500});
    if (route.endsWith('/subscription')) {
      if (defect === 'unpaid') return reply(402, {state: 'PAYMENT_DECLINED', amountMinor: 2500});
      if (defect === 'card') return reply(201, {state: 'SUBSCRIPTION_ACTIVE', amountMinor: 2500, orderRef: customer.orderRef, cardNumber: '4242424242424242'});
      if (defect === 'missing-sandbox') return reply(201, {state: 'SUBSCRIPTION_ACTIVE', amountMinor: 2500, orderRef: customer.orderRef});
      if (defect === 'live') return reply(201, {state: 'SUBSCRIPTION_ACTIVE', amountMinor: 2500, orderRef: customer.orderRef, paymentInstrument: 'private-payment-marker'});
      return reply(201, {state: 'SUBSCRIPTION_ACTIVE', amountMinor: 2500, orderRef: customer.orderRef, paymentInstrument: 'SANDBOX'});
    }
    if (route.endsWith('/invoice')) {
      return reply(200, {state: 'INVOICE_ISSUED', amountMinor: defect === 'invoice' ? 2600 : 2500, orderRef: customer.orderRef});
    }
    if (route.endsWith('/entitlement')) {
      if (cycle) {customer.projectRef = 'project_' + token.slice(-8); customer.projectState = 'RUNNING';}
      return reply(200, {
        state: defect === 'unsanitized' ? {metadata: 'private-state-value'} : 'PRODUCT_DELIVERED',
        entitlement: defect === 'unsanitized' ? ['private-entitlement-value'] : 'GRANTED',
        amountMinor: 90123, orderRef: defect === 'other-order' ? 'private-other-order' : customer.orderRef,
        ...(cycle ? {accountRef: customer.accountRef, projectRef: customer.projectRef, projectState: customer.projectState} : {}),
        ...(defect === 'over-budget' ? {padding: 'a'.repeat(16384)} : {})
      });
    }
    if (route.endsWith('/refund')) {
      return reply(200, {state: 'REFUND_SETTLED', amountMinor: defect === 'refund' ? 2501 : 500, orderRef: customer.orderRef});
    }
    if (route.endsWith('/cancel')) {
      return reply(200, {state: 'SUBSCRIPTION_CANCELLED', entitlement: defect === 'cancel' ? 'GRANTED' : 'REVOKED', orderRef: customer.orderRef});
    }
    response.writeHead(404).end();
  });
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const close = () => new Promise(done => server.close(done));
      t.after(async () => {
        if (server.listening) await close();
        assert.equal(followed, false);
      });
      resolve({...scope, origin: 'http://127.0.0.1:' + server.address().port, close});
    });
  });
}

function profileFor(t, defect, reviewDefect = defect, routes = steps) {
  return createCommercialSandboxJourney({
    ...scope, priceMinor: 2500, refundMinor: 500, steps: routes,
    openFixture: () => listen(t, defect),
    openReviewer: () => listen(t, reviewDefect),
    checkCapacity: async () => true
  });
}

async function run(profile) {
  const directory = await mkdtemp(join(tmpdir(), 'testlab-commercial-'));
  const journal = new DurableExecution(join(directory, 'execution.sqlite'), {profiles: [profile]});
  try {
    const job = journal.submit(scope);
    await journal.runNext({expectedRunId: job.runId, checkCapacity: () => true});
    return journal.get(job.runId);
  } finally {
    journal.close();
    await rm(directory, {recursive: true, force: true});
  }
}

test('a sandbox commercial journey records registration through cancellation without live payment data', async t => {
  const collectorTokens = new Set();
  const reviewerTokens = new Set();
  const record = await run(createCommercialSandboxJourney({
    ...scope, priceMinor: 2500, refundMinor: 500, steps,
    openFixture: request => {
      assert.equal(request.role, 'collector');
      return listen(t, undefined, token => collectorTokens.add(token));
    },
    openReviewer: request => {
      assert.equal(request.role, 'reviewer');
      return listen(t, undefined, token => reviewerTokens.add(token));
    },
    checkCapacity: () => true,
  }));
  assert.equal(record.state, 'VERIFIED');
  const observation = record.result.observation;
  assert.equal(observation.status, 'PASSED');
  assert.equal(observation.report.paymentMode, 'SANDBOX_NOT_LIVE');
  assert.deepEqual(observation.report.steps.map(step => step.id), steps.map(step => step.id));
  assert.equal(observation.report.steps.every(step => step.executed && step.issues.length === 0), true);
  assert.equal(observation.report.steps.find(step => step.id === 'subscribe').paymentInstrument, 'SANDBOX');
  assert.equal(observation.report.steps.find(step => step.id === 'deliver').amountMinor, null);
  assert.doesNotMatch(JSON.stringify(observation), /4242424242424242|sbx_/);
  assert.equal(collectorTokens.size, 1);
  assert.equal(reviewerTokens.size, 1);
  assert.notEqual([...collectorTokens][0], [...reviewerTokens][0]);
});

test('ambient Node proxy configuration cannot route fixture requests to a different listener', async t => {
  let proxyRequests = 0;
  const proxy = createServer((request, response) => {
    proxyRequests++;
    response.writeHead(502).end();
  });
  proxy.on('connect', (request, socket) => {
    proxyRequests++;
    socket.destroy();
  });
  await new Promise(resolve => proxy.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => proxy.close(resolve)));
  const proxyUrl = 'http://127.0.0.1:' + proxy.address().port;
  const env = {...process.env, NODE_USE_ENV_PROXY: '1', HTTP_PROXY: proxyUrl, http_proxy: proxyUrl,
    NO_PROXY: '', no_proxy: ''};
  delete env.NODE_TEST_CONTEXT;
  const {stdout} = await promisify(execFile)(process.execPath, [
    '--test', '--test-reporter=tap', '--test-name-pattern', '^a sandbox commercial journey records',
    fileURLToPath(import.meta.url),
  ], {env, timeout: 30000});
  assert.match(stdout, /a sandbox commercial journey records registration through cancellation/);
  assert.equal(proxyRequests, 0);
});

test('refund, invoice, entitlement and unpaid defects stay failed and do not verify a disagreeing replay', async t => {
  const refund = await run(profileFor(t, 'refund'));
  assert.equal(refund.state, 'VERIFIED');
  assert.equal(refund.result.observation.status, 'FAILED');
  assert.deepEqual(refund.result.observation.report.steps.find(step => step.id === 'refund').issues, [{rule: 'AMOUNT_MISMATCH'}]);
  assert.equal(refund.result.observation.report.steps.find(step => step.id === 'cancel').executed, false);

  const invoice = await run(profileFor(t, 'invoice'));
  assert.equal(invoice.result.observation.report.steps.find(step => step.id === 'invoice').issues[0].rule, 'AMOUNT_MISMATCH');
  assert.equal(invoice.result.observation.report.steps.find(step => step.id === 'invoice').amountMinor, null);
  const cancel = await run(profileFor(t, 'cancel'));
  assert.deepEqual(cancel.result.observation.report.steps.find(step => step.id === 'cancel').issues, [{rule: 'ENTITLEMENT_MISMATCH'}]);
  const unpaid = await run(profileFor(t, 'unpaid'));
  const delivery = unpaid.result.observation.report.steps.find(step => step.id === 'deliver');
  assert.equal(delivery.executed, false);
  assert.equal(unpaid.result.observation.report.steps.find(step => step.id === 'subscribe').issues[0].rule, 'STATUS_MISMATCH');

  const card = await run(profileFor(t, 'card'));
  assert.equal(card.result.observation.report.steps.find(step => step.id === 'subscribe').issues[0].rule, 'LIVE_PAYMENT_REFUSED');
  assert.doesNotMatch(JSON.stringify(card.result.observation), /4242/);

  const disagreed = await run(profileFor(t, undefined, 'refund'));
  assert.equal(disagreed.state, 'BLOCKED');
  assert.equal(disagreed.result.reason, 'EXECUTION_OR_VERIFICATION_FAILED');
});

test('recorded observations use enrolled values and refuse unconfirmed sandbox payments and wrong orders', async t => {
  for (const [defect, stepId, rules] of [
    ['missing-sandbox', 'subscribe', ['SANDBOX_PAYMENT_NOT_CONFIRMED']],
    ['live', 'subscribe', ['LIVE_PAYMENT_REFUSED']],
    ['other-order', 'deliver', ['ORDER_NOT_CONTINUOUS']],
    ['unsanitized', 'deliver', ['STATE_MISMATCH', 'ENTITLEMENT_MISMATCH']]
  ]) {
    const record = await run(profileFor(t, defect));
    assert.equal(record.state, 'VERIFIED');
    const {status, report} = record.result.observation;
    assert.equal(status, 'FAILED');
    const index = report.steps.findIndex(step => step.id === stepId);
    assert.deepEqual(report.steps[index].issues.map(issue => issue.rule), rules);
    assert.ok(report.steps.slice(index + 1).every(step => !step.executed && step.reason === 'PRIOR_STEP_FAILED'));
    assert.doesNotMatch(JSON.stringify(report), /private-(?:other|state|payment|entitlement)|90123/);
  }
});

test('response budget and redirects stop the journey with an explicit verified finding', async t => {
  const redirected = steps.map(step => step.id === 'register'
    ? {...step, route: '/sandbox/redirect'}
    : step);
  for (const [profile, index, rule] of [
    [profileFor(t, 'over-budget'), 6, 'RESPONSE_LIMIT_EXCEEDED'],
    [profileFor(t, undefined, undefined, redirected), 0, 'REDIRECT_REFUSED']
  ]) {
    const record = await run(profile);
    assert.equal(record.state, 'VERIFIED');
    const {status, report} = record.result.observation;
    assert.equal(status, 'FAILED');
    assert.equal(report.steps[index].issues[0].rule, rule);
    assert.ok(report.steps.slice(index + 1).every(step => !step.executed && step.reason === 'PRIOR_STEP_FAILED'));
  }
});

test('an HTTP fixture protocol upgrade closes the socket and blocks the durable run', {timeout: 5000}, async t => {
  const record = await run(profileFor(t, 'upgrade'));
  assert.equal(record.state, 'BLOCKED');
  assert.equal(record.result.reason, 'EXECUTION_OR_VERIFICATION_FAILED');
});

test('registration rejects an oversized refund, a reordered journey and an unbound execution', async t => {
  assert.throws(() => createCommercialSandboxJourney({...scope, priceMinor: 100, refundMinor: 101, steps,
    openFixture: () => listen(t), openReviewer: () => listen(t), checkCapacity: async () => true}),
  /Invalid commercial sandbox journey/);
  assert.throws(() => createCommercialSandboxJourney({...scope, priceMinor: 100, refundMinor: 0, steps: steps.slice().reverse(),
    openFixture: () => listen(t), openReviewer: () => listen(t), checkCapacity: async () => true}),
  /Invalid commercial sandbox journey/);
  const profile = profileFor(t);
  await assert.rejects(profile.execute({...scope, runId: 'run-1', definitionSha256: 'c'.repeat(64)}, undefined),
    /Unregistered commercial sandbox journey/);
  const rejected = createCommercialSandboxJourney({
    ...scope, profileId: 'commercial-public-origin', priceMinor: 2500, refundMinor: 500, steps,
    openFixture: async () => ({...scope, origin: 'http://example.com', close() {}}),
    openReviewer: () => listen(t),
    checkCapacity: async () => true
  });
  await assert.rejects(rejected.execute({profileId: rejected.id, runId: 'run-2',
    revisionSha256: scope.revisionSha256, definitionSha256: rejected.definitionSha256}, undefined),
  /Private loopback HTTP fixture required/);
});

function continuityProfile(t, defect, reviewerDefect = defect, options = {}) {
  return createCommercialSandboxJourney({
    ...scope, priceMinor: 2500, refundMinor: 500, steps: continuitySteps,
    prepaid: {grantedUnits: 100, usageUnits: 25},
    openFixture: () => listen(t, defect, undefined, true),
    openReviewer: () => listen(t, reviewerDefect, undefined, true),
    checkCapacity: () => true, ...options,
  });
}

test('independent fixtures revoke the original session and preserve prepaid usage after fresh sign-in', async t => {
  const profile = continuityProfile(t);
  const original = profileFor(t);
  assert.equal(original.definitionSha256, 'd21893c5ec4881a7cee2bf581d8bb15ca292a96a2ef0f21e24b266a511fb5d33');
  assert.notEqual(profile.definitionSha256, original.definitionSha256);
  const job = await run(profile);
  assert.equal(job.state, 'VERIFIED');
  const {status, report} = job.result.observation;
  assert.equal(status, 'PASSED');
  assert.deepEqual(report.steps.map(item => item.id), continuitySteps.map(item => item.id));
  const step = id => report.steps.find(item => item.id === id);
  assert.deepEqual([step('signedOutBalance').status, step('revokedBalance').status], [401, 401]);
  assert.deepEqual(['balance', 'useCredits', 'restoredBalance'].map(id =>
    [step(id).balanceUnits, step(id).usedUnits]), [[100, 0], [75, 25], [75, 25]]);
  assert.doesNotMatch(JSON.stringify(report), /session_|acct_|sbx_|journeyToken/);
  const full = await run(continuityProfile(t, undefined, undefined, {prepaid: {grantedUnits: 100, usageUnits: 100}}));
  assert.equal(full.result.observation.status, 'PASSED');
  assert.equal(full.result.observation.report.steps.find(item => item.id === 'restoredBalance').balanceUnits, 0);
});

test('continuity defects block the suffix and reviewer disagreement cannot verify a passing result', async t => {
  for (const [defect, step, issue] of [
    ['debit', 'useCredits', 'BALANCE_MISMATCH'],
    ['logout', 'signOut', 'STATE_MISMATCH'],
    ['active', 'signedOutBalance', 'STATUS_MISMATCH'],
    ['leak', 'signedOutBalance', 'DENIED_RESPONSE_EXPOSED_DATA'],
    ['reuse', 'reauthenticate', 'SESSION_NOT_ROTATED'],
    ['switch', 'reauthenticate', 'ACCOUNT_NOT_CONTINUOUS'],
    ['reactivated', 'revokedBalance', 'STATUS_MISMATCH'],
    ['reset', 'restoredBalance', 'BALANCE_MISMATCH'],
    ['lost-usage', 'restoredBalance', 'USAGE_MISMATCH'],
    ['swapped-order', 'restoredBalance', 'ORDER_NOT_CONTINUOUS'],
  ]) {
    const job = await run(continuityProfile(t, defect));
    assert.equal(job.state, 'VERIFIED', defect);
    const {status, report} = job.result.observation;
    assert.equal(status, 'FAILED', defect);
    const index = report.steps.findIndex(item => item.id === step);
    assert.ok(report.steps[index].issues.some(item => item.rule === issue), defect);
    assert.ok(report.steps.slice(index + 1).every(item => !item.executed && item.reason === 'PRIOR_STEP_FAILED'));
  }
  assert.equal((await run(continuityProfile(t, undefined, 'lost-usage'))).state, 'BLOCKED');
});

test('continuity registration binds credit units and requires denial on the protected balance endpoint', t => {
  const profile = continuityProfile(t);
  assert.notEqual(profile.definitionSha256, continuityProfile(t, undefined, undefined,
    {prepaid: {grantedUnits: 100, usageUnits: 26}}).definitionSha256);
  for (const prepaid of [null, {}, {grantedUnits: 2, usageUnits: 3}, {grantedUnits: 2, usageUnits: 0},
    {grantedUnits: Number.MAX_SAFE_INTEGER + 1, usageUnits: 1}, {grantedUnits: 2, usageUnits: 1.2}]) {
    assert.throws(() => continuityProfile(t, undefined, undefined, {prepaid}), /Invalid commercial/);
  }
  for (const id of ['signedOutBalance', 'revokedBalance', 'restoredBalance', 'reauthenticate']) {
    const changed = continuitySteps.map(item => item.id === id ? {...item, route: '/other'} : item);
    assert.throws(() => continuityProfile(t, undefined, undefined, {steps: changed}), /Invalid commercial/);
  }
  assert.throws(() => continuityProfile(t, undefined, undefined, {steps}), /Invalid commercial/);
});

test('commercial continuity replay refuses rehashed usage evidence and a mismatched revision', async t => {
  const prepaid = {grantedUnits: 100, usageUnits: 25};
  const profile = continuityProfile(t, undefined, undefined, {prepaid});
  prepaid.usageUnits = 75;
  const context = {...scope, runId: 'offline-usage', definitionSha256: profile.definitionSha256};
  const observation = await profile.execute(context);
  assert.equal(observation.status, 'PASSED');
  assert.equal(observation.report.prepaid.usageUnits, 25);
  assert.equal(await profile.verify(observation, context), true);
  assert.equal(await profile.verify(observation, {...context, revisionSha256: 'c'.repeat(64)}), false);
  const {runId, report} = observation;
  report.steps.find(item => item.id === 'restoredBalance').usedUnits = 0;
  const evidenceId = createHash('sha256').update(JSON.stringify({runId, report})).digest('hex');
  assert.equal(await profile.verify({...observation, evidenceId}, context), false);
});


function renewalProfile(t, defect, reviewDefect = defect, options = {}) {
  return createCommercialSandboxJourney({
    ...scope, priceMinor: 2500, refundMinor: 500, steps: renewalSteps,
    prepaid: {grantedUnits: 100, usageUnits: 100}, renewal: {resumeUsageUnits: 25},
    openFixture: () => listen(t, defect, undefined, true, true),
    openReviewer: () => listen(t, reviewDefect, undefined, true, true),
    checkCapacity: () => true, ...options,
  });
}

test('subscription cycle fixture pauses at exhaustion, rejects unpaid renewal, renews once and resumes the same project', async t => {
  const profile = renewalProfile(t);
  const job = await run(profile);
  assert.equal(job.state, 'VERIFIED');
  const {status, report} = job.result.observation;
  assert.equal(status, 'PASSED');
  assert.equal(report.paymentMode, 'SANDBOX_NOT_LIVE');
  assert.deepEqual(report.steps.map(item => item.id), renewalSteps.map(item => item.id));
  const step = id => report.steps.find(item => item.id === id);
  assert.deepEqual(['exhaustedUsage', 'failedRenewal', 'paidRenewal', 'duplicateRenewal', 'resumeProject', 'useRenewedCredits'].map(id =>
    [step(id).status, step(id).balanceUnits, step(id).usedUnits]), [[429,0,100],[402,0,100],[200,100,0],[200,100,0],[200,100,0],[200,75,25]]);
  assert.equal(step('duplicateRenewal').renewalIdempotent, true);
  assert.equal(step('resumeProject').projectContinuity, 'MATCHED');
  assert.equal(step('resumeProject').checkpointContinuity, 'MATCHED');
  assert.doesNotMatch(JSON.stringify(report), /project_|checkpoint_|invoice_|session_|acct_|sbx_|renewalRequestRef/);
});

test('subscription cycle refuses overspend, failed-payment credits, duplicate renewal credits, and changed project or checkpoint', async t => {
  for (const [defect, step, issue] of [
    ['overrun', 'exhaustedUsage', 'STATUS_MISMATCH'],
    ['failed-credit', 'failedRenewal', 'BALANCE_MISMATCH'],
    ['duplicate-credit', 'duplicateRenewal', 'BALANCE_MISMATCH'],
    ['changed-invoice', 'duplicateRenewal', 'RENEWAL_NOT_CONTINUOUS'],
    ['new-project', 'resumeProject', 'PROJECT_NOT_CONTINUOUS'],
    ['lost-checkpoint', 'resumeProject', 'CHECKPOINT_NOT_CONTINUOUS'],
  ]) {
    const job = await run(renewalProfile(t, defect));
    assert.equal(job.state, 'VERIFIED', defect);
    assert.equal(job.result.observation.status, 'FAILED', defect);
    const steps = job.result.observation.report.steps;
    const index = steps.findIndex(item => item.id === step);
    assert.ok(steps[index].issues.some(item => item.rule === issue), defect);
    assert.ok(steps.slice(index + 1).every(item => !item.executed), defect);
  }
  assert.equal((await run(renewalProfile(t, undefined, 'duplicate-credit'))).state, 'BLOCKED');
});

test('subscription cycle requires full exhaustion and binds route, renewal allowance and resumed work to the fixture definition', t => {
  const base = renewalProfile(t);
  assert.notEqual(base.definitionSha256, renewalProfile(t, undefined, undefined, {renewal: {resumeUsageUnits: 26}}).definitionSha256);
  for (const renewal of [null, {}, {resumeUsageUnits: 0}, {resumeUsageUnits: 101}]) {
    assert.throws(() => renewalProfile(t, undefined, undefined, {renewal}), /Invalid commercial/);
  }
  assert.throws(() => renewalProfile(t, undefined, undefined, {prepaid: {grantedUnits: 100, usageUnits: 25}}), /Invalid commercial/);
  assert.throws(() => renewalProfile(t, undefined, undefined, {steps: renewalSteps.map(item => item.id === 'duplicateRenewal' ? {...item, route: '/other'} : item)}), /Invalid commercial/);
});
