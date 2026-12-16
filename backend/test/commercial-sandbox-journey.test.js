import assert from 'node:assert/strict';
import {mkdtemp, rm} from 'node:fs/promises';
import {createServer} from 'node:http';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {createAppForgeQualificationPlan} from '../src/appforge-qualification.js';
import {createCommercialSandboxJourney, projectCommercialJourneyRequirements,
  verifyCommercialJourneyProjection} from '../src/commercial-sandbox-journey.js';
import {DurableExecution} from '../src/durable-execution.js';
import {evaluateTraceability} from '../src/requirement-traceability.js';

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

function listen(t, defect) {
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
    if (route.endsWith('/register')) return reply(201, {state: 'ACCOUNT_CREATED'});
    if (route.endsWith('/verify')) return reply(200, {state: 'ACCOUNT_VERIFIED'});
    if (route.endsWith('/session')) return reply(200, {state: 'SIGNED_IN'});
    if (route.endsWith('/plans')) return reply(200, {state: 'PLANS_LISTED', amountMinor: 2500});
    if (route.endsWith('/subscription')) {
      if (defect === 'unpaid') return reply(402, {state: 'PAYMENT_DECLINED', amountMinor: 2500});
      if (defect === 'card') return reply(201, {state: 'SUBSCRIPTION_ACTIVE', amountMinor: 2500, orderRef: customer.orderRef, cardNumber: '4242424242424242'});
      return reply(201, {state: 'SUBSCRIPTION_ACTIVE', amountMinor: 2500, orderRef: customer.orderRef, paymentInstrument: 'SANDBOX'});
    }
    if (route.endsWith('/invoice')) {
      return reply(200, {state: 'INVOICE_ISSUED', amountMinor: defect === 'invoice' ? 2600 : 2500, orderRef: customer.orderRef});
    }
    if (route.endsWith('/entitlement')) {
      return reply(200, {state: 'PRODUCT_DELIVERED', entitlement: 'GRANTED', orderRef: customer.orderRef});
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

function profileFor(t, defect, reviewDefect = defect) {
  return createCommercialSandboxJourney({
    ...scope, priceMinor: 2500, refundMinor: 500, steps,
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
  const record = await run(profileFor(t));
  assert.equal(record.state, 'VERIFIED');
  const observation = record.result.observation;
  assert.equal(observation.status, 'PASSED');
  assert.equal(observation.report.paymentMode, 'SANDBOX_NOT_LIVE');
  assert.deepEqual(observation.report.steps.map(step => step.id), steps.map(step => step.id));
  assert.equal(observation.report.steps.every(step => step.executed && step.issues.length === 0), true);
  assert.doesNotMatch(JSON.stringify(observation), /4242424242424242|sbx_/);
  const projection = projectCommercialJourneyRequirements(observation);
  assert.deepEqual(projection.tests.map(item => item.requirementIds[0]),
    ['AF-001', 'AF-002', 'AF-003', 'AF-004', 'AF-005', 'AF-006', 'AF-018']);
  const plan = createAppForgeQualificationPlan({revisionSha256: scope.revisionSha256, tests: projection.tests});
  const assessment = await evaluateTraceability({plan, observations: projection.observations,
    verifyObservation: async projected => verifyCommercialJourneyProjection(observation, projected)});
  assert.equal(assessment.counts.PASSED, 7);
  assert.equal(assessment.counts.NOT_TESTED, 12);
  assert.equal(assessment.productionReady, false);
  assert.equal(assessment.deploymentAuthorized, false);
});

test('refund, invoice, entitlement and unpaid defects stay failed and do not verify a disagreeing replay', async t => {
  const refund = await run(profileFor(t, 'refund'));
  assert.equal(refund.state, 'VERIFIED');
  assert.equal(refund.result.observation.status, 'FAILED');
  assert.deepEqual(refund.result.observation.report.steps.find(step => step.id === 'refund').issues, [{rule: 'AMOUNT_MISMATCH'}]);
  assert.equal(refund.result.observation.report.steps.find(step => step.id === 'cancel').executed, false);

  const invoice = await run(profileFor(t, 'invoice'));
  assert.equal(invoice.result.observation.report.steps.find(step => step.id === 'invoice').issues[0].rule, 'AMOUNT_MISMATCH');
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
