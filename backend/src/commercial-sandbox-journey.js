import {createHash} from 'node:crypto';

const id = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const sha = /^[0-9a-f]{64}$/;
const path = /^\/(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]*$/;
const valid = (value, pattern) => typeof value === 'string' && pattern.test(value);
const hash = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const sensitiveKey = /^(card|cardnumber|pan|cvc|cvv|password|secret)$/i;
const cardNumber = /^(?:\d[ -]?){13,19}$/;

// Fixture-only commercial steps. These names are the journey contract, not a
// claim that a named product already implements them.
const STEP_ORDER = Object.freeze([
  'register', 'verify', 'signIn', 'plans', 'subscribe', 'invoice', 'deliver', 'refund', 'cancel'
]);
const EXPECTED = Object.freeze({
  register: {method: 'POST', status: 201, state: 'ACCOUNT_CREATED'},
  verify: {method: 'POST', status: 200, state: 'ACCOUNT_VERIFIED'},
  signIn: {method: 'POST', status: 200, state: 'SIGNED_IN'},
  plans: {method: 'GET', status: 200, state: 'PLANS_LISTED', amount: 'price'},
  subscribe: {method: 'POST', status: 201, state: 'SUBSCRIPTION_ACTIVE', amount: 'price', order: 'start'},
  invoice: {method: 'GET', status: 200, state: 'INVOICE_ISSUED', amount: 'price', order: 'continue'},
  deliver: {method: 'GET', status: 200, state: 'PRODUCT_DELIVERED', entitlement: 'GRANTED', order: 'continue'},
  refund: {method: 'POST', status: 200, state: 'REFUND_SETTLED', amount: 'refund', order: 'continue'},
  cancel: {method: 'POST', status: 200, state: 'SUBSCRIPTION_CANCELLED', entitlement: 'REVOKED', order: 'continue'}
});
const REQUIREMENT_BY_STEP = Object.freeze({
  register: 'AF-001',
  verify: 'AF-002',
  signIn: 'AF-003',
  plans: 'AF-004',
  subscribe: 'AF-005',
  deliver: 'AF-006',
  cancel: 'AF-018'
});

function localOrigin(value) {
  const url = new URL(value);
  if (url.protocol !== 'http:' || url.hostname !== '127.0.0.1' || !url.port || url.origin !== value) {
    throw Error('Private loopback HTTP fixture required');
  }
  return url.origin;
}

function registerSteps(steps) {
  if (!Array.isArray(steps) || steps.length !== STEP_ORDER.length) throw Error('Invalid commercial sandbox journey');
  return STEP_ORDER.map((stepId, index) => {
    const step = steps[index];
    const expected = EXPECTED[stepId];
    if (step?.id !== stepId || step.method !== expected.method || !valid(step.route, path) || step.route.length > 256) {
      throw Error('Invalid commercial sandbox journey');
    }
    return {id: stepId, method: step.method, route: step.route};
  });
}

function sensitive(value, depth = 0) {
  if (depth > 6 || value === null || typeof value !== 'object') {
    return typeof value === 'string' && cardNumber.test(value.trim());
  }
  return Object.entries(value).some(([key, entry]) => sensitiveKey.test(key) || sensitive(entry, depth + 1));
}

async function readJson(response) {
  const chunks = [];
  let bytes = 0;
  if (response.body) {
    const reader = response.body.getReader();
    try {
      for (;;) {
        const {done, value} = await reader.read();
        if (done) break;
        bytes += value.byteLength;
        if (bytes > 16384) throw Error('Commercial sandbox response exceeds its evidence budget');
        chunks.push(value);
      }
    } finally {
      await reader.cancel().catch(() => {});
      reader.releaseLock();
    }
  }
  const mime = (response.headers.get('content-type') ?? '').split(';', 1)[0].trim().toLowerCase();
  if (mime !== 'application/json') return {bytes, document: undefined, rule: 'JSON_MEDIA_TYPE_MISSING'};
  try {
    const document = JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(Buffer.concat(chunks)));
    if (document === null || typeof document !== 'object' || Array.isArray(document)) {
      return {bytes, document: undefined, rule: 'JSON_OBJECT_REQUIRED'};
    }
    if (sensitive(document)) return {bytes, document: undefined, rule: 'LIVE_PAYMENT_REFUSED'};
    return {bytes, document};
  } catch {
    return {bytes, document: undefined, rule: 'INVALID_JSON'};
  }
}

function stepFinding(step, response, body, priceMinor, refundMinor, orderRef) {
  const expected = EXPECTED[step.id];
  const issues = [];
  if (body.rule) issues.push({rule: body.rule});
  const document = body.document ?? {};
  if (response.status !== expected.status) {
    issues.push({rule: 'STATUS_MISMATCH', expected: expected.status, observed: response.status});
  }
  if (document.state !== expected.state) issues.push({rule: 'STATE_MISMATCH', expected: expected.state});
  const amountMinor = document.amountMinor;
  const expectedAmount = expected.amount === 'price' ? priceMinor : expected.amount === 'refund' ? refundMinor : undefined;
  if (expectedAmount !== undefined && amountMinor !== expectedAmount) issues.push({rule: 'AMOUNT_MISMATCH'});
  if (expected.entitlement && document.entitlement !== expected.entitlement) issues.push({rule: 'ENTITLEMENT_MISMATCH'});
  if (document.paymentInstrument !== undefined && document.paymentInstrument !== 'SANDBOX') {
    issues.push({rule: 'LIVE_PAYMENT_REFUSED'});
  }
  let nextOrder = orderRef;
  if (expected.order) {
    const ref = document.orderRef;
    if (typeof ref !== 'string' || !id.test(ref)) issues.push({rule: 'ORDER_NOT_CONTINUOUS'});
    else if (expected.order === 'start') nextOrder = ref;
    else if (ref !== orderRef) issues.push({rule: 'ORDER_NOT_CONTINUOUS'});
  }
  return {
    finding: {
      id: step.id, executed: true, status: response.status, state: document.state ?? null,
      amountMinor: Number.isSafeInteger(amountMinor) ? amountMinor : null,
      entitlement: document.entitlement ?? null,
      orderRefSha256: typeof document.orderRef === 'string' ? hash(document.orderRef) : null,
      requirementId: REQUIREMENT_BY_STEP[step.id] ?? null, issues
    },
    orderRef: nextOrder
  };
}

async function walk(origin, steps, token, priceMinor, refundMinor, signal) {
  const findings = [];
  let orderRef;
  let blocked = false;
  for (const step of steps) {
    if (blocked) {
      findings.push({id: step.id, executed: false, requirementId: REQUIREMENT_BY_STEP[step.id] ?? null,
        issues: [], reason: 'PRIOR_STEP_FAILED'});
      continue;
    }
    signal.throwIfAborted();
    const url = new URL(step.route, origin);
    const payload = {schemaVersion: 1, journeyToken: token, paymentInstrument: 'SANDBOX'};
    if (step.method === 'GET') url.searchParams.set('journeyToken', token);
    const response = await fetch(url, {
      method: step.method, redirect: 'manual', signal,
      headers: {accept: 'application/json', ...(step.method === 'POST' ? {'content-type': 'application/json'} : {})},
      body: step.method === 'POST' ? JSON.stringify(payload) : undefined
    });
    if (response.status >= 300 && response.status < 400) {
      findings.push({id: step.id, executed: true, status: response.status, state: null, amountMinor: null,
        entitlement: null, orderRefSha256: null, requirementId: REQUIREMENT_BY_STEP[step.id] ?? null,
        issues: [{rule: 'REDIRECT_REFUSED'}]});
      blocked = true;
      continue;
    }
    const body = await readJson(response);
    const result = stepFinding(step, response, body, priceMinor, refundMinor, orderRef);
    findings.push(result.finding);
    orderRef = result.orderRef;
    blocked = result.finding.issues.length > 0;
  }
  return findings;
}

// Operator-registered loopback fixture only. No live card, provider account,
// or customer product is contacted by this profile.
export function createCommercialSandboxJourney({
  profileId, environmentId, revisionSha256, fixtureSha256, priceMinor, refundMinor, steps,
  openFixture, openReviewer, checkCapacity
} = {}) {
  if (![profileId, environmentId].every(value => valid(value, id)) ||
      ![revisionSha256, fixtureSha256].every(value => valid(value, sha)) ||
      !Number.isSafeInteger(priceMinor) || priceMinor < 0 || priceMinor > 100_000_000 ||
      !Number.isSafeInteger(refundMinor) || refundMinor < 0 || refundMinor > priceMinor ||
      [openFixture, openReviewer, checkCapacity].some(callback => typeof callback !== 'function') ||
      openFixture === openReviewer) throw Error('Invalid commercial sandbox journey');
  const config = registerSteps(steps);
  const definitionSha256 = hash({version: 1, profileId, environmentId, revisionSha256, fixtureSha256,
    priceMinor, refundMinor, steps: config});
  const bound = context => context?.profileId === profileId && valid(context.runId, id) &&
    context.revisionSha256 === revisionSha256 && context.definitionSha256 === definitionSha256;

  async function collect(context, halt, open) {
    const limit = AbortSignal.timeout(10000);
    const signal = halt ? AbortSignal.any([limit, halt]) : limit;
    signal.throwIfAborted();
    if (await checkCapacity() !== true) throw Error('Commercial sandbox capacity unavailable');
    signal.throwIfAborted();
    const fixture = await open({...context, environmentId, fixtureSha256}, signal);
    try {
      if (fixture?.revisionSha256 !== revisionSha256 || fixture.fixtureSha256 !== fixtureSha256 ||
          fixture.environmentId !== environmentId || typeof fixture.close !== 'function') {
        throw Error('Commercial sandbox fixture binding mismatch');
      }
      const steps = await walk(localOrigin(fixture.origin), config, hash(context.runId), priceMinor, refundMinor, signal);
      signal.throwIfAborted();
      return {environmentId, fixtureSha256, paymentMode: 'SANDBOX_NOT_LIVE', priceMinor, refundMinor, steps};
    } finally {
      await fixture?.close?.();
    }
  }

  const status = report => report.steps.some(step => step.executed !== true || step.issues.length) ? 'FAILED' : 'PASSED';
  const comparable = report => report.steps.map(step => ({id: step.id, executed: step.executed, status: step.status ?? null,
    state: step.state ?? null, amountMinor: step.amountMinor ?? null, entitlement: step.entitlement ?? null,
    reason: step.reason ?? null, issues: step.issues}));

  return Object.freeze({
    id: profileId, definitionSha256,
    async execute(context, signal) {
      if (!bound(context)) throw Error('Unregistered commercial sandbox journey');
      const report = await collect(context, signal, openFixture);
      return {...context, testId: profileId, environmentId, status: status(report), report,
        evidenceId: hash({runId: context.runId, report})};
    },
    async verify(observation, context, signal) {
      try {
        if (!bound(context) || !bound(observation) || observation.runId !== context.runId ||
            observation.testId !== profileId || observation.environmentId !== environmentId ||
            observation.report?.paymentMode !== 'SANDBOX_NOT_LIVE' ||
            observation.report.priceMinor !== priceMinor || observation.report.refundMinor !== refundMinor ||
            observation.evidenceId !== hash({runId: context.runId, report: observation.report}) ||
            observation.status !== status(observation.report)) return false;
        const review = await collect(context, signal, openReviewer);
        return status(review) === observation.status && hash(comparable(review)) === hash(comparable(observation.report));
      } catch {
        return false;
      }
    }
  });
}

// Projects one reviewed sandbox journey onto the AppForge ids it actually
// exercised. Unreached steps and every other AF id stay unmapped.
export function projectCommercialJourneyRequirements(observation) {
  const report = observation?.report;
  if (!observation || !['PASSED', 'FAILED'].includes(observation.status) || report?.paymentMode !== 'SANDBOX_NOT_LIVE' ||
      !Array.isArray(report.steps) || !valid(observation.definitionSha256, sha) ||
      !valid(observation.environmentId, id) || !valid(observation.evidenceId, sha) ||
      !valid(observation.revisionSha256, sha)) throw Error('Invalid commercial journey projection');
  const tests = [];
  const observations = [];
  for (const step of report.steps) {
    const requirementId = REQUIREMENT_BY_STEP[step.id];
    if (!requirementId || step.executed !== true) continue;
    const testId = `commercial-${step.id}`;
    const status = step.issues.length ? 'FAILED' : 'PASSED';
    tests.push({id: testId, definitionSha256: observation.definitionSha256, environmentId: observation.environmentId,
      requirementIds: [requirementId]});
    observations.push({testId, evidenceId: `${observation.evidenceId}:${step.id}`, revisionSha256: observation.revisionSha256,
      definitionSha256: observation.definitionSha256, environmentId: observation.environmentId, status});
  }
  return {tests, observations, productionReady: false, deploymentAuthorized: false, livePayment: false};
}

export function verifyCommercialJourneyProjection(observation, projected) {
  try {
    const expected = projectCommercialJourneyRequirements(observation);
    return expected.observations.some(item => item.testId === projected?.testId && item.evidenceId === projected.evidenceId &&
      item.status === projected.status && item.revisionSha256 === projected.revisionSha256 &&
      item.definitionSha256 === projected.definitionSha256 && item.environmentId === projected.environmentId);
  } catch {
    return false;
  }
}
