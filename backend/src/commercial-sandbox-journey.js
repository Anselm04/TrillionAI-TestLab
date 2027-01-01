import {createHash} from 'node:crypto';
import {Agent, request} from 'node:http';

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
const PREPAID_ORDER = Object.freeze([
  ...STEP_ORDER.slice(0, 7), 'balance', 'useCredits', 'signOut', 'signedOutBalance',
  'reauthenticate', 'revokedBalance', 'restoredBalance', ...STEP_ORDER.slice(7)
]);
const EXPECTED = Object.freeze({
  balance: {method: 'GET', status: 200, state: 'BALANCE_RECORDED', order: 'continue'},
  useCredits: {method: 'POST', status: 200, state: 'USAGE_SETTLED', order: 'continue'},
  signOut: {method: 'POST', status: 200, state: 'SIGNED_OUT'},
  signedOutBalance: {method: 'GET', status: 401, state: 'SESSION_DENIED', sameRoute: 'balance'},
  reauthenticate: {method: 'POST', status: 200, state: 'SIGNED_IN', sameRoute: 'signIn'},
  revokedBalance: {method: 'GET', status: 401, state: 'SESSION_DENIED', sameRoute: 'balance'},
  restoredBalance: {method: 'GET', status: 200, state: 'BALANCE_RECORDED', order: 'continue', sameRoute: 'balance'},
  register: {method: 'POST', status: 201, state: 'ACCOUNT_CREATED'},
  verify: {method: 'POST', status: 200, state: 'ACCOUNT_VERIFIED'},
  signIn: {method: 'POST', status: 200, state: 'SIGNED_IN'},
  plans: {method: 'GET', status: 200, state: 'PLANS_LISTED', amount: 'price'},
  subscribe: {method: 'POST', status: 201, state: 'SUBSCRIPTION_ACTIVE', amount: 'price', order: 'start', paymentInstrument: 'SANDBOX'},
  invoice: {method: 'GET', status: 200, state: 'INVOICE_ISSUED', amount: 'price', order: 'continue'},
  deliver: {method: 'GET', status: 200, state: 'PRODUCT_DELIVERED', entitlement: 'GRANTED', order: 'continue'},
  refund: {method: 'POST', status: 200, state: 'REFUND_SETTLED', amount: 'refund', order: 'continue'},
  cancel: {method: 'POST', status: 200, state: 'SUBSCRIPTION_CANCELLED', entitlement: 'REVOKED', order: 'continue'}
});

function localOrigin(value) {
  const url = new URL(value);
  if (url.protocol !== 'http:' || url.hostname !== '127.0.0.1' || !url.port || url.origin !== value) {
    throw Error('Private loopback HTTP fixture required');
  }
  return url.origin;
}

function registerSteps(steps, prepaid) {
  const order = prepaid ? PREPAID_ORDER : STEP_ORDER;
  if (!Array.isArray(steps) || steps.length !== order.length) throw Error('Invalid commercial sandbox journey');
  return order.map((stepId, index) => {
    const step = steps[index];
    const expected = EXPECTED[stepId];
    if (step?.id !== stepId || step.method !== expected.method || !valid(step.route, path) || step.route.length > 256 ||
        (expected.sameRoute && step.route !== steps[order.indexOf(expected.sameRoute)].route)) {
      throw Error('Invalid commercial sandbox journey');
    }
    return {id: stepId, method: step.method, route: step.route};
  });
}

function sensitive(document) {
  const pending = [document];
  while (pending.length) {
    const value = pending.pop();
    if (typeof value === 'string' && cardNumber.test(value.trim())) return true;
    if (value === null || typeof value !== 'object') continue;
    for (const [key, entry] of Object.entries(value)) {
      if (sensitiveKey.test(key)) return true;
      pending.push(entry);
    }
  }
  return false;
}

async function readJson(response) {
  const chunks = [];
  let bytes = 0;
  for await (const chunk of response) {
    bytes += chunk.length;
    if (bytes > 16384) return {rule: 'RESPONSE_LIMIT_EXCEEDED'};
    chunks.push(chunk);
  }
  const mime = (response.headers['content-type'] ?? '').split(';', 1)[0].trim().toLowerCase();
  if (mime !== 'application/json') return {rule: 'JSON_MEDIA_TYPE_MISSING'};
  try {
    const document = JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(Buffer.concat(chunks)));
    if (document === null || typeof document !== 'object' || Array.isArray(document)) {
      return {rule: 'JSON_OBJECT_REQUIRED'};
    }
    if (sensitive(document)) return {rule: 'LIVE_PAYMENT_REFUSED'};
    return {document};
  } catch {
    return {rule: 'INVALID_JSON'};
  }
}

function stepFinding(step, status, body, priceMinor, refundMinor, orderRef) {
  const expected = EXPECTED[step.id];
  const issues = [];
  if (body.rule) issues.push({rule: body.rule});
  const document = body.document ?? {};
  if (status !== expected.status) {
    issues.push({rule: 'STATUS_MISMATCH', expected: expected.status, observed: status});
  }
  if (document.state !== expected.state) issues.push({rule: 'STATE_MISMATCH', expected: expected.state});
  const amountMinor = document.amountMinor;
  const expectedAmount = expected.amount === 'price' ? priceMinor : expected.amount === 'refund' ? refundMinor : undefined;
  if (expectedAmount !== undefined && amountMinor !== expectedAmount) issues.push({rule: 'AMOUNT_MISMATCH'});
  if (expected.entitlement && document.entitlement !== expected.entitlement) issues.push({rule: 'ENTITLEMENT_MISMATCH'});
  if (document.paymentInstrument !== undefined && document.paymentInstrument !== 'SANDBOX') {
    issues.push({rule: 'LIVE_PAYMENT_REFUSED'});
  } else if (expected.paymentInstrument && document.paymentInstrument !== expected.paymentInstrument) {
    issues.push({rule: 'SANDBOX_PAYMENT_NOT_CONFIRMED'});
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
      id: step.id, executed: true, status,
      state: document.state === expected.state ? expected.state : null,
      amountMinor: expectedAmount !== undefined && amountMinor === expectedAmount ? expectedAmount : null,
      entitlement: expected.entitlement !== undefined && document.entitlement === expected.entitlement
        ? expected.entitlement : null,
      paymentInstrument: expected.paymentInstrument && document.paymentInstrument === expected.paymentInstrument
        ? expected.paymentInstrument : null,
      issues
    },
    orderRef: nextOrder
  };
}

// Only operator-enrolled units enter the evidence. Session, account and
// order references are compared within a role and never leave its walk.
function checkContinuity(finding, document, session, prepaid) {
  const {id: step, issues} = finding;
  if (step === 'register') {
    if (!valid(document.accountRef, id)) issues.push({rule: 'ACCOUNT_NOT_CONTINUOUS'});
    else session.account = document.accountRef;
  }
  if (step === 'signIn' || step === 'reauthenticate') {
    if (document.accountRef !== session.account) issues.push({rule: 'ACCOUNT_NOT_CONTINUOUS'});
    if (!valid(document.sessionRef, id) || document.sessionRef === session.revoked) {
      issues.push({rule: 'SESSION_NOT_ROTATED'});
    } else session.active = document.sessionRef;
  }
  if (step === 'signOut') {
    session.revoked = session.active;
    session.active = null;
  }
  if (step === 'signedOutBalance' || step === 'revokedBalance') {
    if (Object.keys(document).some(key => key !== 'state')) issues.push({rule: 'DENIED_RESPONSE_EXPOSED_DATA'});
  }
  if (step === 'balance' || step === 'useCredits' || step === 'restoredBalance') {
    if (document.accountRef !== session.account) issues.push({rule: 'ACCOUNT_NOT_CONTINUOUS'});
    const used = step === 'balance' ? 0 : prepaid.usageUnits;
    const balance = prepaid.grantedUnits - used;
    if (document.balanceUnits !== balance) issues.push({rule: 'BALANCE_MISMATCH'});
    if (document.usedUnits !== used) issues.push({rule: 'USAGE_MISMATCH'});
    finding.balanceUnits = document.balanceUnits === balance ? balance : null;
    finding.usedUnits = document.usedUnits === used ? used : null;
  }
}

async function walk(origin, steps, token, priceMinor, refundMinor, signal, checkCapacity, agent, prepaid) {
  const session = {};
  const findings = [];
  let orderRef;
  let blocked = false;
  for (const step of steps) {
    if (blocked) {
      findings.push({id: step.id, executed: false, issues: [], reason: 'PRIOR_STEP_FAILED'});
      continue;
    }
    signal.throwIfAborted();
    if (await checkCapacity() !== true) throw Error('Commercial sandbox capacity unavailable');
    signal.throwIfAborted();
    const url = new URL(step.route, origin);
    const payload = {schemaVersion: 1, journeyToken: token, paymentInstrument: 'SANDBOX'};
    if (step.id === 'useCredits') payload.units = prepaid.usageUnits;
    const sessionRef = step.id === 'signedOutBalance' || step.id === 'revokedBalance'
      ? session.revoked : session.active;
    if (step.method === 'GET') url.searchParams.set('journeyToken', token);
    const response = await new Promise((resolve, reject) => {
      const req = request(url, {
        method: step.method, agent, signal,
        headers: {accept: 'application/json', ...(sessionRef ? {'x-sandbox-session': sessionRef} : {}),
          ...(step.method === 'POST' ? {'content-type': 'application/json'} : {})},
      }, resolve);
      req.once('error', reject);
      req.once('upgrade', (_response, socket) => {
        socket.destroy();
        reject(Error('Commercial sandbox fixture protocol upgrade refused'));
      });
      req.end(step.method === 'POST' ? JSON.stringify(payload) : undefined);
    });
    const status = response.statusCode;
    if (status >= 300 && status < 400) {
      response.destroy();
      findings.push({id: step.id, executed: true, status, state: null, amountMinor: null,
        entitlement: null, paymentInstrument: null, issues: [{rule: 'REDIRECT_REFUSED'}]});
      blocked = true;
      continue;
    }
    const body = await readJson(response);
    const result = stepFinding(step, status, body, priceMinor, refundMinor, orderRef);
    if (prepaid && body.document) checkContinuity(result.finding, body.document, session, prepaid);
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
  openFixture, openReviewer, checkCapacity, prepaid
} = {}) {
  if (![profileId, environmentId].every(value => valid(value, id)) ||
      ![revisionSha256, fixtureSha256].every(value => valid(value, sha)) ||
      !Number.isSafeInteger(priceMinor) || priceMinor < 0 || priceMinor > 100_000_000 ||
      !Number.isSafeInteger(refundMinor) || refundMinor < 0 || refundMinor > priceMinor ||
      [openFixture, openReviewer, checkCapacity].some(callback => typeof callback !== 'function') ||
      openFixture === openReviewer) throw Error('Invalid commercial sandbox journey');
  let credits;
  if (prepaid !== undefined) {
    const {grantedUnits, usageUnits} = prepaid ?? {};
    if (!Number.isSafeInteger(grantedUnits) || !Number.isSafeInteger(usageUnits) ||
        usageUnits < 1 || usageUnits > grantedUnits) throw Error('Invalid commercial sandbox journey');
    credits = Object.freeze({grantedUnits, usageUnits});
  }
  const config = registerSteps(steps, credits);
  const definitionSha256 = hash({version: credits ? 2 : 1, profileId, environmentId, revisionSha256, fixtureSha256,
    priceMinor, refundMinor, steps: config, ...(credits ? {prepaid: credits} : {})});
  const bound = context => context?.profileId === profileId && valid(context.runId, id) &&
    context.revisionSha256 === revisionSha256 && context.definitionSha256 === definitionSha256;

  async function collect(context, halt, role, open) {
    const limit = AbortSignal.timeout(10000);
    const signal = halt ? AbortSignal.any([limit, halt]) : limit;
    signal.throwIfAborted();
    if (await checkCapacity() !== true) throw Error('Commercial sandbox capacity unavailable');
    signal.throwIfAborted();
    // Each trusted opener provisions separate backing state for its role.
    const fixture = await open({profileId, runId: context.runId, role, revisionSha256, definitionSha256,
      environmentId, fixtureSha256}, signal);
    // A dedicated direct agent keeps ambient proxy configuration out of fixture traffic.
    const agent = new Agent();
    try {
      if (fixture?.revisionSha256 !== revisionSha256 || fixture.fixtureSha256 !== fixtureSha256 ||
          fixture.environmentId !== environmentId || typeof fixture.close !== 'function') {
        throw Error('Commercial sandbox fixture binding mismatch');
      }
      const journeyToken = hash([credits ? 'commercial-sandbox-journey-v2' : 'commercial-sandbox-journey-v1',
        definitionSha256, context.runId, role]);
      const steps = await walk(localOrigin(fixture.origin), config, journeyToken, priceMinor, refundMinor,
        signal, checkCapacity, agent, credits);
      signal.throwIfAborted();
      return {environmentId, fixtureSha256, paymentMode: 'SANDBOX_NOT_LIVE', priceMinor, refundMinor, steps,
        ...(credits ? {prepaid: credits} : {})};
    } finally {
      agent.destroy();
      if (typeof fixture?.close === 'function') await fixture.close();
    }
  }

  const status = report => report.steps.some(step => step.executed !== true || step.issues.length) ? 'FAILED' : 'PASSED';

  return Object.freeze({
    id: profileId, definitionSha256,
    async execute(context, signal) {
      if (!bound(context)) throw Error('Unregistered commercial sandbox journey');
      const report = await collect(context, signal, 'collector', openFixture);
      return {runId: context.runId, profileId, revisionSha256, definitionSha256,
        testId: profileId, environmentId, status: status(report), report,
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
        const review = await collect(context, signal, 'reviewer', openReviewer);
        return status(review) === observation.status && hash(review) === hash(observation.report);
      } catch {
        return false;
      }
    }
  });
}
