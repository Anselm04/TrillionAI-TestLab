import {createHash} from 'node:crypto';
import {setTimeout as pause} from 'node:timers/promises';

const id = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const sha = /^[0-9a-f]{64}$/;
const path = /^\/(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]*$/;
const field = /^[A-Za-z][A-Za-z0-9_]{0,63}$/;
const jsonTypes = new Set(['array', 'boolean', 'null', 'number', 'object', 'string']);
const valid = (value, pattern) => typeof value === 'string' && pattern.test(value);
const hash = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');

function validFieldName(name) {
  if (typeof name !== 'string' || name.length > 519) return false;
  const segments = name.split('.');
  return segments.length <= 8 && segments.every(segment => field.test(segment));
}

function register(checks) {
  if (!Array.isArray(checks) || checks.length < 1 || checks.length > 30) throw Error('Invalid registered HTTP contracts');
  const unique = new Set();
  return [...checks].map(check => {
    if (!valid(check?.id, id) || unique.has(check.id) || !valid(check.route, path) ||
        check.route.length > 256 || !Number.isInteger(check.status) || check.status < 200 || check.status > 599 ||
        !Array.isArray(check.fields) || check.fields.length > 20 ||
        (check.fields.length > 0 && [204, 205, 304].includes(check.status))) {
      throw Error('Invalid registered HTTP contract');
    }
    const {credentialId} = check;
    if (credentialId !== undefined && !valid(credentialId, id)) {
      throw Error('Invalid HTTP fixture credential identity');
    }
    unique.add(check.id);
    const names = new Set();
    const fields = [...check.fields].map(expected => {
      if (!validFieldName(expected?.name) || !jsonTypes.has(expected.type) || names.has(expected.name)) {
        throw Error('Invalid registered JSON field');
      }
      names.add(expected.name);
      const {name, type} = expected;
      if (!Object.hasOwn(expected, 'equals')) return {name, type};
      return {name, type, equals: registerEquality(type, expected.equals)};
    });
    return {id: check.id, route: check.route, status: check.status, fields,
      ...(credentialId === undefined ? {} : {credentialId})};
  });
}

function typeOf(value) {
  if (value === null) return 'null';
  if (Array.isArray(value)) return 'array';
  return typeof value;
}

function validScalar(value) {
  return value === null || typeof value === 'boolean' || Number.isFinite(value) ||
    (typeof value === 'string' && Buffer.byteLength(value, 'utf8') <= 1024);
}

function registerEquality(type, value) {
  if (typeOf(value) === type) {
    if (validScalar(value)) return value;
    if (Array.isArray(value) && value.length <= 256) {
      const elements = Array.from({length: value.length}, (_, index) => value[index]);
      if (elements.every(validScalar)) return elements;
    }
  }
  throw Error('Invalid registered JSON field equality');
}

function matchesValue(value, expected) {
  if (!Array.isArray(expected)) return value === expected;
  return value.length === expected.length && expected.every((entry, index) => entry === value[index]);
}

function fieldValue(document, name) {
  let value = document;
  for (const segment of name.split('.')) {
    if (typeOf(value) !== 'object' || !Object.hasOwn(value, segment)) return undefined;
    value = value[segment];
  }
  return value;
}

async function inspect(origin, check, signal, fixture) {
  const headers = {accept: 'application/json'};
  if (check.credentialId !== undefined) {
    const bearer = await fixture.bearerFor?.(check.credentialId, signal);
    if (typeof bearer !== 'string' || bearer.length > 4096 || !/^[A-Za-z0-9._~+/-]+=*$/.test(bearer)) {
      throw Error('Registered HTTP fixture credential unavailable');
    }
    headers.authorization = `Bearer ${bearer}`;
  }
  signal.throwIfAborted();
  const response = await fetch(new URL(check.route, origin), {
    method: 'GET', redirect: 'manual', signal, headers
  });
  const digest = createHash('sha256');
  const chunks = [];
  let bytes = 0;
  if (response.body) {
    const reader = response.body.getReader();
    try {
      for (;;) {
        const {done, value} = await reader.read();
        if (done) break;
        bytes += value.byteLength;
        if (bytes > 65536) throw Error('HTTP contract response exceeds its evidence budget');
        digest.update(value);
        if (check.fields.length) chunks.push(value);
      }
    } finally {
      await reader.cancel().catch(() => {});
      reader.releaseLock();
    }
  }
  const issues = [];
  if (response.status !== check.status) issues.push({rule: 'STATUS_MISMATCH', expected: check.status, observed: response.status});
  if (check.fields.length) {
    const mime = (response.headers.get('content-type') ?? '').split(';', 1)[0].trim().toLowerCase();
    if (mime !== 'application/json') issues.push({rule: 'JSON_MEDIA_TYPE_MISSING'});
    let document;
    try {
      document = JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(Buffer.concat(chunks)));
    } catch {
      issues.push({rule: 'INVALID_JSON'});
    }
    if (document !== undefined) {
      if (typeOf(document) !== 'object') issues.push({rule: 'JSON_OBJECT_REQUIRED'});
      else for (const expected of check.fields) {
        const value = fieldValue(document, expected.name);
        const observed = value === undefined ? 'missing' : typeOf(value);
        if (observed !== expected.type) {
          issues.push({rule: 'FIELD_TYPE_MISMATCH', field: expected.name, expected: expected.type, observed});
        } else if (Object.hasOwn(expected, 'equals') && !matchesValue(value, expected.equals)) {
          issues.push({rule: 'FIELD_VALUE_MISMATCH', field: expected.name});
        }
      }
    }
  }
  return {checkId: check.id, status: response.status, bodySha256: digest.digest('hex'), bodyBytes: bytes, issues};
}

function localOrigin(value) {
  const url = new URL(value);
  if (url.protocol !== 'http:' || url.hostname !== '127.0.0.1' || !url.port || url.origin !== value) {
    throw Error('Private loopback HTTP fixture required');
  }
  return url.origin;
}

function findings(report) {
  return report.observations.map(({checkId, status, issues}) => ({checkId, status, issues}));
}

function registerPerformance(config, checks) {
  if (!config || typeof config !== 'object' || Array.isArray(config) || checks.length !== 1 ||
      Object.keys(config).sort().join(',') !== 'concurrency,intervalMs,maxP95Ms,rounds') {
    throw Error('Performance requires one registered HTTP route');
  }
  const {rounds, concurrency, intervalMs, maxP95Ms} = config;
  if (![rounds, concurrency, intervalMs, maxP95Ms].every(Number.isSafeInteger) ||
      rounds < 2 || rounds > 10 || concurrency < 1 || concurrency > 4 ||
      intervalMs < 25 || intervalMs > 500 || maxP95Ms < 1 || maxP95Ms > 5000) {
    throw Error('Invalid bounded HTTP performance registration');
  }
  return {rounds, concurrency, intervalMs, maxP95Ms};
}

function performanceFindings(check, sample, maxP95Ms) {
  const issues = [];
  if (sample.contractFailures > 0) issues.push({rule: 'SAMPLED_CONTRACT_FAILURE', count: sample.contractFailures});
  if (sample.p95Ms > maxP95Ms) issues.push({rule: 'P95_BUDGET_EXCEEDED', maxP95Ms});
  return [{checkId: check.id, status: null, issues}];
}

async function samplePerformance(origin, check, config, signal, fixture) {
  const durations = [];
  let contractFailures = 0;
  for (let round = 0; round < config.rounds; round++) {
    if (round > 0) await pause(config.intervalMs, undefined, {signal});
    const results = await Promise.allSettled(Array.from({length: config.concurrency}, async () => {
      const start = performance.now();
      const result = await inspect(origin, check, signal, fixture);
      return {milliseconds: performance.now() - start, failed: result.issues.length > 0};
    }));
    // Each in-flight read must finish or abort before closing the fixture.
    for (const result of results) {
      if (result.status === 'rejected') throw result.reason;
      durations.push(result.value.milliseconds);
      if (result.value.failed) contractFailures++;
    }
  }
  durations.sort((a, b) => a - b);
  return {samples: durations.length, contractFailures, p95Ms: durations[Math.ceil(durations.length * 0.95) - 1]};
}

// Registers only operator-approved read-only routes on local isolated fixtures.
// The two factories independently bind a running fixture to the pinned input.
export function createHttpContractProfile({
  profileId, environmentId, revisionSha256, fixtureSha256, checks, openFixture, openReviewer, checkCapacity,
  performance: requestedPerformance
} = {}) {
  if (![profileId, environmentId].every(value => valid(value, id)) ||
      ![revisionSha256, fixtureSha256].every(value => valid(value, sha)) ||
      [openFixture, openReviewer, checkCapacity].some(callback => typeof callback !== 'function') ||
      openFixture === openReviewer) throw Error('Separate registered HTTP contract fixtures required');
  const config = register(checks);
  const performanceConfig = requestedPerformance === undefined ? undefined : registerPerformance(requestedPerformance, config);
  const options = performanceConfig ? {performance: performanceConfig} : {};
  const contractSha256 = hash({version: 1, environmentId, checks: config, ...options});
  const definitionSha256 = hash({version: 1, profileId, environmentId, revisionSha256, fixtureSha256, checks: config, ...options});
  const bound = context => context?.profileId === profileId && valid(context.runId, id) &&
    context.revisionSha256 === revisionSha256 && context.definitionSha256 === definitionSha256;
  const status = report => report.observations.some(item => item.issues.length) ? 'FAILED' : 'PASSED';

  async function collect(context, halt, open) {
    const limit = AbortSignal.timeout(10000);
    const signal = halt ? AbortSignal.any([limit, halt]) : limit;
    signal.throwIfAborted();
    if (await checkCapacity() !== true) throw Error('HTTP contract capacity unavailable');
    signal.throwIfAborted();
    const fixture = await open({...context, environmentId, fixtureSha256}, signal);
    try {
      if (fixture?.revisionSha256 !== revisionSha256 || fixture.fixtureSha256 !== fixtureSha256 ||
          fixture.environmentId !== environmentId || typeof fixture.close !== 'function') {
        throw Error('HTTP contract fixture binding mismatch');
      }
      const origin = localOrigin(fixture.origin);
      if (performanceConfig) {
        const sample = await samplePerformance(origin, config[0], performanceConfig, signal, fixture);
        signal.throwIfAborted();
        return {environmentId, fixtureSha256, performance: sample,
          observations: performanceFindings(config[0], sample, performanceConfig.maxP95Ms)};
      }
      const observations = [];
      for (const check of config) observations.push(await inspect(origin, check, signal, fixture));
      signal.throwIfAborted();
      return {environmentId, fixtureSha256, observations};
    } finally {
      await fixture?.close?.();
    }
  }

  return Object.freeze({
    id: profileId, definitionSha256, contractSha256,
    async execute(context, signal) {
      if (!bound(context)) throw Error('Unregistered HTTP contract');
      const report = await collect(context, signal, openFixture);
      return {...context, testId: profileId, environmentId, status: status(report), report,
        evidenceId: hash({runId: context.runId, report})};
    },
    async verify(observation, context, signal) {
      try {
        if (!bound(context) || !bound(observation) || observation.runId !== context.runId ||
            ((Object.hasOwn(observation, 'testId') || Object.hasOwn(observation, 'environmentId')) &&
              (observation.testId !== profileId || observation.environmentId !== environmentId)) ||
            observation.report?.environmentId !== environmentId || observation.report.fixtureSha256 !== fixtureSha256 ||
            observation.evidenceId !== hash({runId: context.runId, report: observation.report}) ||
            observation.status !== status(observation.report)) return false;
        if (performanceConfig) {
          const sample = observation.report.performance;
          if (sample?.samples !== performanceConfig.rounds * performanceConfig.concurrency ||
              !Number.isSafeInteger(sample.contractFailures) || sample.contractFailures < 0 ||
              sample.contractFailures > sample.samples || !Number.isFinite(sample.p95Ms) || sample.p95Ms < 0 ||
              hash(performanceFindings(config[0], sample, performanceConfig.maxP95Ms)) !==
              hash(findings(observation.report))) return false;
        }
        const review = await collect(context, signal, openReviewer);
        return status(review) === observation.status && hash(findings(review)) === hash(findings(observation.report));
      } catch {
        return false;
      }
    }
  });
}

// The coordinator supplies registered profiles and corresponding journal
// records for the original revision and the independently submitted revision.
export async function compareReviewedHttpRevisions({before, after, signal} = {}) {
  const records = [before, after].map(entry => structuredClone(entry?.record));
  const profiles = [before?.profile, after?.profile];
  const contractSha256 = profiles[0]?.contractSha256;
  const result = (status, checks = []) => ({
    schemaVersion: 1, status, checks, productionReady: false, deploymentAuthorized: false
  });
  if (!valid(contractSha256, sha) || profiles.some(profile =>
    profile?.contractSha256 !== contractSha256 || typeof profile.verify !== 'function')) {
    return result('CONTRACT_MISMATCH');
  }
  if (records.some(record => record?.state !== 'VERIFIED' || record.integrity !== true)) {
    return result('UNVERIFIED_EVIDENCE');
  }
  const [baseline, candidate] = records;
  if (baseline.runId === candidate.runId || baseline.revisionSha256 === candidate.revisionSha256) {
    return result('DISTINCT_REVISIONS_REQUIRED');
  }
  const observations = records.map(record => record.result?.observation);
  if (!observations[0] || !observations[1] || observations[0].evidenceId === observations[1].evidenceId) {
    return result('UNVERIFIED_EVIDENCE');
  }
  for (const [index, profile] of profiles.entries()) {
    if (signal?.aborted || await profile.verify(observations[index], records[index], signal) !== true || signal?.aborted) {
      return result('UNVERIFIED_EVIDENCE');
    }
  }
  const prior = findings(observations[0].report);
  const current = findings(observations[1].report);
  if (prior.length !== current.length || prior.some((item, index) => item.checkId !== current[index].checkId)) {
    return result('CONTRACT_MISMATCH');
  }
  return {
    ...result('REVIEWED_COMPARISON', prior.map((item, index) => {
      const failed = current[index].issues.length > 0;
      const status = item.issues.length
        ? failed ? 'FAILURE_PRESENT_IN_BOTH' : 'OBSERVED_FAILURE_CLEARED'
        : failed ? 'NEW_FAILURE_OBSERVED' : 'PASSED_IN_BOTH';
      return {checkId: item.checkId, status};
    })),
    contractSha256,
    before: {revisionSha256: baseline.revisionSha256, evidenceId: observations[0].evidenceId},
    after: {revisionSha256: candidate.revisionSha256, evidenceId: observations[1].evidenceId}
  };
}
