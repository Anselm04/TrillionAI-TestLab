import { createHash } from 'node:crypto';

// Evidence contract: statuses describe observed execution; no confidence scores or certifications.
// Hash is a local integrity checksum, NOT a cryptographic signature or proof of trusted execution.
export const OBSERVATION_STATUSES = Object.freeze([
  'PASSED', 'FAILED', 'NOT_EXECUTED', 'INFRASTRUCTURE_ERROR', 'TIMEOUT', 'INCONCLUSIVE',
]);

const nodeCountKeys = ['tests', 'suites', 'pass', 'fail', 'cancelled', 'skipped', 'todo'];

// Node's TAP reporter prints one unindented summary. This is case evidence,
// not a second copy of the process exit code.
export function readNodeTapSummary(output) {
  if (typeof output !== 'string' || output.length === 0 || output.length > 1024 * 1024) return {state: 'missing'};
  const counts = {};
  for (const line of output.split(/\r?\n/)) {
    const match = /^# (tests|suites|pass|fail|cancelled|skipped|todo) (\d+)$/.exec(line);
    if (!match) continue;
    if (Object.hasOwn(counts, match[1])) return {state: 'malformed'};
    const value = Number(match[2]);
    if (!Number.isSafeInteger(value)) return {state: 'malformed'};
    counts[match[1]] = value;
  }
  if (nodeCountKeys.some(key => !Object.hasOwn(counts, key))) return {state: 'missing'};
  const {tests, pass, fail, cancelled, skipped, todo} = counts;
  if (pass + fail + cancelled + skipped + todo !== tests) return {state: 'malformed'};
  return {state: 'parsed', ...counts};
}

function classifyNodeSuite(result) {
  if (result.outputTruncated === true || result.nodeCases?.state === 'truncated') {
    return {status: 'INFRASTRUCTURE_ERROR', reason: 'Node test case evidence truncated'};
  }
  const cases = result.nodeCases;
  if (!cases || cases.state === 'missing') return {status: 'INCONCLUSIVE', reason: 'Node test case evidence missing'};
  if (cases.state !== 'parsed') return {status: 'INCONCLUSIVE', reason: 'Node test case evidence malformed'};
  const {tests, pass, fail, cancelled, skipped, todo} = cases;
  if (![tests, pass, fail, cancelled, skipped, todo].every(value => Number.isSafeInteger(value) && value >= 0) ||
      pass + fail + cancelled + skipped + todo !== tests) {
    return {status: 'INCONCLUSIVE', reason: 'Node test case evidence malformed'};
  }
  if (fail > 0) {
    if (result.exitCode === 0) return {status: 'INCONCLUSIVE', reason: 'Node test failures disagree with exit code 0'};
    return {status: 'FAILED', reason: 'Node test assertions failed: ' + fail};
  }
  if (result.exitCode !== 0) return {status: 'INCONCLUSIVE', reason: 'Node test exit code disagrees with case evidence'};
  if (cancelled > 0) return {status: 'INCONCLUSIVE', reason: 'Node test run cancelled'};
  if (tests === 0) return {status: 'INCONCLUSIVE', reason: 'No Node test cases discovered'};
  if (pass === 0 && (skipped > 0 || todo > 0)) return {status: 'INCONCLUSIVE', reason: 'Skipped or todo-only Node test execution'};
  if (pass > 0) return {status: 'PASSED', reason: 'Node test cases passed: ' + pass};
  return {status: 'INCONCLUSIVE', reason: 'Node test case evidence inconclusive'};
}

export function classifyExecution(result) {
  if (!result || typeof result !== 'object') return {status: 'INFRASTRUCTURE_ERROR', reason: 'Runner did not return an execution record'};
  if (result.error) return {status: 'INFRASTRUCTURE_ERROR', reason: String(result.error)};
  if (result.timedOut === true) return {status: 'TIMEOUT', reason: 'Execution deadline exceeded'};
  if (!Number.isInteger(result.exitCode) || result.exitCode < 0 || result.exitCode > 255) {
    return {status: 'INFRASTRUCTURE_ERROR', reason: 'Missing or invalid process exit code'};
  }
  // Docker exit code 125 indicates a Docker daemon/CLI error, not a failed test.
  if (result.exitCode === 125) return {status: 'INFRASTRUCTURE_ERROR', reason: 'Docker runtime failed'};
  // Structured Node cases are optional. Historical observations and other
  // commands still classify from the process result alone.
  if (result.nodeSuite === true) return classifyNodeSuite(result);
  if (result.exitCode === 0) return {status: 'PASSED', reason: 'Test command exited with code 0'};
  return {status: 'FAILED', reason: 'Test command exited with nonzero code ' + result.exitCode};
}

export function makeObservation({ checkId, command, runnerResult, environment }) {
  if (!checkId || typeof checkId !== 'string' || !command || typeof command !== 'string') throw new TypeError('checkId and command required');
  const { status, reason } = classifyExecution(runnerResult);
  const nodeSuite = runnerResult?.nodeSuite === true;
  return {
    checkId, command, status, reason,
    exitCode: Number.isInteger(runnerResult?.exitCode) ? runnerResult.exitCode : null,
    timedOut: runnerResult?.timedOut === true,
    environment,
    evidence: {
      stdoutStderr: typeof runnerResult?.output === 'string' ? runnerResult.output : '',
      captureTruncated: runnerResult?.outputTruncated === true,
      executorError: runnerResult?.error ? String(runnerResult.error) : null,
      ...(nodeSuite ? {nodeSuite: true, nodeCases: runnerResult.nodeCases ?? null} : {}),
    },
    limitations: [
      'Only this named command was observed.',
      'A passing command is not evidence that all application functionality is correct.',
      ...(nodeSuite ? ['A process exit code is not a Node test verdict without bounded case evidence.'] : []),
    ],
  };
}

function executionRecord(observation) {
  const evidence = observation?.evidence ?? {};
  return {
    exitCode: observation?.exitCode,
    timedOut: observation?.timedOut,
    error: evidence.executorError,
    outputTruncated: evidence.captureTruncated === true,
    ...(evidence.nodeSuite === true ? {nodeSuite: true, nodeCases: evidence.nodeCases} : {}),
  };
}

export function sealReport(report) {
  if (!report || typeof report !== 'object' || Array.isArray(report)) throw new TypeError('Invalid report');
  // Validate and return the same detached JSON representation that is hashed.
  report = JSON.parse(JSON.stringify(report));
  if (!report || typeof report !== 'object' || Array.isArray(report) || Object.hasOwn(report,'integrity')) throw new TypeError('Invalid report');
  if (!Array.isArray(report.observations) || report.observations.length === 0) throw new Error('Observations required');
  if (report.productionReady === true || report.certified === true || report.guaranteed === true) throw new Error('Unsupported certification claim');
  for (const obs of report.observations) {
    if (!OBSERVATION_STATUSES.includes(obs.status)) throw new Error('Unsupported observation status');
    if (obs.status === 'PASSED' && obs.exitCode !== 0) throw new Error('Cannot pass without exit code 0');
    if (obs.status === 'NOT_EXECUTED' && obs.exitCode !== null) throw new Error('Not-executed record cannot contain an exit code');
    if (obs.status === 'NOT_EXECUTED') {
      if (obs.timedOut === true || obs.evidence?.executorError) throw new Error('Inconsistent execution outcome');
    } else {
      const expected = classifyExecution(executionRecord(obs));
      if (expected.status !== obs.status) throw new Error('Inconsistent execution outcome');
    }
  }
  if (report.observations.length === 1 && report.status !== undefined && report.status !== report.observations[0].status) throw new Error('Inconsistent report status');
  const canonical = JSON.stringify(report);
  const digest = createHash('sha256').update(canonical).digest('hex');
  return { ...report, integrity: { algorithm: 'sha256', digest, assertion: 'checksum-only-not-signed' } };
}

export function verifyReportChecksum(report) {
  if (!report?.integrity || report.integrity.algorithm !== 'sha256' || report.integrity.assertion !== 'checksum-only-not-signed') return false;
  const { integrity, ...payload } = report;
  const expected = createHash('sha256').update(JSON.stringify(payload)).digest('hex');
  return expected === integrity.digest;
}