import {createHash} from 'node:crypto';
import {isDeepStrictEqual} from 'node:util';
import {createTestkubeExecutionProfile} from './testkube-execution-profile.js';

const sha = /^[a-f0-9]{64}$/;
const digest = value => createHash('sha256').update(value).digest('hex');
const validName = value => typeof value === 'string' && value.trim() === value &&
  value.length > 0 && value.length <= 512 && !/[\u0000-\u001f\u007f]/u.test(value);

function summarizeReport(bytes, expectedCases, exitCode) {
  if (!Buffer.isBuffer(bytes) || bytes.length === 0 || bytes.length > 1024 * 1024) {
    throw Error('Invalid Vitest report size');
  }
  const report = JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(bytes));
  if (!Array.isArray(report?.testResults) || report.testResults.length === 0 ||
      report.testResults.length > expectedCases.length) throw Error('Incomplete Vitest report');
  const remaining = new Set(expectedCases);
  const failedCases = [];
  for (const suite of report.testResults) {
    if (!Array.isArray(suite?.assertionResults) || suite.assertionResults.length === 0) {
      throw Error('Unexecuted Vitest suite');
    }
    let failed = false;
    for (const assertion of suite.assertionResults) {
      if (!remaining.delete(assertion?.fullName) || !['passed', 'failed'].includes(assertion.status)) {
        throw Error('Unexpected, duplicate or unexecuted Vitest case');
      }
      if (assertion.status === 'failed') {
        failed = true;
        failedCases.push(digest(assertion.fullName));
      }
    }
    if (suite.status !== (failed ? 'failed' : 'passed')) throw Error('Inconclusive Vitest suite');
  }
  const failed = failedCases.length;
  const passed = expectedCases.length - failed;
  if (remaining.size || report.numTotalTests !== expectedCases.length || report.numPassedTests !== passed ||
      report.numFailedTests !== failed || report.numPendingTests !== 0 || report.numTodoTests !== 0 ||
      report.success !== (failed === 0) || exitCode !== (failed === 0 ? 0 : 1)) {
    throw Error('Vitest report and workload verdict disagree');
  }
  return {reportSha256: digest(bytes), passed, failed, failedCases: failedCases.sort()};
}

// Trusted operator configuration. Artifact readers must obtain the immutable
// JSON reporter output attached to the scoped execution from separate identities.
export function createVitestTestkubeProfile({
  workloadFixtureSha256, suiteManifestSha256, expectedCases, readReport, reviewReport,
  verifyFixture, collectWorkloadEvidence, verifyWorkloadEvidence, supervisor, ...options
} = {}) {
  if (![workloadFixtureSha256, suiteManifestSha256].every(value => typeof value === 'string' && sha.test(value)) ||
      !Array.isArray(expectedCases) || expectedCases.length < 1 || expectedCases.length > 500 ||
      !Array.from(expectedCases).every(validName) || new Set(expectedCases).size !== expectedCases.length ||
      [readReport, reviewReport, verifyFixture, collectWorkloadEvidence, verifyWorkloadEvidence]
        .some(callback => typeof callback !== 'function') || readReport === reviewReport || !supervisor) {
    throw Error('Invalid supervised Vitest profile');
  }
  const cases = [...expectedCases].sort();
  const fixtureSha256 = digest(JSON.stringify({
    kind: 'vitest-json', version: 1, workloadFixtureSha256, suiteManifestSha256, cases,
  }));
  const workloadScope = context => ({...context, fixtureSha256: workloadFixtureSha256});
  const reportScope = context => ({...workloadScope(context), suiteManifestSha256});

  return createTestkubeExecutionProfile({
    ...options, fixtureSha256, supervisor,
    verifyFixture: (context, signal) => verifyFixture(reportScope(context), signal),
    async collectEvidence(execution, context, signal) {
      const scope = workloadScope(context);
      const workload = await collectWorkloadEvidence(execution, scope, signal);
      if (workload?.fixtureSha256 !== workloadFixtureSha256) throw Error('Vitest workload fixture mismatch');
      const vitest = summarizeReport(await readReport(execution, reportScope(context), signal), cases, workload.exitCode);
      return {...workload, fixtureSha256, vitest};
    },
    async verifyEvidence({execution, evidence}, context, signal) {
      const {vitest, ...workload} = evidence;
      const scope = workloadScope(context);
      if (await verifyWorkloadEvidence({execution, evidence: workloadScope(workload)}, scope, signal) !== true ||
          signal?.aborted) return false;
      const reproduced = summarizeReport(await reviewReport(execution, reportScope(context), signal), cases, workload.exitCode);
      return isDeepStrictEqual(vitest, reproduced);
    },
  });
}
