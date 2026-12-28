import assert from 'node:assert/strict';
import {mkdtemp, readFile, rm, symlink, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {runAppForgeQualification} from '../src/appforge-qualification.js';
import {runBoundedProcess} from '../src/bounded-process.js';
import {createReviewedCapabilityRegistry} from '../src/capability-registry.js';
import {DurableExecution} from '../src/durable-execution.js';
import {createVitestTestkubeProfile} from '../src/vitest-testkube-profile.js';

const revisionSha256 = 'a'.repeat(64);
const workloadFixtureSha256 = 'b'.repeat(64);
const suiteManifestSha256 = 'c'.repeat(64);
const expectedCases = ['expected account', 'expected credit'];
const executionName = 'testlab-12345678-1234-1234-1234-123456789abc';

function fixtureReport(fail = false) {
  return {
    numTotalTests: 2, numPassedTests: fail ? 1 : 2, numFailedTests: fail ? 1 : 0,
    numPendingTests: 0, numTodoTests: 0, success: !fail,
    testResults: [{status: fail ? 'failed' : 'passed', assertionResults: expectedCases.map((fullName, i) => ({
      fullName, status: fail && i === 1 ? 'failed' : 'passed', failureMessages: ['private raw assertion details'],
    }))}],
  };
}

async function run(t, {report, review = report, exitCode = 0}) {
  const dir = await mkdtemp(join(tmpdir(), 'testlab-vitest-journal-'));
  t.after(() => rm(dir, {recursive: true, force: true}));
  const execution = {
    engine: 'testkube-v1.16.0', testName: 'vitest-fixture', executionId: 'workload-1', executionName,
    executionNumber: 1, engineExecutionName: executionName + '-1',
    status: exitCode ? 'ENGINE_REPORTED_FAIL' : 'ENGINE_REPORTED_PASS',
  };
  const testId = 'vitest-account', environmentId = 'disposable', profileId = 'appforge-vitest';
  const profile = createVitestTestkubeProfile({
    profileId, testId, environmentId, revisionSha256, workloadFixtureSha256,
    suiteManifestSha256, expectedCases, testName: execution.testName,
    client: {submit: async () => execution, inspect: async () => execution},
    supervisor: {prepare: () => executionName, attach() {}, markReviewed() {}},
    checkCapacity: () => true,
    verifyFixture: scope => scope.fixtureSha256 === workloadFixtureSha256 &&
      scope.suiteManifestSha256 === suiteManifestSha256,
    collectWorkloadEvidence(observed, scope) {
      return {...scope, executionId: observed.executionId, engineExecutionName: observed.engineExecutionName,
        artifactSha256: 'd'.repeat(64), exitCode};
    },
    verifyWorkloadEvidence({evidence}, scope) {
      return evidence.fixtureSha256 === workloadFixtureSha256 && evidence.runId === scope.runId;
    },
    readReport: async () => report,
    reviewReport: async () => review,
  });
  const registry = createReviewedCapabilityRegistry({revisionSha256, registrations: [{
    profile, testId, environmentId, revisionSha256, componentId: 'account', domain: 'functional',
    requirementIds: ['AF-001'],
  }]});
  const journal = new DurableExecution(join(dir, 'runs.sqlite'), {profiles: registry.profiles});
  try {
    const result = await runAppForgeQualification({
      registry, journal, cycleId: 'fixture', checkCapacity: () => true,
      verifyObservation: observation => observation.profileId === profileId &&
        observation.definitionSha256 === profile.definitionSha256,
    });
    const [{runId}] = journal.historyPage().entries;
    return {result, run: journal.get(runId)};
  } finally {
    journal.close();
  }
}

test('reviewed AppForge enrollment accepts complete Vitest passes and failures', async t => {
  for (const exitCode of [0, 1]) {
    const report = Buffer.from(JSON.stringify(fixtureReport(exitCode === 1)));
    const {result, run: execution} = await run(t, {report, exitCode});
    assert.equal(execution.state, 'VERIFIED');
    assert.equal(result.execution.coverage.tests[0].status, exitCode ? 'FAILED' : 'PASSED');
    assert.equal(result.execution.coverage.counts.NOT_TESTED, 18);
    assert.doesNotMatch(JSON.stringify(execution), /private raw assertion details|expected credit/);
  }
});

test('skipped, missing, duplicate and replaced Vitest reports stay unresolved', async t => {
  const read = report => Buffer.from(JSON.stringify(report));
  const clean = read(fixtureReport());
  for (const corrupt of [
    report => { report.testResults[0].assertionResults[0].status = 'pending'; },
    report => { report.testResults[0].assertionResults.pop(); },
    report => { report.testResults[0].assertionResults[0].fullName = expectedCases[1]; },
    report => { report.numPassedTests = 999; },
  ]) {
    const report = fixtureReport();
    corrupt(report);
    const {run: execution} = await run(t, {report: read(report)});
    assert.equal(execution.state, 'BLOCKED');
  }
  for (const input of [
    {report: clean, review: Buffer.concat([clean, Buffer.from('\n')])},
    {report: clean, exitCode: 1},
    {report: read(fixtureReport(true)), exitCode: 137},
  ]) {
    const {run: execution} = await run(t, input);
    assert.equal(execution.state, 'BLOCKED');
  }
});

test('actual Vitest JSON reporter produces reviewed pass and fail evidence', {
  skip: !process.env.TESTLAB_VITEST_NODE_MODULES,
}, async t => {
  const dir = await mkdtemp(join(tmpdir(), 'testlab-vitest-reference-'));
  t.after(() => rm(dir, {recursive: true, force: true}));
  await symlink(process.env.TESTLAB_VITEST_NODE_MODULES, join(dir, 'node_modules'), 'dir');
  for (const exitCode of [0, 1]) {
    await writeFile(join(dir, 'account.test.mjs'), `
      import {expect, test} from 'vitest';
      test('expected account', () => expect('owner').toBe('owner'));
      test('expected credit', () => expect(1).toBe(${exitCode + 1}));
    `);
    const observation = await runBoundedProcess({
      binary: process.execPath, args: [join(dir, 'node_modules/vitest/vitest.mjs'),
        'run', '--reporter=json', '--outputFile=vitest-report.json'],
      cwd: dir,
    });
    assert.equal(observation.exitCode, exitCode, observation.output);
    assert.equal(observation.terminationConfirmed, true);
    const {run: execution} = await run(t, {report: await readFile(join(dir, 'vitest-report.json')), exitCode});
    assert.equal(execution.state, 'VERIFIED');
    assert.equal(execution.result.observation.status, exitCode ? 'FAILED' : 'PASSED');
  }
});
