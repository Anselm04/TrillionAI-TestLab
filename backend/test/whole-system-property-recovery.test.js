import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdtemp, rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {assessAccessibility} from '../src/accessibility-testing.js';
import {createAssessmentExecutionProfile} from '../src/assessment-execution-profiles.js';
import {qualifyRecovery} from '../src/chaos-recovery.js';
import {DurableExecution} from '../src/durable-execution.js';
import {createPropertyExecutionProfile} from '../src/property-execution-profile.js';
import {checkProperty, generateBoundaryInteger} from '../src/property-testing.js';
import {createRecoverySupplyProfile} from '../src/recovery-supply-profiles.js';
import {createTraceabilityPlan} from '../src/requirement-traceability.js';
import {runWholeSystemAssurance} from '../src/whole-system-assurance.js';
import {compareWholeSystemRetest} from '../src/whole-system-retest.js';

const hash = value => createHash('sha256').update(typeof value === 'string' ? value : JSON.stringify(value)).digest('hex');
const faultyRevision = hash('faulty-bounded-behavior');
const correctedRevision = hash('corrected-bounded-behavior');
const stateSha256 = hash('isolated-recovery-state');
const requirementId = 'bounded-behavior';
const capacity = async () => true;
const scenario = {id: 'restart', fault: 'restart', maxRecoveryMs: 600000, maxLostRecords: 0};

function component(id, revisionSha256) {
  return {
    id, revisionSha256, semanticAnalysis: 'NOT_IMPLEMENTED', proof: 'NOT_A_PROOF',
    wholeSystem: 'NOT_ASSURED', runStatus: 'NOT_EXECUTED', executed: false,
  };
}

function accessibilitySnapshot(revisionSha256, defect) {
  return {
    revisionSha256, environmentId: 'browser', journeyId: 'controls', evidenceId: 'snapshot-controls',
    complete: true,
    nodes: [{
      id: 'save', role: 'button', name: defect ? '' : 'Save', visible: true, enabled: true,
      keyboardReachable: true, requiresKeyboard: true,
    }],
    keyboardSteps: [{id: 'tab-1', expectedNodeId: 'save', actualNodeId: 'save', focusVisible: true}],
  };
}

function expectedAccessibilityEvidence(revisionSha256, defect) {
  const snapshot = accessibilitySnapshot(revisionSha256, defect);
  return {
    revisionSha256, environmentId: 'browser', journeyId: 'controls', evidenceId: snapshot.evidenceId,
    complete: true, nodes: snapshot.nodes, keyboardSteps: snapshot.keyboardSteps,
  };
}

function recoveryAdapter(revisionSha256, defect) {
  return {
    environmentId: 'isolated', revisionSha256, scenarioId: scenario.id, fault: scenario.fault,
    baseline: async () => ({stateSha256, recordCount: 5}),
    exercise: async context => ({
      evidenceId: context.runId, stateSha256, healthy: true,
      recordCount: defect ? 4 : 5, lostRecords: defect ? 1 : 0,
    }),
    cleanup: async () => true,
  };
}

function createProfiles(revisionSha256, defect, control) {
  const property = createPropertyExecutionProfile({
    profileId: 'bounds', testId: 'bounds', environmentId: 'local', revisionSha256,
    fixtureSha256: revisionSha256, seed: 7, cases: 8, generate: generateBoundaryInteger,
    property: async value => defect ? value !== 0 : Number.isSafeInteger(value),
    checkCapacity: capacity,
    verifyFailure: async value => defect ? value === 0 : !Number.isSafeInteger(value),
    verifyReport: async report => {
      const fresh = await checkProperty({
        seed: 7, cases: 8, generate: generateBoundaryInteger, checkCapacity: capacity,
        property: async value => defect ? value !== 0 : Number.isSafeInteger(value),
        verifyFailure: async value => defect ? value === 0 : !Number.isSafeInteger(value),
      });
      return hash(fresh) === hash(report) && !control.disagree;
    },
  });
  const recovery = createRecoverySupplyProfile({
    kind: 'recovery', profileId: 'restart', testId: 'restart', environmentId: 'isolated',
    revisionSha256, fixtureSha256: revisionSha256, checkCapacity: capacity,
    config: {
      scenario, adapter: recoveryAdapter(revisionSha256, defect),
      verifyObservation: async observation => observation.after.healthy === true &&
        observation.after.lostRecords === (defect ? 1 : 0),
    },
    verifyReport: async report => {
      const reviewAdapter = {
        ...recoveryAdapter(revisionSha256, defect),
        exercise: async () => ({
          evidenceId: 'review-evidence', stateSha256, healthy: true,
          recordCount: defect ? 4 : 5, lostRecords: defect ? 1 : 0,
        }),
      };
      const fresh = await qualifyRecovery({
        scope: {mode: 'isolated-test', revisionSha256, environmentId: 'isolated'},
        scenario, adapter: reviewAdapter, verifyObservation: async () => true, checkCapacity: capacity,
      });
      const stable = value => ({
        status: value.status, violations: value.violations ?? [],
        lostRecords: value.observation?.after?.lostRecords ?? null,
        healthy: value.observation?.after?.healthy ?? null,
      });
      return hash(stable(fresh)) === hash(stable(report)) && !control.disagree;
    },
  });
  const journeySha256 = hash({version: 1, targets: ['save'], steps: ['tab-1']});
  const accessibility = createAssessmentExecutionProfile({
    kind: 'accessibility', profileId: 'controls', testId: 'controls', environmentId: 'browser',
    revisionSha256, fixtureSha256: journeySha256, journeyId: 'controls',
    collect: async scope => ({...scope, data: {snapshot: accessibilitySnapshot(scope.revisionSha256, defect)}}),
    verifyEvidence: async evidence => hash(evidence) === hash(expectedAccessibilityEvidence(revisionSha256, defect)),
    verifyReport: async report => {
      const checked = await assessAccessibility({
        revisionSha256, environmentId: 'browser', journeyId: 'controls',
        snapshot: accessibilitySnapshot(revisionSha256, defect), verifyEvidence: async () => true,
      });
      return hash(checked) === hash(report) && !control.disagree;
    },
  });
  return {property, recovery, accessibility};
}

function cycle(root, revisionSha256, defect) {
  const control = {disagree: false};
  const profiles = createProfiles(revisionSha256, defect, control);
  const database = join(root, revisionSha256 + '.sqlite');
  const registered = [profiles.property, profiles.recovery, profiles.accessibility];
  const propertyManifest = {
    revisionSha256,
    properties: [
      {id: requirementId, componentIds: ['bounds', 'controls', 'restart'], assumptions: ['Bounded local fixtures only']},
      {id: 'fleet-capacity', componentIds: ['capacity'], assumptions: []},
    ],
  };
  const input = {
    catalogSemanticAnalysis: 'NOT_IMPLEMENTED', propertyManifest,
    components: ['bounds', 'controls', 'restart', 'capacity'].map(id => component(id, revisionSha256)),
  };
  const bindings = registered.map(profile => ({
    testId: profile.id, profileId: profile.id, componentId: profile.id,
    environmentId: profile.id === 'restart' ? 'isolated' : profile.id === 'controls' ? 'browser' : 'local',
    definitionSha256: profile.definitionSha256,
  }));
  const plan = createTraceabilityPlan({
    revisionSha256,
    requirements: [
      {id: requirementId, title: 'Bounded property, recovery and accessibility checks'},
      {id: 'fleet-capacity', title: 'Fleet capacity remains separately qualified'},
    ],
    tests: bindings.map(binding => ({...binding, id: binding.testId, requirementIds: [requirementId]})),
  });
  return {
    ...profiles, control, input, bindings, plan,
    open: () => new DurableExecution(database, {profiles: registered}),
  };
}

test('whole-system cycle retests property, recovery and accessibility findings', async t => {
  const root = await mkdtemp(join(tmpdir(), 'testlab-property-recovery-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const original = cycle(root, faultyRevision, true);
  const corrected = cycle(root, correctedRevision, false);
  assert.equal(original.property.contractSha256, corrected.property.contractSha256);
  assert.notEqual(original.property.definitionSha256, corrected.property.definitionSha256);
  assert.equal(original.recovery.contractSha256, corrected.recovery.contractSha256);
  assert.equal(original.accessibility.contractSha256, corrected.accessibility.contractSha256);
  assert.notEqual(createPropertyExecutionProfile({
    profileId: 'bounds', testId: 'bounds', environmentId: 'local', revisionSha256: correctedRevision,
    fixtureSha256: correctedRevision, seed: 7, cases: 9, generate: generateBoundaryInteger,
    property: async value => Number.isSafeInteger(value), checkCapacity: capacity,
    verifyFailure: async value => !Number.isSafeInteger(value), verifyReport: async () => true,
  }).contractSha256, corrected.property.contractSha256);

  const propertyOf = report => report.propertyTrace.properties.find(property => property.id === requirementId);
  const run = (fixture, journal, cycleId, overrides) => runWholeSystemAssurance(fixture.input, {
    journal, cycleId, plan: fixture.plan, bindings: fixture.bindings, checkCapacity: capacity, ...overrides,
  });
  let journal = original.open();
  let before;
  try {
    const paused = await run(original, journal, 'faulty', {checkCapacity: () => false});
    assert.equal(paused.execution.attempts, 0);
    const partial = await run(original, journal, 'faulty', {maxTests: 1});
    assert.equal(partial.execution.attempts, 1);
    journal.close();
    journal = original.open();
    before = await run(original, journal, 'faulty');
    assert.equal(before.execution.attempts, 2);
    assert.equal(propertyOf(before).evidenceStatus, 'REVIEWED_FINDING');
    assert.deepEqual(propertyOf(before).reviewedRuntime.tests.map(item => item.status).sort(), ['FAILED', 'FAILED', 'FAILED']);
  } finally {
    journal.close();
  }

  journal = corrected.open();
  const originalJournal = original.open();
  try {
    const report = await run(corrected, journal, 'corrected');
    assert.equal(propertyOf(report).evidenceStatus, 'DECLARED_CHECKS_REVIEWED');
    assert.deepEqual(report.unresolvedRequirements, [{id: 'fleet-capacity', status: 'UNRESOLVED'}]);
    assert.equal(report.wholeSystem, 'NOT_ASSURED');
    assert.equal(report.productionReady, false);
    const compare = (candidate, checkCapacity = capacity) => compareWholeSystemRetest({
      before: {report: before, journal: originalJournal}, after: {report: candidate, journal}, checkCapacity,
      bindings: [
        {kind: 'property', testId: 'bounds', beforeProfile: original.property, afterProfile: corrected.property},
        {kind: 'recovery', testId: 'restart', beforeProfile: original.recovery, afterProfile: corrected.recovery},
        {kind: 'accessibility', testId: 'controls', beforeProfile: original.accessibility, afterProfile: corrected.accessibility},
      ],
    });
    const comparison = await compare(report);
    const result = comparison.properties.find(property => property.id === requirementId);
    assert.equal(result.status, 'REVIEWED_COMPARISON');
    const byTest = new Map(result.checks.map(check => [check.testId, check.checks]));
    assert.deepEqual(byTest.get('bounds'), [{checkId: 'generated-cases', status: 'OBSERVED_FAILURE_CLEARED'}]);
    assert.deepEqual(byTest.get('restart'), [{checkId: 'restart', status: 'OBSERVED_FAILURE_CLEARED'}]);
    assert.deepEqual(byTest.get('controls'), [
      {checkId: 'node:save', status: 'OBSERVED_FAILURE_CLEARED'},
      {checkId: 'step:tab-1', status: 'PASSED_IN_BOTH'},
    ]);
    assert.equal(comparison.properties.find(property => property.id === 'fleet-capacity').status, 'UNRESOLVED');
    const swapped = structuredClone(report);
    const tests = propertyOf(swapped).reviewedRuntime.tests;
    tests[0].evidence = tests[1].evidence;
    const swappedResult = (await compare(swapped)).properties.find(property => property.id === requirementId);
    assert.equal(swappedResult.status, 'UNRESOLVED');
    assert.equal(swappedResult.checks[0].status, 'UNVERIFIED_EVIDENCE');
    const pausedComparison = (await compare(report, () => false)).properties.find(property => property.id === requirementId);
    assert.equal(pausedComparison.checks[0].status, 'CAPACITY_OR_CANCELLATION');
    corrected.control.disagree = true;
    const disputed = (await compare(report)).properties.find(property => property.id === requirementId);
    assert.equal(disputed.status, 'UNRESOLVED');
    assert.ok(disputed.checks.every(check => check.status === 'UNVERIFIED_EVIDENCE'));
  } finally {
    originalJournal.close();
    journal.close();
  }
});
