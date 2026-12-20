import assert from 'node:assert/strict';
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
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
import {verifySupplyChain} from '../src/supply-chain-verification.js';
import {verifyIncrementHistory} from '../src/transaction-integrity.js';
import {createReviewedCapabilityRegistry} from '../src/capability-registry.js';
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

const evidenceKinds = ['sbom', 'vulnerability-scan', 'build-provenance'];
const authority = generateKeyPairSync('ed25519');
const evidencePolicy = {
  maxAgeMs: 600000,
  requiredTools: Object.fromEntries(evidenceKinds.map(kind => [kind, 'fixture-' + kind])),
  keys: {fixture: {publicKey: authority.publicKey.export({type: 'spki', format: 'pem'}), kinds: evidenceKinds}},
};
const createdAtMs = Date.now();

function supplyEvidence(revisionSha256, artifactSha256, defect, partial) {
  const fields = {
    sbom: {packageCount: 1, reportSha256: hash('sbom')},
    'build-provenance': {buildDefinitionSha256: hash('build'), builderId: 'builder', complete: true},
    'vulnerability-scan': {
      reportSha256: hash('scan'), databaseSha256: hash('database'), databaseUpdatedAtMs: createdAtMs,
      criticalCount: 0, highCount: defect ? 1 : 0, complete: true,
    },
  };
  return evidenceKinds.filter(kind => !partial || kind !== 'sbom').map(kind => {
    const payload = Buffer.from(JSON.stringify({
      schemaVersion: 1, kind, tool: evidencePolicy.requiredTools[kind], toolVersion: 'fixture',
      artifactSha256, revisionSha256, evidenceId: 'fixture-' + kind, createdAtMs, ...fields[kind],
    }));
    return {kind, keyId: 'fixture', payload, signature: sign(null, payload, authority.privateKey)};
  });
}

function extraProfiles(revisionSha256, defect, control) {
  const data = () => ({
    initial: 0, final: defect ? 0 : 1,
    history: [{id: 'increment', start: 1, end: 2, status: 'COMMITTED', delta: 1, result: 1, evidenceId: 'increment-receipt'}],
  });
  const transaction = createAssessmentExecutionProfile({
    kind: 'transaction', profileId: 'counter', testId: 'counter', environmentId: 'local',
    revisionSha256, fixtureSha256: hash('registered-single-increment'),
    collect: async scope => ({...scope, data: data()}),
    verifyEvidence: async evidence => evidence.final === data().final && evidence.operations.length === 1,
    verifyReport: async (report, {environmentId}) => {
      const reviewed = await verifyIncrementHistory({...data(), revisionSha256, environmentId, verifyEvidence: () => true});
      return hash(report) === hash(reviewed) && !control.disagree;
    },
  });
  const artifactSha256 = hash('artifact-' + revisionSha256);
  const supply = createRecoverySupplyProfile({
    kind: 'supply-chain', profileId: 'supply', testId: 'supply', environmentId: 'local',
    revisionSha256, fixtureSha256: revisionSha256, checkCapacity: capacity,
    config: {
      artifactSha256, policy: evidencePolicy,
      collect: async scope => ({...scope, artifactSha256, evidence: supplyEvidence(revisionSha256, artifactSha256, defect, control.partial)}),
    },
    verifyReport: async report => {
      const evidence = supplyEvidence(revisionSha256, artifactSha256, defect, control.partial);
      const reviewed = verifySupplyChain({artifactSha256, revisionSha256, policy: evidencePolicy, evidence});
      return hash(report) === hash(reviewed) && !control.disagree;
    },
  });
  return {transaction, supply};
}

function cycle(root, revisionSha256, defect, partial = false) {
  const control = {disagree: false, partial};
  const profiles = {...createProfiles(revisionSha256, defect, control), ...extraProfiles(revisionSha256, defect, control)};
  const database = join(root, revisionSha256 + '.sqlite');
  const registered = Object.values(profiles);
  const propertyManifest = {
    revisionSha256,
    properties: [
      {id: requirementId, componentIds: ['bounds', 'controls', 'restart', 'counter', 'supply'], assumptions: ['Bounded local fixtures only']},
      {id: 'fleet-capacity', componentIds: ['capacity'], assumptions: []},
    ],
  };
  const input = {
    catalogSemanticAnalysis: 'NOT_IMPLEMENTED', propertyManifest,
    components: ['bounds', 'controls', 'restart', 'counter', 'supply', 'capacity'].map(id => component(id, revisionSha256)),
  };
  const domains = {bounds: 'testing-quality', restart: 'resilience', controls: 'accessibility',
    counter: 'concurrency', supply: 'supply-chain'};
  const requirements = [
    {id: requirementId, title: 'Bounded property, recovery, accessibility, transaction and supply-chain checks'},
    {id: 'fleet-capacity', title: 'Fleet capacity remains separately qualified'},
  ];
  const registry = createReviewedCapabilityRegistry({revisionSha256, registrations: registered.map(profile => ({
    profile, testId: profile.id, componentId: profile.id, domain: domains[profile.id], revisionSha256,
    environmentId: profile.id === 'restart' ? 'isolated' : profile.id === 'controls' ? 'browser' : 'local',
    requirementIds: [requirementId],
  }))});
  return {
    ...profiles, control, input, registry, requirements,
    open: () => new DurableExecution(database, {profiles: registry.profiles}),
  };
}

test('whole-system cycle retests five kinds of independently reviewed findings', async t => {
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
    journal, cycleId, registry: fixture.registry, requirements: fixture.requirements, checkCapacity: capacity, ...overrides,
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
    assert.equal(before.execution.attempts, 4);
    assert.equal(propertyOf(before).evidenceStatus, 'REVIEWED_FINDING');
    assert.deepEqual(propertyOf(before).reviewedRuntime.tests.map(item => item.status).sort(), Array(5).fill('FAILED'));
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
    const compare = (candidate, checkCapacity = capacity, baseline = {report: before, journal: originalJournal}) => compareWholeSystemRetest({
      before: baseline, after: {report: candidate, journal}, checkCapacity,
      bindings: [
        {kind: 'property', testId: 'bounds', beforeProfile: original.property, afterProfile: corrected.property},
        {kind: 'recovery', testId: 'restart', beforeProfile: original.recovery, afterProfile: corrected.recovery},
        {kind: 'accessibility', testId: 'controls', beforeProfile: original.accessibility, afterProfile: corrected.accessibility},
        {kind: 'transaction', testId: 'counter', beforeProfile: original.transaction, afterProfile: corrected.transaction},
        {kind: 'supply-chain', testId: 'supply', beforeProfile: baseline.supply ?? original.supply, afterProfile: corrected.supply},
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
    assert.deepEqual(byTest.get('counter'), [
      {checkId: 'FINAL_STATE_MISMATCH', status: 'OBSERVED_FAILURE_CLEARED'},
      {checkId: 'NON_ATOMIC_INCREMENT', status: 'PASSED_IN_BOTH'},
      {checkId: 'REAL_TIME_ORDER_VIOLATION', status: 'PASSED_IN_BOTH'},
    ]);
    assert.deepEqual(byTest.get('supply'), [
      {checkId: 'sbom', status: 'PASSED_IN_BOTH'},
      {checkId: 'vulnerability-scan', status: 'OBSERVED_FAILURE_CLEARED'},
      {checkId: 'build-provenance', status: 'PASSED_IN_BOTH'},
    ]);
    const partial = cycle(root, hash('partial-supply-evidence'), true, true);
    const partialJournal = partial.open();
    try {
      const partialReport = await run(partial, partialJournal, 'partial');
      const partialResult = await compare(report, capacity, {report: partialReport, journal: partialJournal, supply: partial.supply});
      const property = partialResult.properties.find(property => property.id === requirementId);
      assert.equal(property.status, 'UNRESOLVED');
      assert.equal(property.checks.find(check => check.testId === 'supply').status, 'UNVERIFIED_EVIDENCE');
    } finally {
      partialJournal.close();
    }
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
