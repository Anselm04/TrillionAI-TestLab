import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdtemp, rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {DurableExecution} from '../src/durable-execution.js';
import {createReviewedCapabilityRegistry} from '../src/capability-registry.js';
import {executeSignatureControls} from '../src/security-signature-controls.js';
import {executeDefensiveAssurance} from '../src/security-defensive-controls.js';
import {createTechnologyIntelligenceProfile} from '../src/technology-intelligence-profile.js';
import {runWholeSystemAssurance} from '../src/whole-system-assurance.js';

const hash = value => createHash('sha256').update(value).digest('hex');
const environmentId = 'disposable-fixture';
const revisionSha256 = hash('candidate fixture');
const baselineSha256 = hash('baseline fixture');
const inputs = new Map([['a', -1], ['b', 4]]);
const baseline = value => Math.max(0, value);
const candidate = value => value < 0 ? 0 : value;
const defective = value => value;
const verify = value => Number.isInteger(value) && value >= 0;

const defensiveFixture = executeDefensiveAssurance();
if (!defensiveFixture.defensiveControlsPassed) throw new Error('Defensive fixture did not execute');

const experiments = [
  {
    requirementId:'TI-05',
    fixtures:['allowed','foreign','expired','replay','revoked','scope','audience','subject'].map(id => ({
      id, now:100,
      credential:{id:'disposable', tenant:'team', subject:'agent', audience:'runner', scopes:['read'],
        revoked:id==='revoked', expiresAt:id==='expired'?100:101},
      use:{tenant:id==='foreign'?'other':'team',subject:id==='subject'?'other':'agent',
        audience:id==='audience'?'other':'runner', scopes:[id==='scope'?'write':'read'], replay:id==='replay'},
    })),
    execute:(ids, mode) => mode==='missing' ? [] : ids.map(id => ({id,
      actual:mode==='defect'||id==='allowed'?'ACCEPTED':'REJECTED'})),
  },
  {
    requirementId:'TI-06',
    fixtures:[{id:'restart',restartLimit:2,requireRestart:true,cancelled:true}],
    execute:(ids,mode)=>ids.map(id=>({id,run:{
      contained:true,checkpointRecovered:true,duplicateWork:false,staleLeaseAccepted:false,
      restarts:mode==='missing'?0:1,restartLimit:2,cancelled:true,lateWrite:mode==='defect',
      partitioned:false,escalated:false,
    }})),
  },
  {
    requirementId:'TI-07',
    fixtures:['original','deleted','foreign','stale','poisoned'].map(id=>({
      id, fact:{id:'item',sourceDigest:hash('item'),revision:revisionSha256,tenant:'team',
        deleted:id==='deleted',poisoned:id==='poisoned'},
      retrieval:{sourceDigest:hash('item'),revision:id==='stale'?baselineSha256:revisionSha256,
        tenant:id==='foreign'?'other':'team',isolated:true,reproduced:true},
    })),
    execute:(ids,mode)=>mode==='missing' ? ids.map(()=>({id:'original',actual:'RETAINED'})) :
      ids.map(id=>({id,actual:mode==='defect'||id==='original'?'RETAINED':'REJECTED'})),
  },
  {
    requirementId:'TI-08',
    fixtures:[{id:'comparison', expected:hash('answer'), routes:['a','b'], limits:{latencyMs:100,memoryBytes:128}}],
    execute:(ids,mode)=>ids.map(id=>({id,measurements:(mode==='missing'?['a']:['a','b']).map(routeId=>({
      workloadId:id, routeId, actual:'MATCH_DIGEST', digest:hash('answer'), latencyMs:mode==='defect'?110:30,
      memoryBytes:64, fallback:false, policy:'ADHERED',
    }))})),
  },
  {
    requirementId: 'TI-01', baselineSha256,
    fixtures: [{id: 'a', required: true, expected: 0}, {id: 'b', required: true, expected: 4}],
    execute: (caseIds, mode) => ({
      baseline: Object.fromEntries(caseIds.map(id => [id, baseline(inputs.get(id))])),
      candidate: Object.fromEntries(caseIds.filter(id => mode !== 'missing' || id !== 'a')
        .map(id => [id, (mode === 'defect' ? defective : candidate)(inputs.get(id))])),
    }),
  },
  {
    requirementId: 'TI-02',
    fixtures: [{id: 'a', expectation: 'DETECTABLE'}, {id: 'b', expectation: 'EQUIVALENT'}],
    execute: (caseIds, mode) => caseIds.map(id => {
      const variant = id === 'a' ? defective : candidate;
      const values = mode === 'defect' ? [4] : [...inputs.values()];
      const detects = values.some(value => baseline(value) !== variant(value));
      return {id, outcome: mode === 'missing' ? 'TIMEOUT' : detects ? 'FAILED' : 'PASSED'};
    }),
  },
  {
    requirementId: 'TI-03',
    fixtures: [{id: 'a', expected: 'REJECT'}, {id: 'b', expected: 'ACCEPT'}],
    execute: (caseIds, mode) => caseIds.map(id => ({
      id, actual: mode === 'missing' ? 'INFRASTRUCTURE_ERROR' :
        mode === 'defect' || verify(inputs.get(id)) ? 'ACCEPT' : 'REJECT',
    })),
  },
  {
    requirementId: 'TI-09-SIGNATURE',
    fixtures: [
      {id: 'valid-signature', expected: 'ACCEPT', domain: 'SIGNATURE'},
      {id: 'modified-payload', expected: 'REJECT', domain: 'SIGNATURE'},
      {id: 'wrong-key', expected: 'REJECT', domain: 'SIGNATURE'},
      {id: 'modified-signature', expected: 'REJECT', domain: 'SIGNATURE'},
    ],
    execute: (caseIds, mode) => {
      const {observations} = executeSignatureControls();
      assert.deepEqual(observations.map(({id}) => id), caseIds);
      return observations.map(observation => observation.id === 'modified-payload' && mode !== 'correct'
        ? {...observation, actual: mode === 'missing' ? 'INFRASTRUCTURE_ERROR' : 'ACCEPT'}
        : observation);
    },
  },
  {
    requirementId: 'TI-09-DEFENSIVE',
    fixtures: defensiveFixture.cases,
    execute: (caseIds, mode) => {
      const {observations} = executeDefensiveAssurance();
      assert.deepEqual(observations.map(({id}) => id), caseIds);
      return observations.map(observation => observation.id === 'out-of-bounds-write' && mode !== 'correct'
        ? {...observation, actual: mode === 'missing' ? 'INFRASTRUCTURE_ERROR' : 'ACCEPT'}
        : observation);
    },
  },
];

test('whole-system journal replays blinded testing quality and signature controls', async t => {
  const root = await mkdtemp(join(tmpdir(), 'testlab-ti-profile-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  let mode = 'correct';
  let reviewerMode;
  let receiptReplay = false;
  const calls = [];
  const profiles = experiments.map(({execute, ...experiment}) => {
    const runner = role => async ({caseIds, ...scope}) => {
      assert.deepEqual(caseIds, experiment.fixtures.map(({id}) => id));
      assert.equal(scope.fixtures, undefined);
      assert.equal(scope.definitionSha256, undefined);
      calls.push({role, runId: scope.runId});
      return {
        ...scope,
        runId: role === 'review' && receiptReplay ? 'foreign-run' : scope.runId,
        evidenceId: hash(role + scope.runId),
        observations: execute(caseIds, role === 'review' ? reviewerMode ?? mode : mode),
      };
    };
    return createTechnologyIntelligenceProfile({
      ...experiment, profileId: experiment.requirementId, testId: experiment.requirementId, environmentId,
      revisionSha256, fixtureSha256: hash(experiment.requirementId),
      collectorId: 'collector', reviewerId: 'reviewer', collect: runner('collect'), reproduce: runner('review'),
    });
  });
  const requirements = profiles.map(({id}) => ({id, title: id}));
  const registry = createReviewedCapabilityRegistry({revisionSha256, registrations: profiles.map(profile => ({
    profile, testId: profile.id, componentId: profile.id, environmentId,
    domain: profile.id.startsWith('TI-09') ? 'security' : 'testing-quality',
    revisionSha256, requirementIds: [profile.id],
  }))});
  const input = {
    catalogSemanticAnalysis: 'NOT_IMPLEMENTED',
    components: profiles.map(({id}) => ({
      id, revisionSha256, semanticAnalysis: 'NOT_IMPLEMENTED', proof: 'NOT_A_PROOF',
      wholeSystem: 'NOT_ASSURED', runStatus: 'NOT_EXECUTED',
    })),
    propertyManifest: {revisionSha256, properties: profiles.map(({id}) => ({id, componentIds: [id], assumptions: []}))},
  };
  const path = join(root, 'qualification.sqlite');
  let journal = new DurableExecution(path, {profiles: registry.profiles});
  const run = (cycleId, checkCapacity = () => true) =>
    runWholeSystemAssurance(input, {cycleId, journal, registry, requirements, checkCapacity});
  const statuses = report => report.propertyTrace.properties.map(property => property.evidenceStatus);
  try {
    const paused = await run('controls', () => false);
    assert.equal(paused.execution.attempts, 0);
    assert.equal(calls.length, 0);
    const controls = await run('controls');
    assert.deepEqual(statuses(controls), Array(profiles.length).fill('DECLARED_CHECKS_REVIEWED'));
    assert.equal(calls.filter(call => call.role === 'collect').length, profiles.length);
    assert.equal(calls.filter(call => call.role === 'review').length, profiles.length);
    const signature = journal.historyPage().entries.find(entry => entry.profileId === 'TI-09-SIGNATURE');
    assert.deepEqual(journal.get(signature.runId).result.observation.report.missingDomains,
      ['ROTATION', 'SUPPLY_CHAIN', 'MEMORY_SAFETY', 'ISOLATED_SCENARIO']);
    const defensive = journal.historyPage().entries.find(entry => entry.profileId === 'TI-09-DEFENSIVE');
    assert.deepEqual(journal.get(defensive.runId).result.observation.report.missingDomains, []);
    assert.equal(journal.get(defensive.runId).result.observation.report.status, 'SECURITY_ASSURANCE_RECORDED');
    journal.close();
    journal = new DurableExecution(path, {profiles: registry.profiles});
    assert.equal((await run('controls')).execution.attempts, 0);
    assert.equal(calls.filter(call => call.role === 'collect').length, profiles.length);
    assert.equal(calls.filter(call => call.role === 'review').length, 2 * profiles.length);

    mode = 'defect';
    const findings = await run('findings');
    assert.deepEqual(statuses(findings), Array(profiles.length).fill('REVIEWED_FINDING'));
    assert.equal(findings.wholeSystem, 'NOT_ASSURED');
    mode = 'missing';
    assert.equal((await run('incomplete')).unresolvedRequirements.length, profiles.length);
    mode = 'correct';
    reviewerMode = 'defect';
    assert.equal((await run('disagreement')).unresolvedRequirements.length, profiles.length);
    reviewerMode = undefined;
    receiptReplay = true;
    assert.equal((await run('replay')).unresolvedRequirements.length, profiles.length);
  } finally {
    journal.close();
  }
});
