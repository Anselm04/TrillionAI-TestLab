import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdtemp, rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {DurableExecution} from '../src/durable-execution.js';
import {executeLocalWorkspaceControls, confirmWorkspaceRemoval} from '../src/remote-workspace-execution.js';
import {createTechnologyIntelligenceProfile} from '../src/technology-intelligence-profile.js';

const hash = value => createHash('sha256').update(value).digest('hex');

test('local workspace controls create, bound, refuse a secret, and remove the directory', async () => {
  const result = await executeLocalWorkspaceControls();
  assert.equal(result.workspaceControlsPassed, true);
  assert.equal(result.remoteSessionStayedClosed, true);
  assert.equal(result.productionReady, false);
  assert.equal(result.deploymentAuthorized, false);
  const reason = id => result.reports.find(report => report.id === id).reason;
  assert.equal(reason('contained'), 'CONTAINED');
  assert.equal(reason('secret-refused'), 'PRODUCTION_SECRET');
  assert.equal(reason('over-bound'), 'RESOURCE_BOUND');
  assert.equal(reason('cleanup-incomplete'), 'CLEANUP_INCOMPLETE');
  assert.equal(reason('bad-token'), 'UNAUTHENTICATED');
  assert.equal(result.reports.every(report => report.sessionOpened === false), true);
});

test('reviewed TI-10 profile replays the local workspace and rejects disagreement', async (t) => {
  const executed = await executeLocalWorkspaceControls();
  assert.equal(executed.workspaceControlsPassed, true);
  const root = await mkdtemp(join(tmpdir(), 'testlab-ti10-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  let mode = 'correct';
  const runner = role => async scope => {
    const again = await executeLocalWorkspaceControls();
    const observations = again.observations.map(item => item.id === 'contained' && mode === 'defect' && role === 'collect'
      ? {...item, observation: {...item.observation, cleanedUp: false}}
      : item);
    return {...scope, evidenceId: hash(role + scope.runId), observations};
  };
  const profile = createTechnologyIntelligenceProfile({
    requirementId: 'TI-10', profileId: 'TI-10', testId: 'TI-10', environmentId: 'local-workspace',
    revisionSha256: hash('workspace'), fixtureSha256: hash('workspace-fixture'),
    fixtures: executed.cases, collectorId: 'collector', reviewerId: 'reviewer',
    collect: runner('collect'), reproduce: runner('review'),
  });
  const journal = new DurableExecution(join(root, 'workspace.sqlite'), {profiles: [profile]});
  try {
    const context = {
      runId: 'workspace-run', profileId: 'TI-10', definitionSha256: profile.definitionSha256,
      revisionSha256: hash('workspace'),
    };
    const observation = await profile.execute(context);
    assert.equal(observation.status, 'PASSED');
    assert.equal(observation.report.remoteSessionOpened, false);
    assert.equal(await profile.verify(observation, context), true);
    mode = 'defect';
    const finding = await profile.execute({...context, runId: 'workspace-defect'});
    assert.equal(finding.status, 'FAILED');
    assert.equal(finding.report.status, 'WORKSPACE_MISMATCH');
    assert.equal(typeof journal.close, 'function');
  } finally {
    journal.close();
  }
});

test('workspace removal accepts only a verified absence', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'testlab-workspace-absence-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const present = await confirmWorkspaceRemoval(root);
  assert.equal(present.conclusive, true);
  assert.equal(present.cleanedUp, false);
  assert.equal(present.reason, 'PRESENT');
  const absent = await confirmWorkspaceRemoval(join(root, 'missing'));
  assert.deepEqual(absent, {cleanedUp: true, conclusive: true, reason: 'ENOENT'});
  const io = Error('stat failed');
  io.code = 'EIO';
  const inconclusive = await confirmWorkspaceRemoval(root, async () => { throw io; });
  assert.equal(inconclusive.conclusive, false);
  assert.equal(inconclusive.cleanedUp, false);
  assert.equal(inconclusive.reason, 'INCONCLUSIVE');
  const controls = await executeLocalWorkspaceControls();
  assert.equal(controls.observations.every(item => item.cleanupEvidence === 'ENOENT' || item.id === 'cleanup-incomplete'), true);
  assert.equal(controls.reports.find(report => report.id === 'contained').reason, 'CONTAINED');
});
