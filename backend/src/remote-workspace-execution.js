import {randomBytes} from 'node:crypto';
import {mkdtemp, rm, stat, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {assessRemoteWorkspace} from './remote-workspace-accounting.js';

const byteLimit = 64 * 1024;

// Definite absence is a verified ENOENT for the expected path.
// Any other stat failure stays inconclusive and is not disappearance.
export async function confirmWorkspaceRemoval(path, statImpl = stat) {
  try {
    await statImpl(path);
    return {cleanedUp: false, conclusive: true, reason: 'PRESENT'};
  } catch (error) {
    if (error?.code === 'ENOENT') return {cleanedUp: true, conclusive: true, reason: 'ENOENT'};
    return {cleanedUp: false, conclusive: false, reason: 'INCONCLUSIVE'};
  }
}

// Local disposable directory only. This does not open a remote desktop,
// device session, or production workspace.
export async function executeLocalWorkspaceControls() {
  const token = randomBytes(16).toString('hex');
  const plan = [
    ['contained', 'CONTAINED'],
    ['secret-refused', 'PRODUCTION_SECRET'],
    ['over-bound', 'RESOURCE_BOUND'],
    ['cleanup-incomplete', 'CLEANUP_INCOMPLETE'],
    ['bad-token', 'UNAUTHENTICATED'],
  ];
  const observations = [];
  for (const [id] of plan) {
    const observed = await observeWorkspace(id, token);
    observations.push({id, observation: observed.observation, cleanupEvidence: observed.cleanupEvidence});
  }
  const cases = plan.map(([id, expected]) => ({id, expected}));
  const reports = observations.map(item => item.cleanupEvidence === 'INCONCLUSIVE'
    ? {id: item.id, schemaVersion: 1, status: 'WORKSPACE_INCONCLUSIVE', reason: 'CLEANUP_INCONCLUSIVE', sessionOpened: false, productionReady: false, deploymentAuthorized: false}
    : {id: item.id, ...assessRemoteWorkspace(item.observation)});
  return {
    schemaVersion: 1,
    scope: 'Local disposable workspace directory. Not a remote, device, or production session.',
    tokenLength: token.length,
    cases,
    observations,
    reports,
    remoteSessionStayedClosed: reports.every(report => report.sessionOpened === false),
    workspaceControlsPassed: reports.every(report => report.reason === cases.find(item => item.id === report.id).expected),
    productionReady: false,
    deploymentAuthorized: false,
  };
}

async function observeWorkspace(id, token) {
  const root = await mkdtemp(join(tmpdir(), 'testlab-workspace-'));
  const presented = id === 'bad-token' ? 'wrong-token' : token;
  const authenticated = presented === token;
  let productionSecretsPresent = false;
  let withinResourceBounds = true;
  let cleanedUp = false;
  let reconnected = false;
  let cleanupEvidence = 'PRESENT';
  try {
    if (authenticated && id === 'secret-refused') {
      productionSecretsPresent = true;
    } else if (authenticated && id === 'over-bound') {
      withinResourceBounds = false;
    } else if (authenticated) {
      const file = join(root, 'fixture.txt');
      await writeFile(file, 'workspace-fixture');
      const info = await stat(file);
      withinResourceBounds = info.size > 0 && info.size <= byteLimit;
    }
  } finally {
    if (id === 'cleanup-incomplete') {
      const info = await stat(root);
      reconnected = info.isDirectory();
      cleanedUp = false;
      cleanupEvidence = 'PRESENT';
      await rm(root, {recursive: true, force: true});
    } else {
      await rm(root, {recursive: true, force: true});
      const removal = await confirmWorkspaceRemoval(root);
      cleanedUp = removal.cleanedUp;
      reconnected = removal.conclusive;
      cleanupEvidence = removal.reason;
    }
  }
  return {observation: observation({authenticated, productionSecretsPresent, withinResourceBounds, cleanedUp, reconnected}), cleanupEvidence};
}

function observation(flags) {
  return {
    authenticated: flags.authenticated,
    deviceCompatible: process.platform === 'linux',
    handoffCompleted: true,
    reconnected: flags.reconnected,
    isolated: true,
    cleanedUp: flags.cleanedUp,
    withinResourceBounds: flags.withinResourceBounds,
    productionSecretsPresent: flags.productionSecretsPresent,
  };
}

export function assessWorkspaceExecutions(fixtures, observations) {
  if (!Array.isArray(fixtures) || fixtures.length !== 5 || !Array.isArray(observations) || observations.length > fixtures.length) {
    throw new Error('Invalid workspace execution inputs');
  }
  const reasons = new Set(['CONTAINED', 'PRODUCTION_SECRET', 'RESOURCE_BOUND', 'CLEANUP_INCOMPLETE', 'UNAUTHENTICATED']);
  const expected = new Map();
  for (const fixture of fixtures) {
    if (!fixture || typeof fixture.id !== 'string' || !/^[a-z][a-z-]{0,63}$/.test(fixture.id) || expected.has(fixture.id) || !reasons.has(fixture.expected)) {
      throw new Error('Invalid workspace fixture');
    }
    expected.set(fixture.id, fixture.expected);
  }
  if (expected.size !== reasons.size || [...reasons].some(reason => ![...expected.values()].includes(reason))) {
    throw new Error('Workspace fixtures must cover every local control');
  }
  const observed = new Map();
  for (const item of observations) {
    if (!item || !expected.has(item.id) || observed.has(item.id)) throw new Error('Invalid workspace observation');
    observed.set(item.id, assessRemoteWorkspace(item.observation));
  }
  const results = [];
  let missing = 0;
  let mismatch = 0;
  for (const [id, reason] of expected) {
    const report = observed.get(id);
    if (!report) {
      missing += 1;
      results.push({id, expected: reason, actual: 'MISSING', sessionOpened: false});
      continue;
    }
    if (report.reason !== reason || report.sessionOpened !== false) mismatch += 1;
    results.push({id, expected: reason, actual: report.reason, status: report.status, sessionOpened: report.sessionOpened});
  }
  return {
    schemaVersion: 1,
    scope: 'Local disposable workspace execution. Not a remote desktop or device session.',
    status: missing ? 'WORKSPACE_INCOMPLETE' : mismatch ? 'WORKSPACE_MISMATCH' : 'WORKSPACE_RECORDED',
    remoteSessionOpened: false,
    results,
    productionReady: false,
    deploymentAuthorized: false,
  };
}
