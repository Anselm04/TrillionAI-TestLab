import {reviewedTap,guestEvidence} from './fixtures/reviewed-tap.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp, realpath, mkdir, rm, readFile, stat} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createHash, generateKeyPairSync, randomUUID} from 'node:crypto';
import {SubmissionAdmission} from '../src/submission-admission.js';
import {admitAndStageSubmission} from '../src/submission-intake.js';
import {prepareSubmittedNodeExecution, reviewSubmittedNodeExecution} from '../src/submitted-review-workflow.js';
import {makeObservation, sealReport} from '../src/evidence.js';

async function fixture(t) {
  const base = await realpath(await mkdtemp(join(tmpdir(), 'testlab-submitted-review-')));
  const names = ['intake', 'worker', 'reviewer', 'scratch', 'controller', 'snapshot', 'report', 'bundle'];
  const roots = Object.fromEntries(names.map(name => [name, join(base, name)]));
  for (const root of Object.values(roots)) await mkdir(root, {mode: 0o700});
  const admission = new SubmissionAdmission(join(base, 'admission.sqlite'));
  t.after(async () => { admission.close(); await rm(base, {recursive: true, force: true}); });
  const payload = Buffer.from('verified customer test');
  const tenantId = 'tenant-a';
  const row = await admitAndStageSubmission({
    admission, root: roots.intake, tenantId,
    entries: [{path: 'test/example.test.js', type: 'file', bytes: payload.length, sha256: createHash('sha256').update(payload).digest('hex')}],
    readChunks: async function* () { yield payload; },
  });
  const guest = role => ({
    kernel: `/${role}/kernel`, initrd: `/${role}/initrd`,
    kernelSha256: 'a'.repeat(64), initrdSha256: 'b'.repeat(64),
  });
  return {admission, roots, row, payload, tenantId, guest, base};
}

function reviewedReport(profile, status) {
  const observation = makeObservation({
    checkId: 'node-built-in-tests',
    command: 'node --test --test-reporter=tap',
    runnerResult: reviewedTap(status),
    environment: {
      engine: 'qemu-node-v1', kernelSha256: profile.kernelSha256, initrdSha256: profile.initrdSha256,
      acceleration: 'tcg', network: 'none', sourceReadOnly: true, childUid: 1000, memoryMiB: 1024, cpus: 1,
      nodeVersion: 'v22.24.0',
    },
  });
  return sealReport({
    id: randomUUID(), project: profile.project, sourceRevision: {sha: profile.revisionSha256}, status,
    observations: [observation],evidence:guestEvidence(observation,profile),
    execution: {
      engine: 'qemu-node-v1', kernelSha256: profile.kernelSha256, initrdSha256: profile.initrdSha256,
      cleanupVerified: true, network: 'disabled', readOnly: true, resourceLimits: true,
    },
    snapshotCleanupVerified: true, productionReady: false,
  });
}

function reviewInput(f, workerKey, reviewerKey, executeWorker, executeReviewer, checkCapacity = async () => true) {
  return {
    admission: f.admission, tenantId: f.tenantId, submissionId: f.row.id,
    intakeRoot: f.roots.intake, workerRoot: f.roots.worker, reviewerRoot: f.roots.reviewer, scratchRoot: f.roots.scratch,
    workerGuest: f.guest('worker'), reviewerGuest: f.guest('reviewer'),
    workerPrivateKey: workerKey, reviewerPrivateKey: reviewerKey,
    workerDatabase: join(f.base, 'worker.sqlite'), journalDatabase: join(f.base, 'journal.sqlite'),
    bundleRoot: f.roots.bundle, controllerWorkspace: f.roots.controller,
    controllerSnapshot: f.roots.snapshot, controllerReport: f.roots.report,
    executeWorker, executeReviewer, checkCapacity,
  };
}

test('staged intake is copied to separate workspaces and bound to one execution request', async t => {
  const f = await fixture(t);
  const runId = randomUUID();
  const prepared = await prepareSubmittedNodeExecution({
    admission: f.admission, tenantId: f.tenantId, submissionId: f.row.id, runId,
    intakeRoot: f.roots.intake, workerRoot: f.roots.worker, reviewerRoot: f.roots.reviewer, scratchRoot: f.roots.scratch,
    workerGuest: f.guest('worker'), reviewerGuest: f.guest('reviewer'), checkCapacity: async () => true,
  });
  assert.equal(prepared.productionReady, false);
  assert.equal(prepared.deploymentAuthorized, false);
  assert.equal(prepared.context.runId, runId);
  assert.equal(prepared.context.revisionSha256, f.row.revisionSha256);
  assert.equal(prepared.context.definitionSha256, prepared.definitionSha256);
  assert.equal(prepared.workerProfile.kernel, '/worker/kernel');
  assert.equal(prepared.reviewerProfile.kernel, '/reviewer/kernel');
  assert.deepEqual(await readFile(join(f.roots.worker, f.row.stagedId, 'test/example.test.js')), f.payload);
  assert.deepEqual(await readFile(join(f.roots.reviewer, f.row.stagedId, 'test/example.test.js')), f.payload);
  assert.equal((await stat(join(f.roots.worker, f.row.stagedId, 'test/example.test.js'))).mode & 0o777, 0o400);
});

test('mismatched guests, shared workspaces and a lost reviewer copy do not publish an execution binding', async t => {
  const f = await fixture(t);
  const common = {
    admission: f.admission, tenantId: f.tenantId, submissionId: f.row.id, runId: randomUUID(),
    intakeRoot: f.roots.intake, workerRoot: f.roots.worker, reviewerRoot: f.roots.reviewer, scratchRoot: f.roots.scratch,
    checkCapacity: async () => true,
  };
  await assert.rejects(prepareSubmittedNodeExecution({
    ...common, workerGuest: f.guest('worker'), reviewerGuest: {...f.guest('reviewer'), kernelSha256: 'c'.repeat(64)},
  }), /Guest policy mismatch/);
  await assert.rejects(prepareSubmittedNodeExecution({
    ...common, workerRoot: f.roots.worker, reviewerRoot: f.roots.worker,
    workerGuest: f.guest('worker'), reviewerGuest: f.guest('reviewer'),
  }), /Separate worker and reviewer/);
  let calls = 0;
  await assert.rejects(prepareSubmittedNodeExecution({
    ...common, workerGuest: f.guest('worker'), reviewerGuest: f.guest('reviewer'),
    checkCapacity: async () => ++calls < 3,
  }), /Provisioning capacity unavailable/);
  await assert.rejects(stat(join(f.roots.reviewer, f.row.stagedId)), e => e.code === 'ENOENT');
  const controller = new AbortController();
  controller.abort();
  await assert.rejects(prepareSubmittedNodeExecution({
    ...common, workerRoot: join(f.roots.worker, 'later'), reviewerRoot: join(f.roots.reviewer, 'later'),
    workerGuest: f.guest('worker'), reviewerGuest: f.guest('reviewer'), signal: controller.signal,
  }), e => e.name === 'AbortError');
});

test('a failed staged submission is independently reviewed and retested without deployment authority', async t => {
  const f = await fixture(t);
  const worker = generateKeyPairSync('ed25519');
  const reviewer = generateKeyPairSync('ed25519');
  let workerRuns = 0, reviewerRuns = 0;
  const reviewed = await reviewSubmittedNodeExecution(reviewInput(
    f, worker.privateKey, reviewer.privateKey,
    async profile => { workerRuns++; return reviewedReport(profile, 'FAILED'); },
    async profile => { reviewerRuns++; return reviewedReport(profile, 'FAILED'); },
  ));
  assert.equal(reviewed.productionReady, false);
  assert.equal(reviewed.deploymentAuthorized, false);
  assert.equal(reviewed.job.state, 'VERIFIED');
  assert.equal(reviewed.job.result.observation.status, 'FAILED');
  assert.equal(reviewed.bundle.review.body.decision, 'EVIDENCE_ACCEPTED');
  assert.equal(reviewed.bundle.review.body.status, 'FAILED');
  assert.equal(reviewed.bundle.review.body.productionReady, false);
  assert.equal(reviewed.bundle.review.body.deploymentAuthorized, false);
  assert.notEqual(reviewed.bundle.report.id, reviewed.bundle.independent.id);
  assert.equal(reviewed.retest.status, 'SCHEDULED');
  assert.equal(reviewed.retest.attempt, 1);
  assert.equal(reviewed.retest.job.state, 'VERIFIED');
  assert.equal(reviewed.retest.job.result.observation.status, 'FAILED');
  assert.equal(workerRuns, 2);
  assert.equal(reviewerRuns, 2);
});

test('a passing review is kept and a same-revision failure retest is refused', async t => {
  const f = await fixture(t);
  const worker = generateKeyPairSync('ed25519');
  const reviewer = generateKeyPairSync('ed25519');
  let reviewerRuns = 0;
  const reviewed = await reviewSubmittedNodeExecution(reviewInput(
    f, worker.privateKey, reviewer.privateKey,
    async profile => reviewedReport(profile, 'PASSED'),
    async profile => { reviewerRuns++; return reviewedReport(profile, 'PASSED'); },
  ));
  assert.equal(reviewed.job.state, 'VERIFIED');
  assert.equal(reviewed.job.result.observation.status, 'PASSED');
  assert.equal(reviewed.bundle.review.body.decision, 'EVIDENCE_ACCEPTED');
  assert.equal(reviewed.retest.status, 'NOT_ELIGIBLE');
  assert.equal(reviewed.retest.job, null);
  assert.equal(reviewerRuns, 1);
  assert.equal(reviewed.productionReady, false);
});

test('reviewer disagreement, a shared signing key and lost capacity do not publish a reviewed retest', async t => {
  const f = await fixture(t);
  const worker = generateKeyPairSync('ed25519');
  const reviewer = generateKeyPairSync('ed25519');
  let workerRuns = 0, reviewerRuns = 0;
  const disagreed = await reviewSubmittedNodeExecution(reviewInput(
    f, worker.privateKey, reviewer.privateKey,
    async profile => { workerRuns++; return reviewedReport(profile, 'FAILED'); },
    async profile => { reviewerRuns++; return reviewedReport(profile, 'PASSED'); },
  ));
  assert.equal(disagreed.job.state, 'BLOCKED');
  assert.equal(disagreed.retest.status, 'NOT_ELIGIBLE');
  assert.equal(workerRuns, 1);
  assert.equal(reviewerRuns, 1);
  await assert.rejects(reviewSubmittedNodeExecution(reviewInput(
    f, worker.privateKey, worker.privateKey,
    async () => assert.fail('shared key executed'),
    async () => assert.fail('shared key reviewed'),
  )), /Independent authorities required/);
  const later = await fixture(t);
  const workerProject = join(later.roots.worker, later.row.stagedId);
  const reviewerProject = join(later.roots.reviewer, later.row.stagedId);
  const paused = await reviewSubmittedNodeExecution(reviewInput(
    later, worker.privateKey, reviewer.privateKey,
    async () => assert.fail('paused execution started'),
    async () => assert.fail('paused review started'),
    async () => {
      try {
        await stat(workerProject);
        await stat(reviewerProject);
        return false;
      } catch (error) {
        if (error.code === 'ENOENT') return true;
        throw error;
      }
    },
  ));
  assert.equal(paused.job.status, 'PAUSED');
  assert.equal(paused.bundle, null);
  assert.equal(paused.retest.status, 'NOT_ELIGIBLE');
  assert.equal(paused.productionReady, false);
});
