import {createPublicKey, randomUUID} from 'node:crypto';
import {isAbsolute} from 'node:path';
import {assembleSubmissionProfiles} from './submission-profile-assembly.js';
import {provisionSubmissionProject} from './submission-worker-provision.js';
import {resolveSubmissionExecution} from './submission-execution-gate.js';
import {createNodeWorkerExecution} from './node-worker-execution.js';
import {createDurableNodeWorker} from './node-worker-journal.js';
import {createNodeProfileRuntime} from './node-profile-runtime.js';
import {nodeKeyId, reviewNodeReport} from './node-execution-review.js';
import {DurableExecution} from './durable-execution.js';

const digest = /^[a-f0-9]{64}$/;
const absolute = path => typeof path === 'string' && path.startsWith('/') && !/[\r\n,=\0]/.test(path) &&
  path.split('/').slice(1).every(part => part && part !== '.' && part !== '..');

function guestPolicy(guest) {
  if (!absolute(guest?.kernel) || !absolute(guest?.initrd) || guest.kernel === guest.initrd ||
      !digest.test(guest.kernelSha256 ?? '') || !digest.test(guest.initrdSha256 ?? '')) {
    throw Error('Protected guest paths required');
  }
  return {
    kernelSha256: guest.kernelSha256,
    initrdSha256: guest.initrdSha256,
    acceleration: guest.acceleration ?? 'tcg',
    testTimeoutMs: guest.testTimeoutMs ?? 30000,
  };
}

function privateKey(key, label) {
  if (key?.type !== 'private' || key.asymmetricKeyType !== 'ed25519') throw Error(label + ' Ed25519 key required');
  return key;
}

// Operator preparation only. This copies one staged submission into two private
// workspaces and binds the execution request. It does not boot a guest, review
// evidence, or authorize deployment.
export async function prepareSubmittedNodeExecution({
  admission, tenantId, submissionId, runId, intakeRoot, workerRoot, reviewerRoot, scratchRoot,
  workerGuest, reviewerGuest, checkCapacity, signal,
} = {}) {
  signal?.throwIfAborted();
  if (workerRoot === reviewerRoot) throw Error('Separate worker and reviewer workspaces required');
  const worker = guestPolicy(workerGuest);
  const reviewer = guestPolicy(reviewerGuest);
  if (worker.kernelSha256 !== reviewer.kernelSha256 || worker.initrdSha256 !== reviewer.initrdSha256 ||
      worker.acceleration !== reviewer.acceleration || worker.testTimeoutMs !== reviewer.testTimeoutMs ||
      workerGuest.kernel === reviewerGuest.kernel || workerGuest.initrd === reviewerGuest.initrd) {
    throw Error('Guest policy mismatch');
  }
  const provision = workspaceRoot => provisionSubmissionProject({
    admission, tenantId, submissionId, intakeRoot, workspaceRoot, scratchRoot,
    guestPolicy: worker, checkCapacity, signal,
  });
  const workerApproval = await provision(workerRoot);
  signal?.throwIfAborted();
  const reviewerApproval = await provision(reviewerRoot);
  const assembled = assembleSubmissionProfiles({workerApproval, reviewerApproval, workerGuest, reviewerGuest});
  const context = await resolveSubmissionExecution({
    admission, tenantId, submissionId, runId, signal,
    resolveApprovedProfile: async () => assembled.approval,
  });
  if (context.definitionSha256 !== assembled.definitionSha256 ||
      context.revisionSha256 !== workerApproval.profile.revisionSha256 ||
      context.profileId !== assembled.controllerProfile.id) {
    throw Error('Submitted execution binding rejected');
  }
  return Object.freeze({
    ...assembled, context, productionReady: false, deploymentAuthorized: false,
  });
}

function absoluteFile(path, label) {
  if (typeof path !== 'string' || !isAbsolute(path)) throw Error(label + ' path required');
  return path;
}

// Operator composition. The caller supplies the worker and reviewer executors.
// This does not boot a guest, accept a customer upload, or authorize deployment.
// A failed reviewed observation can be retested once through the durable journal.
// A passing observation is not eligible for that retest.
export async function reviewSubmittedNodeExecution({
  admission, tenantId, submissionId, intakeRoot, workerRoot, reviewerRoot, scratchRoot,
  workerGuest, reviewerGuest, workerPrivateKey, reviewerPrivateKey,
  workerDatabase, journalDatabase, bundleRoot, controllerWorkspace, controllerSnapshot, controllerReport,
  executeWorker, executeReviewer, checkCapacity, signal,
} = {}) {
  signal?.throwIfAborted();
  const workerKey = privateKey(workerPrivateKey, 'Worker');
  const reviewerKey = privateKey(reviewerPrivateKey, 'Reviewer');
  if (nodeKeyId(workerKey) === nodeKeyId(reviewerKey)) throw Error('Independent authorities required');
  if (typeof executeWorker !== 'function' || typeof executeReviewer !== 'function') throw Error('Separate worker and reviewer executors required');
  for (const [path, label] of [
    [workerDatabase, 'Worker journal'], [journalDatabase, 'Execution journal'], [bundleRoot, 'Evidence bundle'],
    [controllerWorkspace, 'Controller workspace'], [controllerSnapshot, 'Controller snapshot'], [controllerReport, 'Controller report'],
  ]) absoluteFile(path, label);
  const prepared = await prepareSubmittedNodeExecution({
    admission, tenantId, submissionId, runId: randomUUID(), intakeRoot, workerRoot, reviewerRoot, scratchRoot,
    workerGuest, reviewerGuest, checkCapacity, signal,
  });
  const workerPublicKey = createPublicKey(workerKey);
  const reviewerPublicKey = createPublicKey(reviewerKey);
  const durableWorker = createDurableNodeWorker({
    database: workerDatabase,
    execute: createNodeWorkerExecution({
      profiles: [prepared.workerProfile], workerPrivateKey: workerKey,
      execute: (profile, execSignal) => executeWorker(profile, execSignal),
    }),
  });
  let journal;
  try {
    const dispatchWorker = (expected, execSignal) => durableWorker.execute(expected, execSignal);
    dispatchWorker.lookup = expected => durableWorker.lookup(expected);
    const runtime = await createNodeProfileRuntime({
      profiles: [prepared.controllerProfile],
      workspaceRoot: controllerWorkspace, snapshotRoot: controllerSnapshot, reportRoot: controllerReport, bundleRoot,
      workerPublicKey, reviewerPublicKey, dispatchWorker, checkCapacity,
      review: (request, reviewSignal) => reviewNodeReport({
        ...request, profile: prepared.reviewerProfile, workerPublicKey, reviewerPrivateKey: reviewerKey, signal: reviewSignal,
        rerun: (_context, rerunSignal) => executeReviewer(structuredClone(prepared.reviewerProfile), rerunSignal),
      }),
    });
    journal = new DurableExecution(journalDatabase, {profiles: runtime.profiles});
    const queued = journal.submit({
      profileId: prepared.controllerProfile.id,
      revisionSha256: prepared.context.revisionSha256,
      expectedDefinitionSha256: prepared.definitionSha256,
    });
    const job = await journal.runNext({checkCapacity, signal, expectedRunId: queued.runId});
    let bundle = null;
    if (job?.runId) {
      try { bundle = await runtime.readBundle(job.runId); } catch { bundle = null; }
    }
    let retest = {status: job?.state === 'VERIFIED' ? 'NOT_RECORDED' : 'NOT_ELIGIBLE', job: null};
    if (job?.state === 'VERIFIED') {
      const scheduled = await journal.scheduleRetest({
        parentRunId: job.runId, maxAttempts: 2, signal,
        verifyStoredObservation: (observation, context) => runtime.verifyStored(observation, context),
      });
      if (scheduled.status === 'SCHEDULED') {
        retest = {
          status: scheduled.status, attempt: scheduled.attempt, rootId: scheduled.rootId,
          job: await journal.runNext({checkCapacity, signal, expectedRunId: scheduled.runId}),
        };
      } else retest = {status: scheduled.status, job: null};
    }
    return Object.freeze({
      profileId: prepared.controllerProfile.id,
      definitionSha256: prepared.definitionSha256,
      revisionSha256: prepared.context.revisionSha256,
      job, bundle, retest,
      productionReady: false, deploymentAuthorized: false,
    });
  } finally {
    journal?.close();
    durableWorker.close();
  }
}
