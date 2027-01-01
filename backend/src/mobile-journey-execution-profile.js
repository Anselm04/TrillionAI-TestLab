import {createHash} from 'node:crypto';
import {verifyMobileAttestation, verifyMobileReview} from './signed-mobile-review.js';

const id = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$/;
const uuid = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const sha = /^[a-f0-9]{64}$/;
const valid = (value, pattern) => typeof value === 'string' && pattern.test(value);
const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');

export function verifyMobileJourneyReceipt(evidence, journalRunId, {
  signedDeviceId, buildSha256, flowSha256, workerPublicKey, reviewerPublicKey, workerKeyId,
}) {
  const {manifest, attestation, review} = evidence ?? {};
  const body = attestation?.body;
  return valid(journalRunId, uuid) && manifest?.reviewChallengeId === journalRunId && valid(manifest.runId, uuid) &&
    manifest.deviceId === signedDeviceId && manifest.buildSha256 === buildSha256 && manifest.flowSha256 === flowSha256 &&
    body?.runId === manifest.runId && body.deviceId === signedDeviceId &&
    body.buildSha256 === buildSha256 && body.flowSha256 === flowSha256 && body.journeyStatus === 'COMMAND_SUCCEEDED' &&
    body.workerKeyId === workerKeyId && body.manifestSha256 === digest(manifest) &&
    verifyMobileAttestation({attestation, workerPublicKey}) && review?.body?.decision === 'EVIDENCE_ACCEPTED' && verifyMobileReview({review, attestation, reviewerPublicKey});
}

// Both native runtimes use the same signed evidence envelope. The operator
// verifies source-to-build provenance separately from the device evidence.
export function createMobileJourneyExecutionProfile({
  profileId, testId, environmentId, revisionSha256, runtime, runtimeProfileId,
  platform, deviceId, buildSha256, flowSha256, workerPublicKey, reviewerPublicKey,
  verifyArtifactBinding, evidenceStore,
} = {}) {
  if (![profileId, testId, environmentId, runtimeProfileId, deviceId].every(value => valid(value, id)) ||
      ![revisionSha256, buildSha256, flowSha256].every(value => valid(value, sha)) ||
      !['android', 'ios'].includes(platform) || typeof runtime?.execute !== 'function' ||
      typeof verifyArtifactBinding !== 'function' || typeof evidenceStore?.verify !== 'function' ||
      ![workerPublicKey, reviewerPublicKey].every(key => key?.type === 'public' && key.asymmetricKeyType === 'ed25519')) {
    throw Error('Invalid mobile journey registration');
  }
  const fingerprint = key => createHash('sha256').update(key.export({type: 'spki', format: 'der'})).digest('hex');
  const workerKeyId = fingerprint(workerPublicKey);
  const reviewerKeyId = fingerprint(reviewerPublicKey);
  if (workerKeyId === reviewerKeyId) throw Error('Independent mobile reviewer required');
  const signedDeviceId = platform === 'ios' ? 'ios:' + deviceId : deviceId;
  const definition = {
    kind: 'mobile-journey', version: 1, testId, environmentId, revisionSha256,
    platform, deviceId, buildSha256, flowSha256, runtimeProfileId, workerKeyId, reviewerKeyId,
  };
  const definitionSha256 = digest(definition);
  const bound = context => context?.profileId === profileId && context.revisionSha256 === revisionSha256 &&
    context.definitionSha256 === definitionSha256 && valid(context.runId, uuid);
  const provenance = (context, signal) => verifyArtifactBinding({...definition, runId: context.runId}, signal);

  const signedEvidence = (evidence, runId) => verifyMobileJourneyReceipt(evidence, runId, {
    signedDeviceId, buildSha256, flowSha256, workerPublicKey, reviewerPublicKey, workerKeyId,
  });

  return Object.freeze({
    id: profileId, definitionSha256,
    async execute(context, signal) {
      if (!bound(context) || signal?.aborted || await provenance(context, signal) !== true || signal?.aborted) {
        throw Error('Mobile revision or execution context rejected');
      }
      const result = await runtime.execute({
        profileId: runtimeProfileId, platform, deviceId, journalRunId: context.runId,
        expectedBuildSha256: buildSha256, expectedFlowSha256: flowSha256,
      }, signal);
      const manifest = platform === 'ios' ? result?.manifest : result?.report?.journeyReport?.evidenceManifest;
      const report = structuredClone({manifest, attestation: result?.attestation, review: result?.review});
      if (signal?.aborted || result?.status !== 'EVIDENCE_REVIEWED' || result.report?.cleanupVerified !== true ||
          result.report?.leaseReleased !== true || !signedEvidence(report, context.runId)) {
        throw Error('Mobile evidence or cleanup unconfirmed');
      }
      return {...context, testId, environmentId, report, status: 'PASSED', evidenceId: digest(report)};
    },
    async verify(observation, context, signal) {
      if (!bound(context) || !bound(observation) || signal?.aborted || observation.runId !== context.runId ||
          observation.testId !== testId || observation.environmentId !== environmentId ||
          observation.status !== 'PASSED' || !signedEvidence(observation.report, context.runId) ||
          observation.evidenceId !== digest(observation.report) || await provenance(context, signal) !== true || signal?.aborted) {
        return false;
      }
      return await evidenceStore.verify(structuredClone(observation.report.manifest)) === true && !signal?.aborted;
    },
  });
}
