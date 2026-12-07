import {createHash} from 'node:crypto';
import {formalDigest, normalizeFormalModel} from './formal-model.js';
import {verifyFormalEvidence} from './formal-evidence.js';
import {createTestkubeExecutionProfile} from './testkube-execution-profile.js';

const id = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const sha = /^[a-f0-9]{64}$/;
const definitive = new Set([
  'PROVEN_WITHIN_STATED_ASSUMPTIONS', 'BOUNDED_VERIFICATION_PASSED', 'DISPROVEN_WITH_COUNTEREXAMPLE'
]);
const keyId = key => createHash('sha256').update(key.export({type: 'spki', format: 'der'})).digest('hex');

function key(keyObject) {
  return keyObject?.type === 'public' && keyObject.asymmetricKeyType === 'ed25519';
}

// A Testkube process exit establishes successful evidence collection only.
// The property verdict comes from the exact signed formal evidence bundle.
export function createFormalTestkubeProfile({
  model, tenantId, solverSha256, workloadFixtureSha256, workerPublicKey, reviewerPublicKey,
  readFormalBundle, collectWorkloadEvidence, verifyWorkloadEvidence, verifyFixture, supervisor, ...options
} = {}) {
  if (typeof tenantId !== 'string' || !id.test(tenantId) ||
      typeof solverSha256 !== 'string' || !sha.test(solverSha256) ||
      typeof workloadFixtureSha256 !== 'string' || !sha.test(workloadFixtureSha256) ||
      !key(workerPublicKey) || !key(reviewerPublicKey) || keyId(workerPublicKey) === keyId(reviewerPublicKey) ||
      [readFormalBundle, collectWorkloadEvidence, verifyWorkloadEvidence, verifyFixture].some(fn => typeof fn !== 'function') ||
      !supervisor) throw Error('Protected formal Testkube profile and independent trust roots required');
  const pinned = structuredClone(model);
  const registered = normalizeFormalModel(pinned);
  const fixtureSha256 = formalDigest({
    version: 1, workloadFixtureSha256, modelSha256: formalDigest(registered), solverSha256, tenantId,
    workerKeyId: keyId(workerPublicKey), reviewerKeyId: keyId(reviewerPublicKey)
  });
  const scope = context => ({runId: context.runId, tenantId, solverSha256});
  const validBundle = (bundle, context) => verifyFormalEvidence({
    model: pinned, scope: scope(context), bundle, workerPublicKey, reviewerPublicKey
  });
  const formalStatus = report => report?.evidence?.formal?.observation?.report?.status;
  const verdict = outcome => outcome === 'DISPROVEN_WITH_COUNTEREXAMPLE' ? 'FAILED' : 'PASSED';
  const profile = createTestkubeExecutionProfile({
    ...options, revisionSha256: registered.revisionSha256, fixtureSha256, supervisor,
    verifyFixture: (context, signal) => verifyFixture({...context, ...scope(context), workloadFixtureSha256}, signal),
    async collectEvidence(execution, context, signal) {
      if (execution.status !== 'ENGINE_REPORTED_PASS') throw Error('Formal evidence collection did not complete');
      const bound = {...context, ...scope(context)};
      const [workload, formal] = await Promise.all([
        collectWorkloadEvidence(execution, bound, signal),
        readFormalBundle(execution, bound, signal)
      ]);
      if (!validBundle(formal, context) || workload?.artifactSha256 !== formalDigest(formal)) {
        throw Error('Independent formal result or workload binding is missing');
      }
      return {...workload, formal};
    },
    async verifyEvidence({execution, evidence}, context, signal) {
      const {formal, ...workload} = evidence;
      return execution.status === 'ENGINE_REPORTED_PASS' && validBundle(formal, context) &&
        workload.artifactSha256 === formalDigest(formal) &&
        await verifyWorkloadEvidence({execution, evidence: workload}, {...context, ...scope(context)}, signal) === true;
    }
  });
  return Object.freeze({
    id: profile.id, definitionSha256: profile.definitionSha256,
    async execute(context, signal) {
      const result = await profile.execute(context, signal);
      const outcome = formalStatus(result.report);
      if (!definitive.has(outcome)) throw Error('Formal verdict unavailable');
      return {...result, formalStatus: outcome, status: verdict(outcome)};
    },
    async verify(observation, context, signal) {
      const outcome = formalStatus(observation?.report);
      if (!definitive.has(outcome) || observation.formalStatus !== outcome ||
          observation.status !== verdict(outcome)) return false;
      return profile.verify({...observation, status: 'PASSED'}, context, signal);
    }
  });
}
