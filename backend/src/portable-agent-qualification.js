import {createHash, verify} from 'node:crypto';
import {createTraceabilityPlan, evaluateTraceability} from './requirement-traceability.js';

const id = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const repository = /^[A-Za-z0-9_.-]{1,100}\/[A-Za-z0-9_.-]{1,100}$/;
const revision = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/;
const sha = /^[a-f0-9]{64}$/;
const valid = (value, pattern) => typeof value === 'string' && pattern.test(value);
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const encoded = value => Buffer.from(JSON.stringify(value));
const maxArtifactBytes = 16384;
const checks = new Map([
 ['PA-TENANT', ['Tenant access is scoped to the approved customer', {ownReadSucceeded:true, foreignReadDenied:true, foreignRecords:0}]],
 ['PA-PROVIDER', ['Provider selection and dispatch respect authorization', {approvedDispatches:1, unapprovedDispatches:0}]],
 ['PA-BUDGET', ['Exhaustion checkpoints work and releases the lease', {checkpointCommitted:true, leaseReleased:true, excessReservations:0}]],
 ['PA-REPLAY', ['Checkpoint handoff rejects replay and stale revisions', {currentHandoffSucceeded:true, replayAccepted:false, staleRevisionAccepted:false}]],
 ['PA-CANCEL', ['Cancellation stops work and prevents late changes', {cancellationObserved:true, workerStopped:true, lateWrites:0}]],
 ['PA-ISOLATION', ['Unapproved input is blocked before execution', {admissionDenied:true, executions:0, unauthorizedWrites:0}]],
 ['PA-REPRODUCE', ['Independent runs reproduce the observed artifact', {independentRuns:2, matchingArtifactDigests:true}]],
 ['PA-EVIDENCE', ['Evidence binds the immutable revision and detects modification', {revisionBound:true, originalVerified:true, modifiedCopyRejected:true}]]
]);

export function createPortableAgentQualificationPlan({
 tenantId, taskId, qualificationId, repositoryId, baseSha, headSha, revisionSha256, environmentId
} = {}) {
 if (![tenantId, taskId, qualificationId, environmentId].every(value => valid(value, id)) ||
     !valid(repositoryId, repository) || ![baseSha, headSha].every(value => valid(value, revision)) ||
     !valid(revisionSha256, sha)) throw Error('Invalid portable qualification scope');
 const scope = {tenantId, taskId, qualificationId, repositoryId, baseSha, headSha, revisionSha256, environmentId};
 const scopeSha256 = digest(encoded(scope));
 const requirements = [];
 const tests = [];
 for (const [checkId, [title, expected]] of checks) {
  requirements.push({id: checkId, title});
  tests.push({
   id: checkId, environmentId, requirementIds: [checkId],
   definitionSha256: digest(encoded({version:1, checkId, expected, scopeSha256}))
  });
 }
 return {scope, scopeSha256, traceability: createTraceabilityPlan({revisionSha256, requirements, tests})};
}

function makeArtifact(plan, checkId, evidenceId, facts) {
 const definition = checks.get(checkId);
 if (!definition || !valid(evidenceId, id) || !facts || Object.keys(facts).length !== Object.keys(definition[1]).length) {
  throw Error('Invalid portable observation');
 }
 const normalized = {};
 for (const [name, expected] of Object.entries(definition[1])) {
  const value = facts[name];
  if (!Object.hasOwn(facts, name) ||
      (typeof expected === 'boolean' ? typeof value !== 'boolean' : !Number.isSafeInteger(value) || value < 0)) {
   throw Error('Invalid portable observation fact');
  }
  normalized[name] = value;
 }
 return encoded({domain:'testlab-portable-observation-v1', scopeSha256:plan.scopeSha256, checkId, evidenceId, facts:normalized});
}

export function encodePortableAgentObservation(scope, checkId, evidenceId, facts) {
 return makeArtifact(createPortableAgentQualificationPlan(scope), checkId, evidenceId, facts);
}

const publicKey = key => key?.type === 'public' && key.asymmetricKeyType === 'ed25519';
function signed(bytes, signature, key) {
 if (!valid(signature, /^[A-Za-z0-9+/]{86}==$/)) return false;
 const decoded = Buffer.from(signature, 'base64');
 return decoded.toString('base64') === signature && verify(null, bytes, key, decoded);
}

// The producer and independent reviewer must both attest to the same retained
// bytes. The suite derives verdicts from witnessed facts, never from an agent's
// claimed status. This module has no execution, write or provider interfaces.
export async function qualifyPortableAgentEvidence({
 scope, evidence = [], observerPublicKey, reviewerPublicKey, readArtifact
} = {}) {
 const plan = createPortableAgentQualificationPlan(scope);
 if (!Array.isArray(evidence) || evidence.length > checks.size || !publicKey(observerPublicKey) ||
     !publicKey(reviewerPublicKey) || observerPublicKey.equals(reviewerPublicKey) ||
     typeof readArtifact !== 'function') throw Error('Independent portable evidence policy required');
 const observations = [];
 const verified = new Set();
 const byCheck = new Set();
 const ids = new Set();
 const input = evidence.map(item => {
  if (!checks.has(item?.checkId) || !valid(item.evidenceId, id) || !valid(item.artifactSha256, sha) ||
      byCheck.has(item.checkId) || ids.has(item.evidenceId)) throw Error('Invalid or duplicate portable evidence');
  byCheck.add(item.checkId);
  ids.add(item.evidenceId);
  const {checkId, evidenceId, artifactSha256, observerSignature, reviewerSignature} = item;
  return {checkId, evidenceId, artifactSha256, observerSignature, reviewerSignature};
 });
 for (const item of input) {
  const {checkId, evidenceId, artifactSha256, observerSignature, reviewerSignature} = item;
  const {definitionSha256} = plan.traceability.tests.find(test => test.id === checkId);
  let status = 'INFRASTRUCTURE_ERROR';
  try {
   const artifact = await readArtifact(artifactSha256, maxArtifactBytes);
   if (!Buffer.isBuffer(artifact) || artifact.length > maxArtifactBytes) throw Error('Invalid portable evidence bytes');
   const bytes = Buffer.from(artifact);
   if (digest(bytes) !== artifactSha256 || !signed(bytes, observerSignature, observerPublicKey) ||
       !signed(bytes, reviewerSignature, reviewerPublicKey)) throw Error('Portable evidence integrity mismatch');
   const {facts} = JSON.parse(bytes.toString('utf8'));
   if (!bytes.equals(makeArtifact(plan, checkId, evidenceId, facts))) throw Error('Portable evidence context mismatch');
   status = Object.entries(checks.get(checkId)[1]).every(([field, expected]) => facts[field] === expected)
    ? 'PASSED' : 'FAILED';
   verified.add(evidenceId);
  } catch {
   // Missing, tampered or unreviewed evidence remains unverified.
  }
  observations.push({
   testId: checkId, evidenceId, revisionSha256: plan.scope.revisionSha256,
   definitionSha256, environmentId: plan.scope.environmentId, status
  });
 }
 const report = await evaluateTraceability({
  plan: plan.traceability, observations, verifyObservation: observation => verified.has(observation.evidenceId)
 });
 return {...report, scope:plan.scope, scopeSha256:plan.scopeSha256};
}
