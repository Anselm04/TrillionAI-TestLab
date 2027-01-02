import {createHash, createPublicKey, sign, verify} from 'node:crypto';
import {formalDigest, normalizeFormalModel} from './formal-model.js';
import {NodeReviewJournal} from './node-review-journal.js';

const id = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const sha = /^[a-f0-9]{64}$/;
const projectId = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$/;
const definitive = new Set([
  'PROVEN_WITHIN_STATED_ASSUMPTIONS', 'BOUNDED_VERIFICATION_PASSED', 'DISPROVEN_WITH_COUNTEREXAMPLE'
]);
const outcomes = new Set([
  ...definitive, 'TIMED_OUT', 'INCONCLUSIVE', 'UNSUPPORTED', 'NOT_EVALUATED'
]);
const keyId = key => createHash('sha256').update(key.export({type: 'spki', format: 'der'})).digest('hex');

function requireKey(key, type) {
  if (key?.type !== type || key.asymmetricKeyType !== 'ed25519') throw Error('Enrolled Ed25519 key required');
}

// Optional versioned scope for whole-system enrollment. Legacy stand-alone
// formal receipts do not gain this authority when a catalog entry is moved.
export function normalizeFormalAssuranceScope(value){
 if(value===undefined)return undefined;
 if(!value||Object.keys(value).length!==3||typeof value.projectId!=='string'||!projectId.test(value.projectId)||
    typeof value.componentId!=='string'||!id.test(value.componentId)||
    typeof value.cycleSha256!=='string'||!sha.test(value.cycleSha256))throw Error('Invalid formal assurance scope');
 return {projectId:value.projectId,componentId:value.componentId,cycleSha256:value.cycleSha256};
}

function context(model, scope) {
  if (![scope?.runId, scope?.tenantId].every(value => typeof value === 'string' && id.test(value)) ||
      typeof scope.solverSha256 !== 'string' || !sha.test(scope.solverSha256)) {
    throw Error('Formal run, tenant and solver bindings required');
  }
  const registered = normalizeFormalModel(model);
  const assurance=normalizeFormalAssuranceScope(scope.assurance);
  return {
    runId: scope.runId, tenantId: scope.tenantId, solverSha256: scope.solverSha256, modelId: registered.id,
    revisionSha256: registered.revisionSha256, modelSha256: formalDigest(registered),
    ...(assurance===undefined?{}:{assurance})
  };
}

function signed(body, key) {
  return {body, signature: sign(null, Buffer.from(JSON.stringify(body)), key).toString('base64')};
}

function authentic(record, body, key) {
  const encoded = JSON.stringify(body);
  if (typeof record?.signature !== 'string' || !/^[A-Za-z0-9+/]{86}==$/.test(record.signature)) return false;
  const signature = Buffer.from(record.signature, 'base64');
  return signature.toString('base64') === record.signature && JSON.stringify(record.body) === encoded &&
    verify(null, Buffer.from(encoded), key, signature);
}

function workerBody(expected, report, signer) {
  if (report?.modelId !== expected.modelId || report.revisionSha256 !== expected.revisionSha256 ||
      report.modelSha256 !== expected.modelSha256 || report.tool?.librarySha256 !== expected.solverSha256 ||
      !outcomes.has(report.status)) {
    throw Error('Formal report scope mismatch');
  }
  return {schemaVersion: 1, kind: 'FORMAL_WORKER', ...expected, signer, reportSha256: formalDigest(report)};
}

function reviewerBody(expected, observed, signer, decision) {
  return {schemaVersion: 1, kind: 'FORMAL_REVIEW', ...expected, signer, decision,
    observationSha256: formalDigest(observed)};
}

export function createFormalEvidenceWorker({database, verifier, privateKey} = {}) {
  requireKey(privateKey, 'private');
  if (typeof verifier?.evaluate !== 'function') throw Error('Formal verification worker required');
  const signer = keyId(createPublicKey(privateKey));
  const journal = new NodeReviewJournal(database);
  return {
    async produce({model, scope, signal}) {
      signal?.throwIfAborted();
      const pinned = structuredClone(model);
      const expected = context(pinned, scope);
      return journal.review({expected}, async () => {
        const report = await verifier.evaluate(pinned, {signal});
        return {report, attestation: signed(workerBody(expected, report, signer), privateKey)};
      });
    },
    close: () => journal.close()
  };
}

export function createFormalEvidenceReviewer({database, verifier, workerPublicKey, privateKey} = {}) {
  requireKey(privateKey, 'private');
  requireKey(workerPublicKey, 'public');
  if (typeof verifier?.verify !== 'function') throw Error('Independent formal verifier required');
  const signer = keyId(createPublicKey(privateKey));
  const workerId = keyId(workerPublicKey);
  if (signer === workerId) throw Error('Distinct worker and reviewer keys required');
  const journal = new NodeReviewJournal(database);
  return {
    async review({model, scope, observation, signal}) {
      signal?.throwIfAborted();
      const pinned = structuredClone(model);
      const expected = context(pinned, scope);
      const observed = structuredClone(observation);
      if (!authentic(observed?.attestation, workerBody(expected, observed?.report, workerId), workerPublicKey)) {
        throw Error('Invalid signed formal observation');
      }
      return journal.review({expected, observed}, async request => {
        const reproduced = definitive.has(request.observed.report.status) &&
          await verifier.verify(pinned, request.observed.report, {signal}) === true;
        signal?.throwIfAborted();
        const decision = reproduced ? 'INDEPENDENTLY_REPRODUCED' : 'NO_INDEPENDENT_VERDICT';
        return {observation: request.observed, review: signed(reviewerBody(expected, request.observed, signer, decision), privateKey)};
      });
    },
    close: () => journal.close()
  };
}

export function verifyFormalEvidence({model, scope, bundle, workerPublicKey, reviewerPublicKey} = {}) {
  return inspectFormalEvidence({model, scope, bundle, workerPublicKey, reviewerPublicKey})?.review === 'INDEPENDENTLY_REPRODUCED';
}

export function inspectFormalEvidence({model, scope, bundle, workerPublicKey, reviewerPublicKey} = {}) {
  try {
    requireKey(workerPublicKey, 'public');
    requireKey(reviewerPublicKey, 'public');
    const workerId = keyId(workerPublicKey);
    const reviewerId = keyId(reviewerPublicKey);
    if (workerId === reviewerId) return null;
    const expected = context(model, scope);
    const observed = bundle?.observation;
    if (!authentic(observed?.attestation, workerBody(expected, observed?.report, workerId), workerPublicKey)) return null;
    const decision = bundle.review?.body?.decision;
    if (!['INDEPENDENTLY_REPRODUCED', 'NO_INDEPENDENT_VERDICT'].includes(decision) ||
        (decision === 'INDEPENDENTLY_REPRODUCED' && !definitive.has(observed.report.status)) ||
        !authentic(bundle.review, reviewerBody(expected, observed, reviewerId, decision), reviewerPublicKey)) return null;
    const status = decision === 'NO_INDEPENDENT_VERDICT' && definitive.has(observed.report.status)
      ? 'INCONCLUSIVE' : observed.report.status;
    return {status, review: decision, report: structuredClone(observed.report)};
  } catch {
    return null;
  }
}
