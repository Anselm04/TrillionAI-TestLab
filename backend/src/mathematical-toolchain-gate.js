import {createHash, createPublicKey, sign as ed25519Sign, verify} from 'node:crypto';
import {formalDigest, normalizeFormalModel} from './formal-model.js';
import {createFormalVerifier} from './formal-verification.js';
import {testlabSafetyModel, testlabSafetyProperties, testlabSafetyRequirement} from './testlab-safety-models.js';

const sha = /^[0-9a-f]{64}$/;
const environmentId = /^[a-z0-9][a-z0-9-]{0,63}$/;
const signaturePattern = /^[A-Za-z0-9+/]{86}==$/;
export const MODEL_ASSUMPTION = 'Claims apply to the registered finite Boolean model, not to implementation conformance.';

// Adapters named here exist only when this repository can execute them.
// NOT_IMPLEMENTED is not a waiver and cannot be signed into a pass.
export const MATHEMATICAL_TOOLS = Object.freeze([
  Object.freeze({id: 'isabelle-hol', name: 'Isabelle/HOL', adapter: 'ISABELLE_AUTHORIZATION_INVARIANT', classes: Object.freeze(['THEOREM_PROVING', 'REFINEMENT'])}),
  Object.freeze({id: 'sel4-l4v', name: 'seL4/l4v', adapter: 'NOT_IMPLEMENTED', classes: Object.freeze(['REFINEMENT', 'SOURCE_TO_BINARY'])}),
  Object.freeze({id: 'tla-tlc', name: 'TLA+/TLC', adapter: 'TLC_FINITE_BOUNDED_SAFETY', classes: Object.freeze(['TEMPORAL', 'CONCURRENCY', 'BOUNDED_MODEL_CHECKING'])}),
  Object.freeze({id: 'lean', name: 'Lean', adapter: 'LEAN_COMPILED_THEOREM', classes: Object.freeze(['THEOREM_PROVING'])}),
  Object.freeze({id: 'rocq', name: 'Rocq', adapter: 'COQ_COMPILED_EQUALITY', classes: Object.freeze(['THEOREM_PROVING', 'PROOF_COMPOSITION'])}),
  Object.freeze({id: 'dafny', name: 'Dafny', adapter: 'DAFNY_METHOD_POSTCONDITION', classes: Object.freeze(['FUNCTIONAL_CORRECTNESS', 'IMPLEMENTATION_LINKED'])}),
  Object.freeze({id: 'verus', name: 'Verus', adapter: 'VERUS_FUNCTION_POSTCONDITION', classes: Object.freeze(['MEMORY_SAFETY', 'FUNCTIONAL_CORRECTNESS'])}),
  Object.freeze({id: 'kani', name: 'Kani', adapter: 'KANI_BOUNDED_RUST_ASSERTION', classes: Object.freeze(['MEMORY_SAFETY', 'BOUNDED_VERIFICATION'])}),
  Object.freeze({id: 'cbmc', name: 'CBMC', adapter: 'CBMC_BOUNDED_C_ASSERTION', classes: Object.freeze(['MEMORY_SAFETY', 'BOUNDED_VERIFICATION'])}),
  Object.freeze({id: 'z3', name: 'Z3', adapter: 'Z3_QF_UF_BOUNDED_SAFETY', classes: Object.freeze(['BOUNDED_SMT'])})
]);

const trustFields = new Set(['currentSourceSha256', 'workerPublicKey', 'reviewerPublicKey', 'z3']);
const bundleFields = new Set([
  'propertyId', 'toolId', 'model', 'sourceSha256', 'environmentId', 'reviewerEnvironmentId',
  'assumptions', 'solverSha256', 'claimedStatus', 'worker', 'review'
]);
const bypassFields = new Set([
  'bypass', 'skip', 'skipVerification', 'override', 'waive', 'releaseAuthorized',
  'secureAuthorization', 'assumeQualified', 'qualificationOverride'
]);

const keyId = key => createHash('sha256').update(key.export({type: 'spki', format: 'der'})).digest('hex');
const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');

function requireKey(key, type) {
  if (key?.type !== type || key.asymmetricKeyType !== 'ed25519') throw Error('Enrolled Ed25519 key required');
}

function closed(reason, extra = {}) {
  return {
    schemaVersion: 2, ...extra, status: 'FAIL_CLOSED', reason, releaseAuthorized: false,
    deploymentAuthorized: false, productionReady: false, implementationLinked: false,
    externalReleaseAuthorization: 'TRILLIONOS_SECURITY_REQUIRED', secureRepositoryModified: false,
    fv07: 'RESERVED'
  };
}

function rejectUnknown(value, allowed) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw Error('Verification bypass rejected');
  for (const key of Object.keys(value)) {
    if (bypassFields.has(key) || !allowed.has(key)) throw Error('Verification bypass rejected');
  }
}

function authentic(record, body, key) {
  const encoded = JSON.stringify(body);
  if (typeof record?.signature !== 'string' || !signaturePattern.test(record.signature)) return false;
  const signature = Buffer.from(record.signature, 'base64');
  return signature.toString('base64') === record.signature && JSON.stringify(record.body) === encoded &&
    verify(null, Buffer.from(encoded), key, signature);
}

function workerBody(fields) {
  return {
    schemaVersion: 1, kind: 'MATHEMATICAL_WORKER', propertyId: fields.propertyId, toolId: fields.toolId,
    sourceSha256: fields.sourceSha256, environmentId: fields.environmentId, solverSha256: fields.solverSha256,
    modelSha256: fields.modelSha256, assumptionSha256: fields.assumptionSha256, status: fields.status,
    signer: fields.signer
  };
}

function reviewBody(fields) {
  return {
    schemaVersion: 1, kind: 'MATHEMATICAL_REVIEW', propertyId: fields.propertyId, toolId: fields.toolId,
    sourceSha256: fields.sourceSha256, environmentId: fields.environmentId,
    reviewerEnvironmentId: fields.reviewerEnvironmentId, solverSha256: fields.solverSha256,
    modelSha256: fields.modelSha256, assumptionSha256: fields.assumptionSha256,
    workerSigner: fields.workerSigner, observationSha256: fields.observationSha256,
    decision: fields.decision, signer: fields.signer
  };
}

function sign(body, privateKey) {
  return {body, signature: ed25519Sign(null, Buffer.from(JSON.stringify(body)), privateKey).toString('base64')};
}

export function mathematicalAssuranceGaps() {
  return [
    {id: 'MATH-TOOLCHAIN', status: 'FAIL_CLOSED'},
    ...MATHEMATICAL_TOOLS.map(tool => ({id: 'FV-TOOL-' + tool.id.toUpperCase(), status: 'NOT_QUALIFIED'})),
    ...testlabSafetyProperties.map(property => ({id: testlabSafetyRequirement(property), status: 'EVIDENCE_REQUIRED'})),
    {id: 'EXTERNAL_RELEASE_AUTHORIZATION', status: 'TRILLIONOS_SECURITY_REQUIRED'}
  ];
}

export function describeMathematicalToolchain() {
  return MATHEMATICAL_TOOLS.map(tool => ({
    id: tool.id, name: tool.name, adapter: tool.adapter, classes: [...tool.classes],
    qualification: 'NOT_QUALIFIED',
    reason: tool.adapter === 'NOT_IMPLEMENTED' ? 'ADAPTER_NOT_IMPLEMENTED' : 'NOT_EXECUTED_IN_THIS_DESCRIPTION',
    proof: 'NOT_A_PROOF', implementationLinked: false
  }));
}

export function signMathematicalEvidence({privateKey, role, fields} = {}) {
  requireKey(privateKey, 'private');
  const signer = keyId(createPublicKey(privateKey));
  if (role === 'worker') return sign(workerBody({...fields, signer}), privateKey);
  if (role === 'review') return sign(reviewBody({...fields, signer}), privateKey);
  throw Error('Unknown mathematical evidence role');
}

function assumptionDigest(assumptions) {
  if (!Array.isArray(assumptions) || assumptions.length < 1 || assumptions.length > 6 ||
      assumptions.some(item => typeof item !== 'string' || item.length < 12 || item.length > 240) ||
      !assumptions.includes(MODEL_ASSUMPTION)) return null;
  return digest(assumptions);
}

function toolchainReport() {
  return MATHEMATICAL_TOOLS.map(tool => ({
    id: tool.id, adapter: tool.adapter, qualification: 'NOT_QUALIFIED',
    reason: tool.adapter === 'NOT_IMPLEMENTED' ? 'ADAPTER_NOT_IMPLEMENTED' : 'NOT_EXECUTED_IN_THIS_GATE',
    classes: [...tool.classes]
  }));
}

export async function evaluateMathematicalToolchain({bundles, trust} = {}) {
  rejectUnknown(trust, trustFields);
  if (!Array.isArray(bundles) || bundles.length > testlabSafetyProperties.length) throw Error('Invalid mathematical evidence');
  for (const bundle of bundles) rejectUnknown(bundle, bundleFields);
  bundles = structuredClone(bundles);
  trust = {...trust, z3: structuredClone(trust.z3)};
  requireKey(trust.workerPublicKey, 'public');
  requireKey(trust.reviewerPublicKey, 'public');
  const workerSigner = keyId(trust.workerPublicKey);
  const reviewerSigner = keyId(trust.reviewerPublicKey);
  if (workerSigner === reviewerSigner) throw Error('Distinct worker and reviewer keys required');
  if (typeof trust.currentSourceSha256 !== 'string' || !sha.test(trust.currentSourceSha256)) {
    throw Error('Current source digest required');
  }
  const seen = new Set();
  const properties = [];
  for (const bundle of bundles) {
    if (!testlabSafetyProperties.includes(bundle.propertyId) || seen.has(bundle.propertyId)) {
      throw Error('Invalid mathematical property evidence');
    }
    seen.add(bundle.propertyId);
    properties.push(await judgeProperty(bundle, trust, workerSigner, reviewerSigner));
  }
  for (const propertyId of testlabSafetyProperties) {
    if (!seen.has(propertyId)) properties.push({propertyId, status: 'MISSING', reason: 'EVIDENCE_REQUIRED'});
  }
  const tools = toolchainReport();
  const incomplete = properties.some(property => property.status !== 'MODEL_CHECKED_UNDER_STATED_ASSUMPTIONS');
  return closed(incomplete ? 'MANDATORY_PROPERTY_EVIDENCE_INCOMPLETE' : 'TOOLCHAIN_INCOMPLETE', {
    properties, tools, sourceSha256: trust.currentSourceSha256, solverBinaryExecutedByGate: properties.some(property => property.solverReexecuted === true)
  });
}

async function judgeProperty(bundle, trust, workerSigner, reviewerSigner) {
  const propertyId = bundle.propertyId;
  const rejected = (reason, extra = {}) => ({propertyId, status: 'REJECTED', reason, implementationLinked: false, ...extra});
  if (bundle.toolId !== 'z3' || bundle.claimedStatus !== 'PROVEN_WITHIN_STATED_ASSUMPTIONS') {
    return rejected('MANDATORY_PROPERTY_REQUIRES_REEXECUTED_Z3_PROOF');
  }
  if (typeof bundle.sourceSha256 !== 'string' || bundle.sourceSha256 !== trust.currentSourceSha256 ||
      typeof bundle.solverSha256 !== 'string' || !sha.test(bundle.solverSha256) ||
      typeof bundle.environmentId !== 'string' || typeof bundle.reviewerEnvironmentId !== 'string' ||
      !environmentId.test(bundle.environmentId) || !environmentId.test(bundle.reviewerEnvironmentId)) {
    return rejected('INVALID_EVIDENCE_BINDING');
  }
  if (bundle.environmentId === bundle.reviewerEnvironmentId) return rejected('SHARED_EXECUTION_ENVIRONMENT');
  if (bundle.sourceSha256 !== bundle.model?.revisionSha256) return rejected('SOURCE_INVALIDATED');
  const assumptionSha256 = assumptionDigest(bundle.assumptions);
  if (!assumptionSha256) return rejected('EXPLICIT_ASSUMPTIONS_REQUIRED');
  let model;
  try {
    model = normalizeFormalModel(bundle.model);
  } catch {
    return rejected('MALFORMED_MODEL');
  }
  const canonical = normalizeFormalModel(testlabSafetyModel(propertyId, {revisionSha256: bundle.sourceSha256}));
  const modelSha256 = formalDigest(model);
  if (model.id !== 'testlab-' + propertyId || !model.requirements.includes(testlabSafetyRequirement(propertyId)) ||
      modelSha256 !== formalDigest(canonical)) return rejected('MODEL_NOT_CANONICAL');
  const expectedWorker = workerBody({
    propertyId, toolId: 'z3', sourceSha256: bundle.sourceSha256, environmentId: bundle.environmentId,
    solverSha256: bundle.solverSha256, modelSha256, assumptionSha256, status: bundle.claimedStatus, signer: workerSigner
  });
  if (!authentic(bundle.worker, expectedWorker, trust.workerPublicKey)) return rejected('WORKER_SIGNATURE_INVALID');
  const expectedReview = reviewBody({
    propertyId, toolId: 'z3', sourceSha256: bundle.sourceSha256, environmentId: bundle.environmentId,
    reviewerEnvironmentId: bundle.reviewerEnvironmentId, solverSha256: bundle.solverSha256, modelSha256,
    assumptionSha256, workerSigner, observationSha256: formalDigest(expectedWorker),
    decision: 'INDEPENDENTLY_REPRODUCED', signer: reviewerSigner
  });
  if (!authentic(bundle.review, expectedReview, trust.reviewerPublicKey)) return rejected('REVIEWER_SIGNATURE_INVALID');
  if (!trust.z3 || trust.z3.librarySha256 !== bundle.solverSha256) return rejected('SECOND_METHOD_REQUIRED');
  let verifier;
  try {
    verifier = createFormalVerifier(trust.z3);
  } catch {
    return rejected('SECOND_METHOD_REQUIRED');
  }
  const report = await verifier.evaluate(bundle.model).catch(() => null);
  // The local verifier already runs finite reachability and Z3 independently.
  const reproduced = report?.status === 'PROVEN_WITHIN_STATED_ASSUMPTIONS' &&
    report.modelSha256 === modelSha256 && report.revisionSha256 === bundle.sourceSha256 &&
    report.reason === 'REACHABLE_STATE_FIXED_POINT' &&
    report.methods?.solver === 'Z3_QF_UF_BOUNDED_SAFETY' &&
    report.methods?.independentCheck === 'FINITE_BOOLEAN_REACHABILITY_V1' &&
    report.tool?.name === 'Z3' && report.tool?.librarySha256 === bundle.solverSha256;
  if (!reproduced) return rejected('Z3_REEXECUTION_INCONCLUSIVE', {solverStatus: report?.status ?? 'UNAVAILABLE'});
  return {
    propertyId, status: 'MODEL_CHECKED_UNDER_STATED_ASSUMPTIONS', reason: 'Z3_AND_REACHABILITY_AGREE',
    implementationLinked: false, proof: 'MODEL_ONLY', solverReexecuted: true, statesChecked: report.statesChecked,
    assumptions: bundle.assumptions
  };
}
