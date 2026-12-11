import {appForgeQualificationTemplate} from './appforge-qualification.js';
import {inspectFormalEvidence} from './formal-evidence.js';
import {assessFormalTopology} from './formal-topology.js';

const sha = /^[a-f0-9]{64}$/;
const propertyId = /^[a-z0-9][a-z0-9-]{0,63}$/;
const priorities = new Set(['authentication', 'billing', 'permissions', 'financial-approvals', 'recovery']);
const modelChecked = new Set(['PROVEN_WITHIN_STATED_ASSUMPTIONS', 'BOUNDED_VERIFICATION_PASSED']);
const appForgeRequirements = new Map(appForgeQualificationTemplate().requirements.map(requirement => [requirement.id, requirement.title]));

function requirementIdsOf(candidate) {
  if (!Array.isArray(candidate.requirementIds) || candidate.requirementIds.length < 1 || candidate.requirementIds.length > appForgeRequirements.size) {
    throw Error('Ecosystem property requirements required');
  }
  const ids = [...new Set(candidate.requirementIds)];
  if (ids.length !== candidate.requirementIds.length || ids.some(id => !appForgeRequirements.has(id))) {
    throw Error('Unknown AppForge requirement');
  }
  return ids;
}

function classify(candidate, revisionSha256) {
  if (!candidate.formal) return {status: 'NOT_EVALUATED', formalStatus: null, review: null};
  const inspected = inspectFormalEvidence(candidate.formal);
  if (!inspected) return {status: 'UNVERIFIED', formalStatus: null, review: null};
  const formalStatus = inspected.status;
  const review = inspected.review;
  if (review !== 'INDEPENDENTLY_REPRODUCED') return {status: 'INCONCLUSIVE', formalStatus, review};
  if (inspected.report?.revisionSha256 !== revisionSha256) return {status: 'REVISION_MISMATCH', formalStatus, review};
  if (formalStatus === 'DISPROVEN_WITH_COUNTEREXAMPLE') return {status: 'DISPROVEN', formalStatus, review};
  if (modelChecked.has(formalStatus)) return {status: 'MODEL_CHECKED', formalStatus, review};
  return {status: 'INCONCLUSIVE', formalStatus, review};
}

/**
 * FV-07 intake for AppForge. Independently signed model evidence can be recorded.
 * It does not execute AppForge, link a model to implementation, accept host
 * containment or key custody, or qualify the ecosystem.
 */
export function assessEcosystemProperties({product, revisionSha256, candidates, topology} = {}) {
  if (product !== 'AppForge') throw Error('Unsupported ecosystem product catalog');
  if (typeof revisionSha256 !== 'string' || !sha.test(revisionSha256)) throw Error('Immutable product revision required');
  if (!Array.isArray(candidates) || candidates.length < 1 || candidates.length > 32) throw Error('Invalid ecosystem property candidates');
  if (topology?.containmentQualified === true || topology?.hostQualified === true || topology?.keyCustodyAccepted === true) {
    throw Error('Ecosystem assessment cannot accept host containment or key custody');
  }
  const seen = new Set();
  const properties = candidates.map(candidate => {
    if (!candidate || typeof candidate.id !== 'string' || !propertyId.test(candidate.id) || seen.has(candidate.id)) {
      throw Error('Invalid ecosystem property id');
    }
    seen.add(candidate.id);
    if (!priorities.has(candidate.priority)) throw Error('Unsupported ecosystem property class');
    if (candidate.implementationLinked === true || candidate.executed === true || candidate.productionReady === true) {
      throw Error('Ecosystem property cannot upgrade execution or implementation proof');
    }
    const requirementIds = requirementIdsOf(candidate);
    const classified = classify(candidate, revisionSha256);
    return {
      id: candidate.id,
      priority: candidate.priority,
      status: classified.status,
      formalStatus: classified.formalStatus,
      review: classified.review,
      implementationLinked: false,
      requirements: requirementIds.map(id => ({id, title: appForgeRequirements.get(id), executionStatus: 'NOT_EXECUTED'})),
    };
  });
  const registered = topology ? assessFormalTopology(topology, topology) : null;
  return {
    schemaVersion: 1,
    product: 'AppForge',
    revisionSha256,
    ecosystemStatus: 'NOT_QUALIFIED',
    engineStatus: 'NOT_ACCEPTED',
    containmentQualified: false,
    hostQualified: false,
    keyCustody: 'NOT_ACCEPTED',
    productionReady: false,
    deploymentAuthorized: false,
    semanticAnalysis: 'NOT_IMPLEMENTED',
    properties,
    topology: {
      status: registered?.status ?? 'NOT_SUPPLIED',
      containmentQualified: false,
      hostQualified: false,
    },
  };
}
