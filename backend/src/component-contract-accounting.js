const idPattern = /^[A-Za-z0-9._:-]{1,128}$/;
const digest = /^[a-f0-9]{64}$/;
const version = /^\d+\.\d+\.\d+$/;
const sideFields = ['behaviorDigest', 'composed', 'provenance', 'resourceCompared', 'rollbackAvailable', 'version'];

function side(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).sort().join() !== sideFields.join()) return false;
  return typeof value.version === 'string' && version.test(value.version) &&
    typeof value.behaviorDigest === 'string' && digest.test(value.behaviorDigest) &&
    ['PINNED', 'MISSING', 'SUBSTITUTED'].includes(value.provenance) &&
    [value.composed, value.resourceCompared, value.rollbackAvailable].every(item => typeof item === 'boolean');
}

// Compare supplied component observations with an independent behavior digest.
// A recorded component is not an integrated product test.
export function assessComponentContract(contract, baseline, candidate) {
  if (!contract || typeof contract !== 'object' || Array.isArray(contract) || Object.keys(contract).sort().join() !== 'expectedBehaviorDigest,id,toVersion' ||
      typeof contract.id !== 'string' || !idPattern.test(contract.id) ||
      typeof contract.toVersion !== 'string' || !version.test(contract.toVersion) ||
      typeof contract.expectedBehaviorDigest !== 'string' || !digest.test(contract.expectedBehaviorDigest) ||
      !side(baseline) || !side(candidate)) {
    throw new Error('Invalid component contract observation');
  }
  if (candidate.version !== contract.toVersion) throw new Error('Candidate version does not match the contract');
  const category = baseline.provenance === 'SUBSTITUTED' || candidate.provenance === 'SUBSTITUTED' ? 'substituted'
    : baseline.provenance === 'MISSING' || candidate.provenance === 'MISSING' ? 'missingProvenance'
    : baseline.behaviorDigest !== contract.expectedBehaviorDigest ? 'baselineMismatch'
    : candidate.behaviorDigest !== contract.expectedBehaviorDigest ? 'changed'
    : !baseline.composed || !candidate.composed ? 'notComposed'
    : !candidate.rollbackAvailable ? 'rollbackMissing'
    : !baseline.resourceCompared || !candidate.resourceCompared ? 'resourceNotCompared'
    : 'recorded';
  const failed = category === 'substituted' || category === 'baselineMismatch' || category === 'changed' || category === 'notComposed';
  const incomplete = category === 'missingProvenance' || category === 'rollbackMissing' || category === 'resourceNotCompared';
  return {
    schemaVersion: 1,
    scope: 'Supplied component contract observations only',
    contractId: contract.id,
    status: failed ? 'COMPONENT_FAILED' : incomplete ? 'COMPONENT_INCOMPLETE' : 'COMPONENT_RECORDED',
    category,
    integratedProduct: 'NOT_TESTED',
    productionReady: false,
    deploymentAuthorized: false,
  };
}
