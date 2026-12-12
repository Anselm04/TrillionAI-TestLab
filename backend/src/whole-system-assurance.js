import { technologyIntelligenceRequirements } from './technology-intelligence-evidence.js';
import { mathematicalAssuranceGaps } from './mathematical-toolchain-gate.js';

const componentLimit = 100;

/**
 * Whole-system assurance refuses to turn partial component evidence into a
 * pass. Catalog semantic analysis stays unimplemented. This is not a proof
 * and it does not execute a customer run.
 */
export function assessWholeSystem({components, catalogSemanticAnalysis} = {}) {
  if (catalogSemanticAnalysis !== 'NOT_IMPLEMENTED') {
    throw Error('Whole-system assessment cannot upgrade catalog semantic analysis');
  }
  if (!Array.isArray(components) || components.length > componentLimit) {
    throw Error('Invalid whole-system components');
  }
  const accepted = [];
  for (const component of components) {
    if (!component || typeof component.id !== 'string' || component.id.length === 0 || component.id.length > 200 ||
        component.executed === true || component.semanticAnalysis !== 'NOT_IMPLEMENTED' ||
        component.proof !== 'NOT_A_PROOF' || component.wholeSystem !== 'NOT_ASSURED' ||
        component.runStatus !== 'NOT_EXECUTED') {
      throw Error('Component evidence makes a stronger claim than the assessment allows');
    }
    accepted.push({
      id: component.id,
      language: typeof component.language === 'string' ? component.language : null,
      status: typeof component.status === 'string' ? component.status : null,
    });
  }
  return {
    schemaVersion: 1,
    wholeSystem: 'NOT_ASSURED',
    proof: 'NOT_A_PROOF',
    semanticAnalysis: 'NOT_IMPLEMENTED',
    productionReady: false,
    executed: false,
    runStatus: 'NOT_EXECUTED',
    components: accepted,
    gaps: [
      {id: 'LANG-05', status: 'NOT_IMPLEMENTED'},
      {id: 'LANG-25', status: 'NOT_ASSURED'},
      {id: 'LANG-50', status: 'NOT_ASSURED'},
      {id: 'LANG-29', status: 'PARTIAL_NOT_QUALIFIED'},
      {id: 'LANG-30', status: 'PARTIAL_NOT_QUALIFIED'},
      {id: 'LANG-36', status: 'PARTIAL_NOT_QUALIFIED'},
      {id: 'LANG-46', status: 'PARTIAL_NOT_QUALIFIED'},
      {id: 'FV-01', status: 'PARTIAL_NOT_IMPLEMENTATION_LINKED'},
      {id: 'FV-07', status: 'PENDING'},
      {id: 'HOST_CONTAINMENT', status: 'OUTSTANDING'},
      {id: 'KEY_CUSTODY', status: 'OUTSTANDING'},
      ...technologyIntelligenceRequirements.map(id => ({id, status: 'NOT_INDEPENDENTLY_QUALIFIED'})),
      ...mathematicalAssuranceGaps(),
    ],
    coverage: {
      aggregation: 'REFUSED',
      reason: 'Partial component evidence is not a universal pass',
    },
  };
}
