const idPattern = /^[A-Za-z0-9._:-]{1,128}$/;
const digest = /^[a-f0-9]{64}$/;
const recordFields = ['classifierStatus', 'collectorId', 'fixtureDigest', 'id', 'labelsWithheld', 'observationDigest', 'provenance', 'reproductionDigest', 'reviewerId'];

export const technologyIntelligenceRequirements = ['TI-01', 'TI-02', 'TI-03', 'TI-04', 'TI-05', 'TI-06', 'TI-07', 'TI-08', 'TI-09', 'TI-10', 'TI-11', 'TI-12'];

const knownStatuses = {
  'TI-01': ['DIFFERENTIAL_PASSED', 'DIFFERENTIAL_FAILED', 'DIFFERENTIAL_UNSUPPORTED'],
  'TI-02': ['MUTATION_ACCOUNTED', 'MUTATION_INCOMPLETE'],
  'TI-03': ['CALIBRATION_PASSED', 'CALIBRATION_FAILED', 'CALIBRATION_INCOMPLETE'],
  'TI-04': ['PROVEN_WITHIN_STATED_ASSUMPTIONS', 'BOUNDED_VERIFICATION_PASSED', 'DISPROVEN_WITH_COUNTEREXAMPLE', 'INCONCLUSIVE', 'TIMED_OUT', 'UNSUPPORTED', 'NOT_EVALUATED'],
  'TI-05': ['ACCEPTED', 'REJECTED'],
  'TI-06': ['CONTAINED', 'NOT_CONTAINED'],
  'TI-07': ['RETAINED', 'REJECTED'],
  'TI-08': ['ROUTE_COMPARISON_RECORDED', 'ROUTE_COMPARISON_FAILED', 'ROUTE_COMPARISON_INCOMPLETE'],
  'TI-09': ['SECURITY_ASSURANCE_RECORDED', 'SECURITY_ASSURANCE_FAILED', 'SECURITY_ASSURANCE_INCOMPLETE'],
  'TI-10': ['WORKSPACE_CONTAINED', 'WORKSPACE_NOT_CONTAINED'],
  'TI-11': ['COMPONENT_RECORDED', 'COMPONENT_FAILED', 'COMPONENT_INCOMPLETE'],
  'TI-12': ['EVIDENCE_RECORDED', 'EVIDENCE_FAILED', 'EVIDENCE_INCOMPLETE'],
};

const incompleteStatuses = new Set([
  'DIFFERENTIAL_UNSUPPORTED', 'MUTATION_INCOMPLETE', 'CALIBRATION_INCOMPLETE',
  'INCONCLUSIVE', 'TIMED_OUT', 'UNSUPPORTED', 'NOT_EVALUATED',
  'ROUTE_COMPARISON_INCOMPLETE', 'SECURITY_ASSURANCE_INCOMPLETE', 'COMPONENT_INCOMPLETE', 'EVIDENCE_INCOMPLETE',
]);

function hex(value) {
  return typeof value === 'string' && digest.test(value);
}

// Bind supplied technology-intelligence observations to one revision.
// Independent provenance, withheld labels, and a distinct reproduction are
// required before a record is bound. Binding is not independent qualification.
export function bindTechnologyIntelligenceEvidence({revision, records} = {}) {
  if (!hex(revision) || !Array.isArray(records) || records.length !== technologyIntelligenceRequirements.length) {
    throw new Error('Invalid technology intelligence evidence');
  }
  const seen = new Set();
  const boundRecords = [];
  for (const record of records) {
    if (!record || typeof record !== 'object' || Array.isArray(record) || Object.keys(record).sort().join() !== recordFields.join() ||
        !technologyIntelligenceRequirements.includes(record.id) || seen.has(record.id) ||
        typeof record.classifierStatus !== 'string' || !knownStatuses[record.id].includes(record.classifierStatus) ||
        !hex(record.fixtureDigest) || !hex(record.observationDigest) || !hex(record.reproductionDigest) ||
        !['INDEPENDENT', 'COPIED_FROM_CANDIDATE', 'MISSING'].includes(record.provenance) ||
        typeof record.labelsWithheld !== 'boolean' ||
        typeof record.collectorId !== 'string' || !idPattern.test(record.collectorId) ||
        typeof record.reviewerId !== 'string' || !idPattern.test(record.reviewerId)) {
      throw new Error('Invalid technology intelligence record');
    }
    seen.add(record.id);
    const unboundReason = record.provenance !== 'INDEPENDENT' ? 'PROVENANCE'
      : record.fixtureDigest === record.observationDigest || record.fixtureDigest === record.reproductionDigest ? 'ORACLE_EQUALS_EXECUTION'
      : !record.labelsWithheld ? 'CONTAMINATED'
      : record.collectorId === record.reviewerId ? 'NOT_INDEPENDENT'
      : record.reproductionDigest === record.observationDigest ? 'NOT_REPRODUCED'
      : null;
    boundRecords.push({
      id: record.id,
      bound: unboundReason === null,
      unboundReason,
      classifierStatus: record.classifierStatus,
      observationComplete: unboundReason === null && !incompleteStatuses.has(record.classifierStatus),
      implementationLinked: false,
    });
  }
  if (seen.size !== technologyIntelligenceRequirements.length) throw new Error('Technology intelligence requirements must be supplied once');
  boundRecords.sort((left, right) => left.id.localeCompare(right.id));
  return {
    schemaVersion: 1,
    scope: 'Supplied technology intelligence observations only',
    revision,
    qualification: 'NOT_INDEPENDENTLY_QUALIFIED',
    independentQualification: 'NOT_PERFORMED',
    implementationLinked: false,
    githubRunObserved: false,
    counts: {
      bound: boundRecords.filter(record => record.bound).length,
      unbound: boundRecords.filter(record => !record.bound).length,
      complete: boundRecords.filter(record => record.observationComplete).length,
    },
    records: boundRecords,
    productionReady: false,
    deploymentAuthorized: false,
  };
}
