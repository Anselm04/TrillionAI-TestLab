const sha = /^[0-9a-f]{64}$/;
const observations = Object.freeze([
  'signed-observation-guards',
  'capability-isolation',
  'containment',
  'operational-continuity',
  'protected-recovery'
]);
const allowed = new Set(['id', 'sourceSha256', 'statement']);

export const SECURE_OBSERVATIONS = observations;

function closed(extra) {
  return {
    schemaVersion: 1, product: 'TrillionOS-Security', repositoryModified: false, fv07: 'RESERVED',
    qualification: 'NOT_QUALIFIED', implementationLinked: false, productionReady: false,
    releaseAuthorized: false, ...extra
  };
}

export function describeSecureVerificationInterface() {
  return closed({
    observations: observations.map(id => ({
      id, status: 'NOT_QUALIFIED', reason: 'INDEPENDENT_OBSERVATION_REQUIRED', implementationLinked: false
    }))
  });
}

/**
 * Names the observation classes required before TrillionOS-Security can be
 * independently verified. It does not read or modify that repository, and a
 * supplied statement cannot become a proof.
 */
export function assessSecureObservation(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw Error('Secure observation rejected');
  for (const key of Object.keys(input)) {
    if (!allowed.has(key)) throw Error('Secure observation rejected');
  }
  if (!observations.includes(input.id)) throw Error('Unknown Secure observation');
  if (typeof input.sourceSha256 !== 'string' || !sha.test(input.sourceSha256)) throw Error('Secure source digest required');
  if (typeof input.statement !== 'string' || input.statement.length < 12 || input.statement.length > 240) {
    throw Error('Secure observation statement required');
  }
  return closed({
    id: input.id,
    sourceSha256: input.sourceSha256,
    status: 'NOT_QUALIFIED',
    reason: 'OBSERVATION_NOT_INDEPENDENTLY_REPRODUCED'
  });
}
