const variables = ['advanced', 'stale', 'conflict', 'available', 'allowedA', 'allowedB', 'rolledBack'];
const not = value => ['not', value];
const and = (...values) => values.reduce((a, b) => ['and', a, b]);
const or = (...values) => values.reduce((a, b) => ['or', a, b]);
const implies = (left, right) => ['implies', left, right];

// Two fixed approved tenants, an initial policy and a single trusted newer
// policy that removes A while retaining B. In this finite projection a
// same-generation conflict may be presented at either generation, and the
// old policy may be presented after the trusted migration. No concurrent
// file writers, third generation or network/provider authorization.
export function managedGrantGenerationModel(revisionSha256, mutation) {
  if (mutation !== undefined && !['allowRollback', 'failOpenConflict', 'collateralDenial'].includes(mutation)) {
    throw Error('Unknown managed grant generation mutation');
  }
  const invalid = or('stale', 'conflict');
  const valid = not(invalid);
  return {
    version: 1, id: 'managed-grant-generation', revisionSha256,
    requirements: ['FV-03', 'FV-06', 'TL-ID-GRANTS'], steps: 5,
    variables: [...variables],
    initial: and(not('advanced'), not('stale'), not('conflict'),
      'available', 'allowedA', 'allowedB', not('rolledBack')),
    invariant: and(not('rolledBack'), not(and('stale', 'conflict')),
      implies(invalid, and(not('available'), not('allowedA'), not('allowedB'))),
      implies(and(valid, not('advanced')), and('available', 'allowedA', 'allowedB')),
      implies(and(valid, 'advanced'), and('available', not('allowedA'), 'allowedB'))),
    actions: [
      {id: 'advance', when: not('advanced'), set: {advanced: true, stale: false, conflict: false,
        available: true, allowedA: false, allowedB: mutation !== 'collateralDenial'}},
      {id: 'stalePolicy', when: and('advanced', not('stale')), set: mutation === 'allowRollback' ?
        {advanced: false, stale: true, conflict: false, available: true, allowedA: true, allowedB: true, rolledBack: true} :
        {stale: true, conflict: false, available: false, allowedA: false, allowedB: false}},
      {id: 'conflictingPolicy', when: not('conflict'), set: {stale: false, conflict: true,
        available: mutation === 'failOpenConflict', allowedA: mutation === 'failOpenConflict', allowedB: false}},
      {id: 'restore', when: invalid, set: {stale: false, conflict: false,
        available: true, allowedA: not('advanced'), allowedB: true}},
      {id: 'reopen', when: true, set: {}},
    ],
  };
}
