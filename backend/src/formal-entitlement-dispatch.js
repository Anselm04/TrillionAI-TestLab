const variables = ['expired', 'advanced', 'pumped', 'ran', 'unsafeDispatch', 'missedEligible', 'rolledBack'];
const not = value => ['not', value];
const and = (...values) => values.reduce((a, b) => ['and', a, b]);

// One already-admitted job; generation 1 initially covers its hold. The
// monotonic clock reaches generation 1 expiry, or generation 2 replaces the
// entitlement with a renewed deadline but a cap below the open hold. No
// third generation, concurrent job, external provider, or wall-time race.
export function executionEntitlementDispatchModel(revisionSha256, mutation) {
  if (mutation !== undefined && !['ignoreExpiry', 'ignoreLowerCap', 'allowRollback'].includes(mutation)) {
    throw Error('Unknown entitlement dispatch mutation');
  }
  const eligible = and(not('expired'), not('advanced'));
  const run = mutation === 'ignoreExpiry' ? not('advanced') :
    mutation === 'ignoreLowerCap' ? ['or', 'advanced', eligible] : eligible;
  return {
    version: 1, id: 'execution-entitlement-dispatch', revisionSha256,
    requirements: ['FV-03', 'FV-06', 'TL-VM-CREDITS'], steps: 5,
    variables: [...variables],
    initial: and(...variables.map(not)),
    invariant: and(not('unsafeDispatch'), not('missedEligible'), not('rolledBack'),
      ['implies', 'ran', 'pumped']),
    actions: [
      {id: 'expire', when: not('expired'), set: {expired: true}},
      {id: 'lowerCap', when: not('advanced'), set: {advanced: true}},
      {id: 'staleRenewal', when: mutation === 'allowRollback' ? 'advanced' : false,
        set: {advanced: false, rolledBack: true}},
      {id: 'pump', when: not('pumped'), set: {
        pumped: true, ran: run,
        unsafeDispatch: and(not(eligible), run),
        missedEligible: and(eligible, not(run)),
      }},
    ],
  };
}
