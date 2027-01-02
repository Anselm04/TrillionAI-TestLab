const variables = ['revokedA', 'revokedB', 'pumped', 'ranA', 'ranB', 'unsafeDispatch', 'missedActive'];
const not = value => ['not', value];
const and = (...values) => values.reduce((left, right) => ['and', left, right]);
const or = (...values) => values.reduce((left, right) => ['or', left, right]);

// Two admitted jobs from distinct sessions of the same authorized account,
// a fixed managed grant, no expiry and one completed dispatch cycle. Revocation
// is monotonic; a completed run may be revoked later without making its past
// dispatch unauthorized. A run's observed authorization is captured at pump.
export function executionSessionDispatchModel(revisionSha256, mutation) {
  if (mutation !== undefined && !['ignoreRevocation', 'collateralDenial'].includes(mutation)) {
    throw Error('Unknown session dispatch model mutation');
  }
  const eligibleA = not('revokedA');
  const eligibleB = not('revokedB');
  const runA = mutation === 'ignoreRevocation' ? true :
    mutation === 'collateralDenial' ? and(eligibleA, eligibleB) : eligibleA;
  const runB = mutation === 'collateralDenial' ? and(eligibleA, eligibleB) : eligibleB;
  return {
    version: 1, id: 'execution-session-dispatch', revisionSha256,
    requirements: ['FV-03', 'FV-06', 'TL-ID-GRANTS'], steps: 5,
    variables: [...variables],
    initial: and(...variables.map(not)),
    invariant: and(not('unsafeDispatch'), not('missedActive'),
      ['implies', 'ranA', 'pumped'], ['implies', 'ranB', 'pumped']),
    actions: [
      {id: 'revokeA', when: eligibleA, set: {revokedA: true}},
      {id: 'revokeB', when: eligibleB, set: {revokedB: true}},
      {id: 'pump', when: not('pumped'), set: {
        pumped: true, ranA: runA, ranB: runB,
        unsafeDispatch: or(and('revokedA', runA), and('revokedB', runB)),
        missedActive: or(and(eligibleA, not(runA)), and(eligibleB, not(runB))),
      }},
      {id: 'reopen', when: true, set: {}},
    ],
  };
}
