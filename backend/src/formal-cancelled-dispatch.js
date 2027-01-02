const variables = ['started', 'cancelled', 'returned', 'reviewed', 'settled', 'released', 'visiblePass'];
const not = value => ['not', value];
const and = (...values) => values.reduce((a, b) => ['and', a, b]);
const implies = (left, right) => ['implies', left, right];

// One credit-backed job whose durable worker commits a passing receipt before
// the transport returns. Only a separately reviewed, context-bound receipt can
// settle a cancelled running job. An accepted late PASS stays undisclosed.
export function cancelledDispatchModel(revisionSha256, mutation) {
  if (mutation !== undefined && !['releaseRunning', 'publishLatePass', 'settleWithoutReview'].includes(mutation)) {
    throw Error('Unknown cancelled dispatch mutation');
  }
  const recoveryReady = and('started','cancelled','returned',not('settled'));
  return {
    version: 1, id: 'cancelled-dispatch', revisionSha256,
    requirements: ['FV-03', 'FV-06', 'TL-VM-CREDITS'], steps: 6,
    variables: [...variables],
    initial: and(...variables.map(not)),
    invariant: and(implies('visiblePass',and('settled','reviewed',not('cancelled'))),
      implies('settled',and('started','returned','reviewed')),
      implies('released',and('cancelled',not('started'))),
      implies(and('cancelled','started',not('reviewed')),not('settled'))),
    actions: [
      {id: 'start', when: and(not('started'),not('cancelled')), set: {started:true}},
      {id: 'cancel', when: and(not('cancelled'),not('settled')), set: {
        cancelled:true,released:mutation==='releaseRunning'?true:not('started')}},
      {id: 'returnReceipt', when: and('started',not('returned')), set: {
        returned:true,reviewed:not('cancelled'),settled:not('cancelled'),
        visiblePass:mutation==='publishLatePass'?true:not('cancelled')}},
      {id: 'badRecovery', when: mutation==='settleWithoutReview'?recoveryReady:false, set:{settled:true}},
      {id: 'goodRecovery', when: recoveryReady, set:{reviewed:true,settled:true}},
      {id: 'foreignCancel', when:false,set:{}},
    ],
  };
}
