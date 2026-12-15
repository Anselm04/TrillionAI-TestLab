const variables = ['first', 'second', 'alternate', 'duplicate'];
const not = value => ['not', value];
const and = (...values) => values.reduce((left, right) => ['and', left, right]);

// One cycle, two tests in the registered primary scope, and one competing
// scope. This abstraction models committed admission, including retry, only.
export function executionPlanAdmissionModel(revisionSha256, mutation) {
  if (mutation !== undefined && !['duplicate', 'scope'].includes(mutation)) throw Error('Unknown plan model mutation');
  return {
    version: 1,
    id: 'execution-plan-admission',
    revisionSha256,
    requirements: ['FV-03'],
    steps: 4,
    variables: [...variables],
    initial: and(...variables.map(not)),
    invariant: and(not('duplicate'), not(and('alternate', ['or', 'first', 'second']))),
    actions: [
      {id: 'submitFirst', when: not('alternate'), set: {
        first: true, duplicate: mutation === 'duplicate' ? ['or', 'duplicate', 'first'] : 'duplicate'
      }},
      {id: 'submitSecond', when: not('alternate'), set: {second: true}},
      {id: 'submitAlternate', when: mutation === 'scope' ? true : and(not('first'), not('second')),
        set: {alternate: true}},
      {id: 'reopen', when: true, set: {}}
    ]
  };
}
