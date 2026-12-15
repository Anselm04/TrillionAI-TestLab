// Finite Boolean abstractions of TestLab's own safety claims.
// A fixed point is a property of the model under the stated guards.
// It is not implementation-linked proof and it does not authorize release.

const properties = Object.freeze([
  'security', 'isolation', 'authorization', 'evidence-integrity', 'recovery', 'non-bypassability'
]);

const specifications = Object.freeze({
  security: {
    variables: ['admin', 'enrolled'],
    initial: ['and', ['not', 'admin'], ['not', 'enrolled']],
    invariant: ['implies', 'admin', 'enrolled'],
    actions: [
      {id: 'enroll', when: ['not', 'admin'], set: {enrolled: true}},
      {id: 'elevate', when: 'enrolled', faultyWhen: true, set: {admin: true}}
    ]
  },
  isolation: {
    variables: ['foreign', 'disclosed'],
    initial: ['and', ['not', 'foreign'], ['not', 'disclosed']],
    invariant: ['not', ['and', 'foreign', 'disclosed']],
    actions: [
      {id: 'switchTenant', when: true, set: {foreign: true, disclosed: false}},
      {id: 'read', when: ['not', 'foreign'], faultyWhen: true, set: {disclosed: true}}
    ]
  },
  authorization: {
    variables: ['granted', 'accepted'],
    initial: ['and', ['not', 'granted'], ['not', 'accepted']],
    invariant: ['implies', 'accepted', 'granted'],
    actions: [
      {id: 'grant', when: true, set: {granted: true}},
      {id: 'accept', when: 'granted', faultyWhen: true, set: {accepted: true}}
    ]
  },
  'evidence-integrity': {
    variables: ['matches', 'accepted'],
    initial: ['and', ['not', 'matches'], ['not', 'accepted']],
    invariant: ['implies', 'accepted', 'matches'],
    actions: [
      {id: 'bind', when: true, set: {matches: true}},
      {id: 'accept', when: 'matches', faultyWhen: true, set: {accepted: true}}
    ]
  },
  recovery: {
    variables: ['current', 'stale', 'committed'],
    initial: ['and', 'current', ['and', ['not', 'stale'], ['not', 'committed']]],
    invariant: ['not', ['and', 'committed', 'stale']],
    actions: [
      {id: 'rotate', when: ['and', 'current', ['not', 'committed']], set: {current: false, stale: true}},
      {id: 'commit', when: ['and', 'current', ['not', 'stale']], faultyWhen: true, set: {committed: true, current: false}}
    ]
  },
  'non-bypassability': {
    variables: ['bypass', 'verdict'],
    initial: ['and', ['not', 'bypass'], ['not', 'verdict']],
    invariant: ['not', ['and', 'bypass', 'verdict']],
    actions: [
      {id: 'arm', when: true, set: {bypass: true, verdict: false}},
      {id: 'accept', when: ['not', 'bypass'], faultyWhen: true, set: {verdict: true}}
    ]
  }
});

export const testlabSafetyProperties = properties;

export function testlabSafetyRequirement(propertyId) {
  if (!properties.includes(propertyId)) throw Error('Unknown TestLab safety property');
  return 'TL-MATH-' + propertyId.toUpperCase();
}

export function testlabSafetyModel(propertyId, {revisionSha256, faulty = false} = {}) {
  if (!Object.hasOwn(specifications, propertyId) || typeof revisionSha256 !== 'string') {
    throw Error('Unknown TestLab safety property');
  }
  const specification = specifications[propertyId];
  return structuredClone({
    version: 1,
    id: 'testlab-' + propertyId,
    revisionSha256,
    requirements: [testlabSafetyRequirement(propertyId)],
    steps: 4,
    variables: specification.variables,
    initial: specification.initial,
    invariant: specification.invariant,
    actions: specification.actions.map(action => ({
      id: action.id,
      when: faulty && Object.hasOwn(action, 'faultyWhen') ? action.faultyWhen : action.when,
      set: action.set
    }))
  });
}
