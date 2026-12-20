import {isDeepStrictEqual} from 'node:util';
import {checkReachability, formalDigest} from './formal-model.js';

export function registerTransitionProjection(implementation) {
  if (implementation === undefined) return undefined;
  const projection = {...implementation};
  if (typeof projection.id !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$/.test(projection.id) ||
      !Number.isSafeInteger(projection.maxTransitions) || projection.maxTransitions < 1 ||
      projection.maxTransitions > 64 || typeof projection.observe !== 'function' ||
      (projection.definitionSha256 !== undefined &&
        (typeof projection.definitionSha256 !== 'string' || !/^[a-f0-9]{64}$/.test(projection.definitionSha256)))) {
    throw Error('Bounded registered implementation projection required');
  }
  return Object.freeze(projection);
}

// Replay only the enrolled finite projection. The observer reads the exact
// immutable implementation fixture independently in each evidence role.
export async function checkFormalTransitionWitnesses(model, projection, signal) {
  const transitions = [];
  const checked = checkReachability(model, projection ? {
    observeTransition(transition) {
      if (transitions.length === projection.maxTransitions) return false;
      transitions.push(transition);
    },
  } : undefined);
  if (checked.status === 'VACUOUS_INITIAL_STATE') return {reason: checked.status};
  if (!projection) return {checked};
  if (!transitions.length || checked.status === 'OBSERVATION_LIMIT') {
    return {reason: 'IMPLEMENTATION_WITNESS_COVERAGE_LIMIT'};
  }

  for (const {trace, action, enabled, state} of transitions) {
    if (signal?.aborted) return {reason: 'CANCELLED_DURING_EVALUATION'};
    let observed;
    try {
      observed = await projection.observe({
        revisionSha256: model.revisionSha256, trace: structuredClone(trace), action, signal,
      });
    } catch {
      return {reason: signal?.aborted ? 'CANCELLED_DURING_EVALUATION' : 'IMPLEMENTATION_WITNESS_UNAVAILABLE'};
    }
    if (signal?.aborted) return {reason: 'CANCELLED_DURING_EVALUATION'};
    if (!isDeepStrictEqual(observed, {before: trace.at(-1).state, enabled, state})) {
      return {reason: 'IMPLEMENTATION_TRANSITION_MISMATCH'};
    }
  }

  return {
    checked,
    implementation: {
      status: 'MATCHED_BOUNDED_TRANSITION_WITNESSES', projectionId: projection.id,
      transitionsChecked: transitions.length, scope: 'REACHABLE_MODEL_TRANSITIONS_INSPECTED',
      ...(projection.definitionSha256 === undefined ? {} : {
        projectionSha256: projection.definitionSha256,
        witnessesSha256: formalDigest({revisionSha256: model.revisionSha256, transitions}),
      }),
    },
  };
}
