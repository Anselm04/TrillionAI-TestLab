const idPattern = /^[A-Za-z0-9._:-]{1,128}$/;
const kinds = ['OVERFLOW', 'ROUNDING', 'UNIT', 'TOLERANCE'];
const kindSet = new Set(kinds);
const unitPattern = /^[A-Za-z0-9%][A-Za-z0-9 ._%/-]{0,31}$/;

function exact(value, keys) {
  return value && typeof value === 'object' && !Array.isArray(value) && Object.keys(value).sort().join() === keys;
}

function finite(value) {
  return typeof value === 'number' && Number.isFinite(value);
}

function same(expected, actual, tolerance) {
  if (expected === 'FINITE') return finite(actual);
  if (expected === 'OVERFLOW') return actual === 'OVERFLOW';
  if (!finite(actual)) return false;
  return Math.abs(actual - expected) <= tolerance;
}

// Compare supplied numerical observations. This is not a proof for every input.
export function assessNumericalObservations(cases, observations) {
  if (!Array.isArray(cases) || cases.length < 1 || cases.length > 256 || !Array.isArray(observations) || observations.length > cases.length) {
    throw new Error('Invalid numerical inputs');
  }
  const expected = new Map();
  for (const item of cases) {
    const numeric = finite(item?.expected);
    const tag = item?.expected === 'OVERFLOW' || item?.expected === 'FINITE';
    if (!exact(item, 'expected,id,kind,tolerance,unit') || typeof item.id !== 'string' || !idPattern.test(item.id) || expected.has(item.id) ||
        !kindSet.has(item.kind) || (!numeric && !tag) || !finite(item.tolerance) || item.tolerance < 0 || item.tolerance > 1e12 ||
        ((item.kind === 'OVERFLOW' || item.kind === 'UNIT') && item.tolerance !== 0) ||
        ((item.kind === 'OVERFLOW') && !tag) ||
        ((item.kind === 'ROUNDING' || item.kind === 'TOLERANCE' || item.kind === 'UNIT') && !numeric) ||
        typeof item.unit !== 'string' || !unitPattern.test(item.unit)) {
      throw new Error('Invalid or duplicate numerical case');
    }
    expected.set(item.id, item);
  }
  const observed = new Map();
  for (const observation of observations) {
    const numeric = finite(observation?.actual);
    const tag = observation?.actual === 'OVERFLOW' || observation?.actual === 'NON_FINITE';
    if (!exact(observation, 'actual,id,unit') || !expected.has(observation.id) || observed.has(observation.id) ||
        (!numeric && !tag) || typeof observation.unit !== 'string' || !unitPattern.test(observation.unit)) {
      throw new Error('Invalid or duplicate numerical observation');
    }
    observed.set(observation.id, observation);
  }
  const counts = {recorded: 0, mismatch: 0, unitMismatch: 0, missing: 0};
  const results = [];
  for (const [caseId, item] of expected) {
    const observation = observed.get(caseId);
    let category = 'missing';
    if (observation) {
      category = observation.unit !== item.unit ? 'unitMismatch' : same(item.expected, observation.actual, item.tolerance) ? 'recorded' : 'mismatch';
    }
    counts[category]++;
    results.push({id: caseId, kind: item.kind, category});
  }
  const missingKinds = kinds.filter(kind => ![...expected.values()].some(item => item.kind === kind));
  const failed = counts.mismatch || counts.unitMismatch;
  const incomplete = missingKinds.length || counts.missing;
  return {
    schemaVersion: 1,
    scope: 'Supplied numerical observations only',
    status: failed ? 'NUMERICAL_FAILED' : incomplete ? 'NUMERICAL_INCOMPLETE' : 'NUMERICAL_RECORDED',
    proof: 'NOT_A_PROOF',
    allInputs: false,
    counts,
    missingKinds,
    results,
    productionReady: false,
    deploymentAuthorized: false,
  };
}
