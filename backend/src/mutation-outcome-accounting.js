const id = /^[A-Za-z0-9._:-]{1,128}$/;
const keys = (value, allowed) => value && typeof value === 'object' && !Array.isArray(value) && Object.keys(value).every(key => allowed.has(key));
// Account disposable mutant results. Coverage is not an input, and no source text is accepted.
export function assessMutationOutcomes(mutants, observations) {
  if (!Array.isArray(mutants) || mutants.length < 2 || mutants.length > 10000 || !Array.isArray(observations) || observations.length > mutants.length) throw new Error('Invalid mutation inputs');
  const expected = new Map();
  for (const mutant of mutants) {
    if (!keys(mutant, new Set(['id', 'expectation'])) || typeof mutant.id !== 'string' || !id.test(mutant.id) || expected.has(mutant.id) || !['DETECTABLE', 'EQUIVALENT'].includes(mutant.expectation)) throw new Error('Invalid or duplicate mutant fixture');
    expected.set(mutant.id, mutant.expectation);
  }
  if ([...expected.values()].some(value => value === 'DETECTABLE') === false || [...expected.values()].some(value => value === 'EQUIVALENT') === false) throw new Error('Detectable and equivalent controls required');
  const observed = new Map();
  for (const observation of observations) {
    if (!keys(observation, new Set(['id', 'outcome'])) || !expected.has(observation.id) || observed.has(observation.id) || !['FAILED', 'PASSED', 'TIMEOUT', 'INFRASTRUCTURE_ERROR'].includes(observation.outcome)) throw new Error('Invalid or duplicate mutation observation');
    observed.set(observation.id, observation.outcome);
  }
  const counts = {killed: 0, survived: 0, equivalent: 0, falseKill: 0, timeout: 0, infrastructureError: 0, missing: 0};
  const results = [];
  for (const [mutantId, expectation] of expected) {
    const outcome = observed.get(mutantId) ?? 'MISSING';
    const category = outcome === 'TIMEOUT' ? 'timeout' : outcome === 'INFRASTRUCTURE_ERROR' ? 'infrastructureError' : outcome === 'MISSING' ? 'missing' :
      expectation === 'DETECTABLE' ? (outcome === 'FAILED' ? 'killed' : 'survived') : (outcome === 'PASSED' ? 'equivalent' : 'falseKill');
    counts[category]++;
    results.push({id: mutantId, expectation, outcome, category});
  }
  const complete = counts.killed + counts.equivalent === mutants.length;
  return {schemaVersion: 1, scope: 'Supplied disposable mutant outcomes only', status: complete ? 'MUTATION_ACCOUNTED' : 'MUTATION_INCOMPLETE', counts, results, productionReady: false, deploymentAuthorized: false};
}
