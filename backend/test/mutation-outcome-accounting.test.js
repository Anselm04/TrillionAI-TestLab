import test from 'node:test';
import assert from 'node:assert/strict';
import {assessMutationOutcomes as assess} from '../src/mutation-outcome-accounting.js';
const mutants = [{id: 'fault', expectation: 'DETECTABLE'}, {id: 'same', expectation: 'EQUIVALENT'}];
test('a killed fault and a passing equivalent mutant are accounted separately from coverage', () => {
  const result = assess(mutants, [{id: 'fault', outcome: 'FAILED'}, {id: 'same', outcome: 'PASSED'}]);
  assert.equal(result.status, 'MUTATION_ACCOUNTED');
  assert.equal(result.counts.killed, 1);
  assert.equal(result.counts.equivalent, 1);
  assert.equal(result.productionReady, false);
  assert.equal(result.deploymentAuthorized, false);
});
test('a passing fault survives and a failing equivalent mutant is not a kill', () => {
  const result = assess(mutants, [{id: 'fault', outcome: 'PASSED'}, {id: 'same', outcome: 'FAILED'}]);
  assert.equal(result.status, 'MUTATION_INCOMPLETE');
  assert.equal(result.counts.survived, 1);
  assert.equal(result.counts.falseKill, 1);
  assert.equal(result.counts.killed, 0);
});
test('timeout, infrastructure error and a missing result are not kills', () => {
  for (const outcome of ['TIMEOUT', 'INFRASTRUCTURE_ERROR', null]) {
    const observations = [{id: 'same', outcome: 'PASSED'}, ...(outcome ? [{id: 'fault', outcome}] : [])];
    const result = assess(mutants, observations);
    assert.equal(result.status, 'MUTATION_INCOMPLETE');
    assert.equal(result.counts.killed, 0);
  }
});
test('source text, coverage and one-sided fixtures are rejected', () => {
  assert.throws(() => assess([{id: 'fault', expectation: 'DETECTABLE', source: 'customer'}, {id: 'same', expectation: 'EQUIVALENT'}], []));
  assert.throws(() => assess(mutants, [{id: 'fault', outcome: 'FAILED', coverage: 100}, {id: 'same', outcome: 'PASSED'}]));
  assert.throws(() => assess([{id: 'fault', expectation: 'DETECTABLE'}, {id: 'other', expectation: 'DETECTABLE'}], []));
  assert.throws(() => assess(mutants, [{id: 'fault', outcome: 'FAILED'}, {id: 'fault', outcome: 'FAILED'}]));
});
