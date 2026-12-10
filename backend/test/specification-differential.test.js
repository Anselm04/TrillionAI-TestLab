import test from 'node:test';
import assert from 'node:assert/strict';
import {assessSpecificationDifferential as assess} from '../src/specification-differential.js';
const specification = [{id: 'balance', expected: 10, required: true}, {id: 'state', expected: 'settled', required: true}];
const baseline = {balance: 10, state: 'settled'};
test('a candidate that matches the specification is preserved and is not production acceptance', () => {
  const result = assess(specification, baseline, {balance: 10, state: 'settled', extra: true});
  assert.equal(result.status, 'DIFFERENTIAL_PASSED');
  assert.equal(result.counts.preserved, 2);
  assert.equal(result.productionReady, false);
  assert.equal(result.deploymentAuthorized, false);
});
test('agreement with a wrong baseline is not preservation', () => {
  const result = assess(specification, {balance: 9, state: 'settled'}, {balance: 9, state: 'settled'});
  assert.equal(result.status, 'DIFFERENTIAL_FAILED');
  assert.equal(result.counts.baselineMismatch, 1);
  assert.equal(result.counts.preserved, 1);
});
test('a specified change fails and a missing observation is unsupported', () => {
  assert.equal(assess(specification, baseline, {balance: 11, state: 'settled'}).status, 'DIFFERENTIAL_FAILED');
  assert.equal(assess(specification, baseline, {balance: 10}).status, 'DIFFERENTIAL_UNSUPPORTED');
  assert.equal(assess([{id: 'optional', expected: null, required: false}], {}, {}).status, 'DIFFERENTIAL_UNSUPPORTED');
});
test('duplicate, unbounded and non-scalar observations are rejected without changing the inputs', () => {
  const candidate = {balance: 10, state: 'settled'};
  assert.throws(() => assess([...specification, specification[0]], baseline, candidate));
  assert.throws(() => assess(specification, baseline, {balance: 10, state: {nested: true}}));
  assert.throws(() => assess(specification, baseline, {balance: Number.NaN, state: 'settled'}));
  assert.deepEqual(candidate, {balance: 10, state: 'settled'});
});
