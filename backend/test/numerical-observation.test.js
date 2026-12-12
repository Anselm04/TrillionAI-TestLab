import test from 'node:test';
import assert from 'node:assert/strict';
import {assessNumericalObservations as assess} from '../src/numerical-observation.js';

const cases = [
  {id: 'overflow', kind: 'OVERFLOW', expected: 'OVERFLOW', tolerance: 0, unit: 'count'},
  {id: 'rounding', kind: 'ROUNDING', expected: 0.1, tolerance: 0.0001, unit: '1'},
  {id: 'unit', kind: 'UNIT', expected: 3, tolerance: 0, unit: 'm'},
  {id: 'tolerance', kind: 'TOLERANCE', expected: 10, tolerance: 0.5, unit: 'm'},
];
const observations = [
  {id: 'overflow', actual: 'OVERFLOW', unit: 'count'},
  {id: 'rounding', actual: 0.1, unit: '1'},
  {id: 'unit', actual: 3, unit: 'm'},
  {id: 'tolerance', actual: 10.4, unit: 'm'},
];

test('matching supplied observations are not a proof for every input', () => {
  const result = assess(cases, observations);
  assert.equal(result.status, 'NUMERICAL_RECORDED');
  assert.equal(result.proof, 'NOT_A_PROOF');
  assert.equal(result.allInputs, false);
  assert.equal(result.counts.recorded, 4);
  assert.deepEqual(result.missingKinds, []);
  assert.equal(result.productionReady, false);
  assert.equal(result.deploymentAuthorized, false);
});

test('a finite value is not an overflow and a unit change is not rounding error', () => {
  const finiteOverflow = observations.map(item => item.id === 'overflow' ? {...item, actual: 1} : item);
  assert.equal(assess(cases, finiteOverflow).status, 'NUMERICAL_FAILED');
  assert.equal(assess(cases, finiteOverflow).counts.mismatch, 1);
  const wrongUnit = observations.map(item => item.id === 'tolerance' ? {...item, unit: 'ft'} : item);
  const failed = assess(cases, wrongUnit);
  assert.equal(failed.status, 'NUMERICAL_FAILED');
  assert.equal(failed.counts.unitMismatch, 1);
  assert.equal(failed.proof, 'NOT_A_PROOF');
});

test('a missing kind or observation stays incomplete', () => {
  const narrowed = cases.filter(item => item.kind !== 'OVERFLOW');
  const result = assess(narrowed, observations.filter(item => item.id !== 'overflow'));
  assert.equal(result.status, 'NUMERICAL_INCOMPLETE');
  assert.deepEqual(result.missingKinds, ['OVERFLOW']);
  assert.equal(assess(cases, observations.filter(item => item.id !== 'rounding')).counts.missing, 1);
});

test('rejects a tolerance on an overflow tag and a non-finite number', () => {
  assert.throws(() => assess(cases.map(item => item.id === 'overflow' ? {...item, tolerance: 1} : item), observations));
  assert.throws(() => assess(cases, observations.map(item => item.id === 'rounding' ? {...item, actual: Number.NaN} : item)));
  assert.throws(() => assess(cases.map(item => item.id === 'unit' ? {...item, expected: 'OVERFLOW'} : item), observations));
});
