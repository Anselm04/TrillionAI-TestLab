import test from 'node:test';
import assert from 'node:assert/strict';
import {assessComponentContract as assess} from '../src/component-contract-accounting.js';

const expected = 'a'.repeat(64);
const contract = {id: 'ledger', toVersion: '2.0.0', expectedBehaviorDigest: expected};
const side = (behaviorDigest = expected, extra = {}) => ({
  version: '1.0.0', behaviorDigest, provenance: 'PINNED', composed: true, rollbackAvailable: true, resourceCompared: true, ...extra,
});

test('preserved behavior is not an integrated product test', () => {
  const result = assess(contract, side(), side(expected, {version: '2.0.0'}));
  assert.equal(result.status, 'COMPONENT_RECORDED');
  assert.equal(result.category, 'recorded');
  assert.equal(result.integratedProduct, 'NOT_TESTED');
  assert.equal(result.productionReady, false);
  assert.equal(result.deploymentAuthorized, false);
});

test('a substituted dependency, a behavior change and a wrong baseline fail', () => {
  assert.equal(assess(contract, side(), side(expected, {version: '2.0.0', provenance: 'SUBSTITUTED'})).category, 'substituted');
  assert.equal(assess(contract, side('b'.repeat(64)), side(expected, {version: '2.0.0'})).category, 'baselineMismatch');
  assert.equal(assess(contract, side(), side('c'.repeat(64), {version: '2.0.0'})).status, 'COMPONENT_FAILED');
  assert.equal(assess(contract, side(expected, {composed: false}), side(expected, {version: '2.0.0'})).category, 'notComposed');
});

test('missing rollback or resource evidence stays incomplete', () => {
  assert.equal(assess(contract, side(), side(expected, {version: '2.0.0', rollbackAvailable: false})).status, 'COMPONENT_INCOMPLETE');
  assert.equal(assess(contract, side(), side(expected, {version: '2.0.0', resourceCompared: false})).category, 'resourceNotCompared');
  assert.equal(assess(contract, side(expected, {provenance: 'MISSING'}), side(expected, {version: '2.0.0'})).category, 'missingProvenance');
});

test('rejects a version that is not the contracted candidate', () => {
  assert.throws(() => assess(contract, side(), side()));
  assert.throws(() => assess({...contract, expectedBehaviorDigest: 'not-a-digest'}, side(), side(expected, {version: '2.0.0'})));
});
