import test from 'node:test';
import assert from 'node:assert/strict';
import {assessOracleIndependence as assess} from '../src/oracle-independence.js';

const expected = 'a'.repeat(64);
const implementation = 'b'.repeat(64);
const oracle = (id, source, expectedDigest = expected) => ({id, source, expectedDigest, implementationDigest: implementation});

test('a requirement oracle is not established as correct', () => {
  const result = assess([oracle('retention', 'REQUIREMENT'), oracle('bound', 'INVARIANT', 'c'.repeat(64))]);
  assert.equal(result.status, 'ORACLE_INDEPENDENT');
  assert.equal(result.correctness, 'NOT_ESTABLISHED');
  assert.equal(result.counts.independent, 2);
  assert.equal(result.productionReady, false);
  assert.equal(result.deploymentAuthorized, false);
});

test('an implementation copy and a reused digest are unsupported', () => {
  const copied = assess([oracle('retention', 'IMPLEMENTATION')]);
  assert.equal(copied.status, 'ORACLE_UNSUPPORTED');
  assert.equal(copied.counts.copied, 1);
  assert.equal(copied.correctness, 'NOT_ESTABLISHED');
  const reused = assess([oracle('retention', 'REFERENCE', implementation)]);
  assert.equal(reused.results[0].category, 'copied');
  assert.equal(reused.status, 'ORACLE_UNSUPPORTED');
});

test('rejects an unknown source', () => {
  assert.throws(() => assess([oracle('retention', 'MODEL')]));
  assert.throws(() => assess([oracle('retention', 'REQUIREMENT', 'not-a-digest')]));
});
