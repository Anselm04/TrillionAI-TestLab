import test from 'node:test';
import assert from 'node:assert/strict';
import {assessRouteComparison as assess} from '../src/route-comparison-accounting.js';

const expected = 'a'.repeat(64);
const workloads = [{id: 'summary', expected}];
const route = (routeId, actual, extra = {}) => ({
  workloadId: 'summary', routeId, actual, digest: actual === 'MATCH_DIGEST' ? expected : undefined,
  latencyMs: 20, memoryBytes: 1024, fallback: false, policy: 'ADHERED', ...extra,
});

test('records two matching routes without selecting one', () => {
  const result = assess(workloads, [route('alpha', 'MATCH_DIGEST', {latencyMs: 10}), route('beta', 'MATCH_DIGEST', {latencyMs: 40, memoryBytes: 2048})]);
  assert.equal(result.status, 'ROUTE_COMPARISON_RECORDED');
  assert.equal(result.selectedRoute, null);
  assert.equal(result.counts.match, 2);
  assert.equal(result.productionReady, false);
  assert.equal(result.deploymentAuthorized, false);
});

test('a vendor rank is rejected and a policy violation is not a pass', () => {
  assert.throws(() => assess(workloads, [route('alpha', 'MATCH_DIGEST', {vendorRank: 1}), route('beta', 'MATCH_DIGEST')]));
  const violated = assess(workloads, [route('alpha', 'MATCH_DIGEST'), route('beta', 'MATCH_DIGEST', {policy: 'VIOLATED'})]);
  assert.equal(violated.status, 'ROUTE_COMPARISON_FAILED');
  assert.equal(violated.counts.policyViolation, 1);
  assert.equal(violated.selectedRoute, null);
});

test('mismatch, timeout, fallback and a single route stay unqualified', () => {
  const mismatched = assess(workloads, [route('alpha', 'MATCH_DIGEST'), route('beta', 'MISMATCH')]);
  assert.equal(mismatched.status, 'ROUTE_COMPARISON_FAILED');
  assert.equal(mismatched.counts.mismatch, 1);
  const timedOut = assess(workloads, [route('alpha', 'MATCH_DIGEST'), route('beta', 'TIMEOUT')]);
  assert.equal(timedOut.status, 'ROUTE_COMPARISON_FAILED');
  const fallback = assess(workloads, [route('alpha', 'MATCH_DIGEST'), route('beta', 'MATCH_DIGEST', {fallback: true})]);
  assert.equal(fallback.status, 'ROUTE_COMPARISON_RECORDED');
  assert.equal(fallback.counts.fallback, 1);
  assert.equal(fallback.selectedRoute, null);
  const single = assess(workloads, [route('alpha', 'MATCH_DIGEST')]);
  assert.equal(single.status, 'ROUTE_COMPARISON_INCOMPLETE');
  assert.equal(single.counts.missingRoute, 1);
});

test('rejects a claimed match that is not the independent expected digest', () => {
  assert.throws(() => assess(workloads, [route('alpha', 'MATCH_DIGEST', {digest: 'b'.repeat(64)}), route('beta', 'MATCH_DIGEST')]));
  assert.throws(() => assess([{id: 'summary', expected: 'not-a-digest'}], []));
});
