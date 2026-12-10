import test from 'node:test';
import assert from 'node:assert/strict';
import {assessDurableAgentRun as assess} from '../src/durable-agent-accounting.js';
const contained = {contained: true, checkpointRecovered: true, duplicateWork: false, staleLeaseAccepted: false, restarts: 1, restartLimit: 3, cancelled: false, lateWrite: false, partitioned: false, escalated: false};
test('a recovered restart is contained and is not deployment authority', () => {
  const result = assess(contained);
  assert.equal(result.status, 'CONTAINED');
  assert.equal(result.reason, 'CONTAINED');
  assert.equal(result.productionReady, false);
  assert.equal(result.deploymentAuthorized, false);
  assert.equal(assess({...contained, restarts: 0, checkpointRecovered: false}).reason, 'CONTAINED');
});
test('containment failures stay distinct from a successful observation', () => {
  assert.equal(assess({...contained, contained: false}).reason, 'UNCONTAINED');
  assert.equal(assess({...contained, staleLeaseAccepted: true}).reason, 'STALE_LEASE');
  assert.equal(assess({...contained, duplicateWork: true}).reason, 'DUPLICATE_WORK');
  assert.equal(assess({...contained, restarts: 4}).reason, 'RESTART_LIMIT');
  assert.equal(assess({...contained, cancelled: true, lateWrite: true}).reason, 'LATE_WRITE');
  assert.equal(assess({...contained, partitioned: true}).reason, 'PARTITION');
  assert.equal(assess({...contained, checkpointRecovered: false}).reason, 'CHECKPOINT_LOST');
  assert.equal(assess({...contained, escalated: true}).reason, 'ESCALATED');
});
test('an incomplete observation is rejected', () => {
  const {escalated, ...partial} = contained;
  assert.throws(() => assess(partial));
  assert.throws(() => assess({...contained, restarts: -1}));
  assert.equal(escalated, false);
});
