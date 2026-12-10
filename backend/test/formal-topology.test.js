import test from 'node:test';
import assert from 'node:assert/strict';
import {assessFormalTopology as assess, registerFormalTopology as register} from '../src/formal-topology.js';
const topology = {tenantId: 'tenant-a', workerHost: 'formal-worker-a', reviewerHost: 'formal-reviewer-a'};
test('a registered topology names two hosts and does not qualify them', () => {
  const recorded = register({...topology, hostQualified: true, containmentQualified: true});
  assert.equal(recorded.hostQualified, false);
  assert.equal(recorded.containmentQualified, false);
  assert.throws(() => register({...topology, reviewerHost: topology.workerHost}));
  assert.throws(() => register({...topology, workerHost: 'Formal_Worker'}));
});
test('only the registered tenant and host pair is accepted', () => {
  const matched = assess(topology, topology);
  assert.equal(matched.status, 'REGISTERED');
  assert.equal(matched.hostQualified, false);
  assert.equal(matched.containmentQualified, false);
  assert.equal(matched.productionReady, false);
  assert.equal(matched.deploymentAuthorized, false);
  assert.equal(assess(topology, {...topology, tenantId: 'tenant-b'}).status, 'REJECTED');
  assert.equal(assess(topology, {...topology, workerHost: 'formal-reviewer-a', reviewerHost: 'formal-worker-a'}).status, 'REJECTED');
  assert.equal(assess(topology, {}).reason, 'TOPOLOGY_MISMATCH');
});
