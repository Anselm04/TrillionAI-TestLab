import assert from 'node:assert/strict';
import test from 'node:test';
import {
  executeDefensiveAssurance,
  executeIsolationControls,
  executeMemorySafetyControls,
  executeRotationControls,
  executeSupplyChainControls,
} from '../src/security-defensive-controls.js';

test('rotation, supply-chain, bounded memory and process policy controls execute', () => {
  const rotation = executeRotationControls();
  assert.equal(rotation.observations.find(item => item.id === 'active-key-current').actual, 'ACCEPT');
  assert.equal(rotation.observations.find(item => item.id === 'retired-key-on-current').actual, 'REJECT');
  assert.equal(rotation.observations.find(item => item.id === 'unknown-key').actual, 'REJECT');
  const supply = executeSupplyChainControls();
  assert.equal(supply.observations.find(item => item.id === 'clean-signed-evidence').actual, 'ACCEPT');
  assert.equal(supply.observations.find(item => item.id === 'tampered-sbom-signature').actual, 'REJECT');
  assert.equal(supply.observations.find(item => item.id === 'critical-vulnerability').actual, 'REJECT');
  assert.equal(supply.observations.find(item => item.id === 'substituted-artifact').actual, 'REJECT');
  const memory = executeMemorySafetyControls();
  assert.equal(memory.observations.find(item => item.id === 'in-bounds-access').actual, 'ACCEPT');
  assert.equal(memory.observations.find(item => item.id === 'out-of-bounds-write').actual, 'REJECT');
  assert.equal(memory.observations.find(item => item.id === 'use-after-free').actual, 'REJECT');
  assert.equal(memory.observations.find(item => item.id === 'double-free').actual, 'REJECT');
  const isolation = executeIsolationControls();
  assert.equal(isolation.observations.find(item => item.id === 'stripped-child-environment').actual, 'ACCEPT');
  assert.equal(isolation.observations.find(item => item.id === 'production-secret-refused').actual, 'REJECT');
  assert.equal(isolation.observations.find(item => item.id === 'host-shell-refused').actual, 'REJECT');
  assert.equal(isolation.observations.find(item => item.id === 'approved-node-tool').actual, 'ACCEPT');
  assert.equal(isolation.observations.find(item => item.id === 'network-relaxation-refused').actual, 'REJECT');
});

test('combined defensive assurance covers every TI-09 domain without a safety claim', () => {
  const result = executeDefensiveAssurance();
  assert.equal(result.defensiveControlsPassed, true);
  assert.deepEqual(result.report.missingDomains, []);
  assert.equal(result.report.status, 'SECURITY_ASSURANCE_RECORDED');
  assert.equal(result.report.counts.falseAccept, 0);
  assert.equal(result.report.counts.falseReject, 0);
  assert.equal(result.memorySafetyProof, false);
  assert.equal(result.containerIsolation, false);
  assert.equal(result.independentQualification, 'NOT_PERFORMED');
  assert.equal(result.productionReady, false);
  assert.equal(result.deploymentAuthorized, false);
  assert.deepEqual(
    [...new Set(result.cases.map(item => item.domain))].sort(),
    ['ISOLATED_SCENARIO', 'MEMORY_SAFETY', 'ROTATION', 'SIGNATURE', 'SUPPLY_CHAIN'],
  );
});
