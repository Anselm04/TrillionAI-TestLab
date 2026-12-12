import test from 'node:test';
import assert from 'node:assert/strict';
import {assessRemoteWorkspace as assess} from '../src/remote-workspace-accounting.js';

const contained = {
  authenticated: true,
  deviceCompatible: true,
  handoffCompleted: true,
  reconnected: true,
  isolated: true,
  cleanedUp: true,
  withinResourceBounds: true,
  productionSecretsPresent: false,
};

test('a contained observation does not open a session', () => {
  const result = assess(contained);
  assert.equal(result.status, 'WORKSPACE_CONTAINED');
  assert.equal(result.reason, 'CONTAINED');
  assert.equal(result.sessionOpened, false);
  assert.equal(result.productionReady, false);
  assert.equal(result.deploymentAuthorized, false);
});

test('secrets, isolation and cleanup failures are not containment', () => {
  assert.equal(assess({...contained, productionSecretsPresent: true}).reason, 'PRODUCTION_SECRET');
  assert.equal(assess({...contained, authenticated: false, productionSecretsPresent: true}).reason, 'PRODUCTION_SECRET');
  assert.equal(assess({...contained, isolated: false}).reason, 'NOT_ISOLATED');
  assert.equal(assess({...contained, cleanedUp: false}).reason, 'CLEANUP_INCOMPLETE');
  assert.equal(assess({...contained, reconnected: false}).status, 'WORKSPACE_NOT_CONTAINED');
  assert.equal(assess({...contained, withinResourceBounds: false}).reason, 'RESOURCE_BOUND');
});

test('rejects a partial observation', () => {
  const {cleanedUp, ...partial} = contained;
  assert.throws(() => assess(partial));
  assert.throws(() => assess({...contained, sessionOpened: true}));
});
