import test from 'node:test';
import assert from 'node:assert/strict';
import {assessWorkloadCredential as assess} from '../src/workload-credential-accounting.js';
const credential = {id: 'cred-1', subject: 'worker-a', tenant: 'tenant-a', audience: 'formal-review', scopes: ['runs:read'], expiresAt: 1000, revoked: false};
const use = {subject: 'worker-a', tenant: 'tenant-a', audience: 'formal-review', scopes: ['runs:read'], replay: false};
test('a current scoped credential is accepted and is not deployment authority', () => {
  const result = assess(credential, use, 999);
  assert.equal(result.status, 'ACCEPTED');
  assert.equal(result.reason, 'ACCEPTED');
  assert.equal(result.productionReady, false);
  assert.equal(result.deploymentAuthorized, false);
});
test('expiry, revocation, replay, tenant, audience, subject and scope escalation are separate rejections', () => {
  assert.equal(assess(credential, use, 1000).reason, 'EXPIRED');
  assert.equal(assess({...credential, revoked: true}, use, 1).reason, 'REVOKED');
  assert.equal(assess(credential, {...use, replay: true}, 1).reason, 'REPLAY');
  assert.equal(assess(credential, {...use, tenant: 'tenant-b'}, 1).reason, 'TENANT_MISMATCH');
  assert.equal(assess(credential, {...use, audience: 'other-service'}, 1).reason, 'AUDIENCE_MISMATCH');
  assert.equal(assess(credential, {...use, subject: 'worker-b'}, 1).reason, 'SUBJECT_MISMATCH');
  assert.equal(assess(credential, {...use, scopes: ['runs:read', 'runs:submit']}, 1).reason, 'SCOPE_ESCALATION');
});
test('secrets and malformed observations are rejected', () => {
  assert.throws(() => assess({...credential, token: 'secret'}, use, 1));
  assert.throws(() => assess(credential, {...use, scopes: []}, 1));
  assert.throws(() => assess(credential, use, -1));
});
