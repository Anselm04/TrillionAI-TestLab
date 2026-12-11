import assert from 'node:assert/strict';
import {mkdtemp, rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {ApiResources} from '../src/api-resources.js';

import {bindAccountDeletionInventory} from '../src/deletion-inventory-binding.js';

const caller = {tenantId: 'fixture-tenant', userId: 'fixture-subject', permissions: ['account:erasure'], aal2: true};

test('account deletion requests are specific to the verified subject and support idempotent withdrawal across restart', async t => {
  const root = await mkdtemp(join(tmpdir(), 'testlab-account-deletion-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const path = join(root, 'api.sqlite');
  let resources = new ApiResources(path);
  try {
    assert.equal(resources.getAccountDeletion(caller), null);
    assert.throws(() => resources.requestAccountDeletion({...caller, aal2: false}, 'weak'), /ACCOUNT_MFA_REQUIRED/);
    assert.throws(() => resources.requestAccountDeletion({...caller, permissions: []}, 'denied'), /ACCESS_DENIED/);
    const request = resources.requestAccountDeletion(caller, 'original-request');
    assert.equal(request.status, 'REQUESTED');
    assert.equal(resources.requestAccountDeletion(caller, 'original-request').id, request.id);
    assert.throws(() => resources.requestAccountDeletion(caller, 'unexpected-second-request'), /ACCOUNT_REQUEST_ALREADY_PENDING/);
    assert.equal(resources.getAccountDeletion({...caller, userId: 'other-user'}), null);
    assert.equal(resources.cancelAccountDeletion({...caller, tenantId: 'other-tenant'}, request.id), null);
    assert.equal(resources.cancelAccountDeletion({...caller, userId: 'other-user'}, request.id), null);
    resources.close();
    resources = new ApiResources(path);
    assert.deepEqual(resources.getAccountDeletion(caller), request);
    const cancelled = resources.cancelAccountDeletion(caller, request.id);
    assert.equal(cancelled.status, 'CANCELLED');
    assert.deepEqual(resources.cancelAccountDeletion(caller, request.id), cancelled);
    assert.deepEqual(resources.requestAccountDeletion(caller, 'original-request'), cancelled);
    const fresh = resources.requestAccountDeletion(caller, 'explicit-new-request');
    assert.notEqual(fresh.id, request.id);
    assert.equal(resources.getAccountDeletion(caller).id, fresh.id);
    await assert.rejects(
      bindAccountDeletionInventory({resources, principal: caller, expectedRequestId: request.id}),
      /specified deletion request is no longer pending/
    );
    assert.throws(() => resources.recordDeletionInventoryBinding(caller, {
      requestId: request.id, inventorySha256: 'a'.repeat(64), summary: {}
    }), /Open deletion request required/);
  } finally {
    resources.close();
  }
});
