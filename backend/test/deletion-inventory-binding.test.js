import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {chmod, copyFile, lstat, mkdir, mkdtemp, rm, writeFile} from 'node:fs/promises';
import {DatabaseSync} from 'node:sqlite';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {fileURLToPath} from 'node:url';
import {ApiResources} from '../src/api-resources.js';
import {bindAccountDeletionInventory} from '../src/deletion-inventory-binding.js';

async function settle(path) {
  const database = new DatabaseSync(path);
  database.exec('PRAGMA wal_checkpoint(TRUNCATE)');
  database.close();
}
const sha = 'a'.repeat(64);
const subjectId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const principal = {tenantId: 'tenant-a', userId: subjectId, permissions: ['account:erasure'], aal2: true};

async function layout(t) {
  const root = await mkdtemp(join(tmpdir(), 'testlab-deletion-binding-'));
  const workspaceRoot = join(root, 'workspace');
  await mkdir(workspaceRoot, {mode: 0o700});
  t.after(() => rm(root, {recursive: true, force: true}));
  return {root, workspaceRoot, stores: {api: join(root, 'inactive-api.sqlite')}, requestDatabase: join(root, 'requests.sqlite')};
}

test('an open deletion request binds to an inactive inventory and does not erase it', async t => {
  const f = await layout(t);
  const inactive = new ApiResources(f.stores.api);
  try {
    inactive.configureExecutionCredits(true);
    inactive.applyExecutionCreditEvent({id: 'plan', tenant: 'tenant-a', kind: 'ENTITLEMENT',
      generation: 1, expires: Date.now() + 300000, spendLimit: 500000, simultaneous: 1});
    inactive.applyExecutionCreditEvent({id: 'credit', tenant: 'tenant-a', kind: 'CREDIT', units: 500000});
    inactive.bind('run', 'tenant-report', 'tenant-a');
    inactive.bindExecution({jobId: 'target-job', tenant: 'tenant-a', expiresAt: Date.now() + 60000,
      authority: {userId: subjectId, tenantId: 'tenant-a', aal2: true}, credit: {requestId: 'target-job', project: 'fixture', revision: sha}});
    inactive.blockExecution('target-job', {unconfirmed: true});
  } finally {
    inactive.close();
  }
  await chmod(f.stores.api, 0o600);
  const resources = new ApiResources(f.requestDatabase);
  try {
    const request = resources.requestAccountDeletion(principal, 'reviewed-request');
    const first = await bindAccountDeletionInventory({resources, principal, workspaceRoot: f.workspaceRoot, stores: f.stores});
    assert.equal(first.requestId, request.id);
    assert.equal(first.deletionAuthorized, false);
    assert.equal(first.erasureExecuted, false);
    assert.equal(first.summary.financialRecords, 'RETAIN');
    assert.equal(first.summary.evidenceRecords, 'RETAIN');
    assert.equal(first.summary.sharedAssets, 'RETAIN_TENANT_CUSTODY');
    assert.deepEqual(first.summary.openSubjectExecutions, [{state: 'NEEDS_RECONCILIATION', count: 1}]);
    assert.deepEqual(first.summary.omittedStores, ['submissions', 'hcie']);
    const second = await bindAccountDeletionInventory({resources, principal, workspaceRoot: f.workspaceRoot, stores: f.stores});
    assert.deepEqual(second, first);
    assert.equal(resources.getAccountDeletion(principal).status, 'REQUESTED');
    const changed = new ApiResources(f.stores.api);
    try {
      changed.bind('run', 'added-report', 'tenant-a');
    } finally {
      changed.close();
    }
    await settle(f.stores.api);
    await chmod(f.stores.api, 0o600);
    await assert.rejects(bindAccountDeletionInventory({resources, principal, workspaceRoot: f.workspaceRoot, stores: f.stores}), /already bound to another inventory/);
    const observed = new DatabaseSync(f.stores.api, {readOnly: true});
    try {
      assert.equal(observed.prepare("SELECT COUNT(*) AS n FROM api_ownership").get().n, 3);
      assert.equal(observed.prepare("SELECT COUNT(*) AS n FROM api_credit_events").get().n, 2);
    } finally {
      observed.close();
    }
    await settle(f.stores.api);
    assert.throws(() => resources.recordDeletionInventoryBinding(principal, {
      requestId: request.id, inventorySha256: 'b'.repeat(64), summary: {financialRecords: 'DELETE'}
    }), /already bound/);
    const requests = new DatabaseSync(f.requestDatabase);
    try {
      assert.throws(() => requests.exec('UPDATE api_account_deletion_bindings SET deletion_authorized=1'), /CHECK constraint failed/);
      assert.throws(() => requests.exec('UPDATE api_account_deletion_bindings SET erasure_executed=1'), /CHECK constraint failed/);
    } finally {
      requests.close();
    }
    resources.cancelAccountDeletion(principal, request.id);
    await assert.rejects(bindAccountDeletionInventory({resources, principal, workspaceRoot: f.workspaceRoot, stores: f.stores}), /Open deletion request required/);
    const configPath = join(f.root, 'binding-config.json');
    const fresh = resources.requestAccountDeletion(principal, 'operator-request');
    await writeFile(configPath, JSON.stringify({
      tenantId: principal.tenantId, subjectId: principal.userId, workspaceRoot: f.workspaceRoot,
      stores: f.stores, requestDatabase: f.requestDatabase
    }), {mode: 0o600});
    resources.close();
    await chmod(f.requestDatabase, 0o600);
    const cli = fileURLToPath(new URL('../../scripts/testlab-deletion-binding.mjs', import.meta.url));
    const outcome = spawnSync(process.execPath, [cli, configPath], {encoding: 'utf8', timeout: 10000});
    assert.ifError(outcome.error);
    assert.equal(outcome.status, 0, outcome.stderr);
    const printed = JSON.parse(outcome.stdout);
    assert.equal(printed.requestId, fresh.id);
    assert.equal(printed.deletionAuthorized, false);
    assert.equal(printed.erasureExecuted, false);
  } finally {
    try { resources.close(); } catch { /* already closed before the operator command */ }
  }
});

test('the binding CLI refuses to open an unsafe request database or an inventory copy for writing', async t => {
  const f = await layout(t);
  const resources = new ApiResources(f.stores.api);
  resources.close();
  await chmod(f.stores.api, 0o600);
  const cli = fileURLToPath(new URL('../../scripts/testlab-deletion-binding.mjs', import.meta.url));
  const configPath = join(f.root, 'binding-config.json');
  const config = {
    tenantId: principal.tenantId, subjectId: principal.userId, workspaceRoot: f.workspaceRoot,
    stores: f.stores
  };
  const cases = [
    [f.stores.api, /separate from the inactive retention stores/],
    [join(f.workspaceRoot, 'requests.sqlite'), /outside submitted sources/],
    [f.requestDatabase, /ENOENT/]
  ];
  for (const [requestDatabase, error] of cases) {
    await writeFile(configPath, JSON.stringify({...config, requestDatabase}), {mode: 0o600});
    const result = spawnSync(process.execPath, [cli, configPath], {encoding: 'utf8', timeout: 10000});
    assert.ifError(result.error);
    assert.equal(result.status, 1, result.stderr);
    assert.match(result.stderr, error);
    assert.equal(result.stdout, '');
  }
  await assert.rejects(lstat(f.requestDatabase), {code: 'ENOENT'});
  await assert.rejects(lstat(join(f.workspaceRoot, 'requests.sqlite')), {code: 'ENOENT'});
});

test('protected operator commands attach matching dual-role inventory evidence to the exact pending request', async t => {
  const f = await layout(t);
  const inactive = new ApiResources(f.stores.api);
  inactive.bind('run', 'tenant-report', principal.tenantId);
  inactive.close();
  await chmod(f.stores.api, 0o600);
  const config = {tenantId: principal.tenantId, subjectId: principal.userId, workspaceRoot: f.workspaceRoot, stores: f.stores};
  const resources = new ApiResources(f.requestDatabase);
  const request = resources.requestAccountDeletion(principal, 'dual-inventory');
  const initial = await bindAccountDeletionInventory({resources, principal, ...config});
  resources.close();
  await chmod(f.requestDatabase, 0o600);

  async function signInventory(role) {
    const snapshot = join(f.root, role + '.sqlite');
    await copyFile(f.stores.api, snapshot);
    await chmod(snapshot, 0o600);
    const {publicKey, privateKey} = generateKeyPairSync('ed25519');
    const path = join(f.root, role + '.json');
    await writeFile(path, JSON.stringify({...config, stores: {api: snapshot},
      attestation: {role, requestId: request.id, privateKeyPem: privateKey.export({type: 'pkcs8', format: 'pem'})}}), {mode: 0o600});
    const cli = fileURLToPath(new URL('../../scripts/testlab-retention.mjs', import.meta.url));
    const result = spawnSync(process.execPath, [cli, path], {encoding: 'utf8', timeout: 10000});
    assert.ifError(result.error);
    assert.equal(result.status, 0, result.stderr);
    return {publicKey: publicKey.export({type: 'spki', format: 'pem'}), receipt: JSON.parse(result.stdout)};
  }
  const [collector, reviewer] = await Promise.all(['collector', 'reviewer'].map(signInventory));
  const review = {collectorPublicKeyPem: collector.publicKey, reviewerPublicKeyPem: reviewer.publicKey,
    collector: collector.receipt, reviewer: reviewer.receipt};
  const path = join(f.root, 'binding.json');
  const cli = fileURLToPath(new URL('../../scripts/testlab-deletion-binding.mjs', import.meta.url));
  async function bind(evidence, expectedId = request.id) {
    await writeFile(path, JSON.stringify({...config, requestDatabase: f.requestDatabase, review: evidence}), {mode: 0o600});
    const result = spawnSync(process.execPath, [cli, path, expectedId], {encoding: 'utf8', timeout: 10000});
    assert.ifError(result.error);
    return result;
  }
  const swappedRoles = await bind({...review, collector: reviewer.receipt, reviewer: collector.receipt,
    collectorPublicKeyPem: reviewer.publicKey, reviewerPublicKeyPem: collector.publicKey});
  assert.equal(swappedRoles.status, 1);
  const duplicate = await bind({...review, reviewerPublicKeyPem: collector.publicKey});
  assert.equal(duplicate.status, 1);
  const altered = structuredClone(review);
  altered.reviewer.body.inventorySha256 = 'f'.repeat(64);
  assert.equal((await bind(altered)).status, 1);

  const result = await bind(review);
  assert.equal(result.status, 0, result.stderr);
  const attached = JSON.parse(result.stdout);
  assert.equal(attached.boundAt, initial.boundAt);
  assert.equal(attached.inventorySha256, initial.inventorySha256);
  assert.match(attached.reviewSha256, /^[a-f0-9]{64}$/);
  assert.equal(attached.deletionAuthorized, false);
  assert.equal(attached.erasureExecuted, false);
  assert.deepEqual(JSON.parse((await bind(review)).stdout), attached);

  const reopened = new ApiResources(f.requestDatabase);
  reopened.cancelAccountDeletion(principal, request.id);
  const next = reopened.requestAccountDeletion(principal, 'replacement-inventory');
  reopened.close();
  assert.equal((await bind(review, next.id)).status, 1);
});

test('legacy retention binding preserves unknown subject coverage and unavailable credit checks', async t => {
  const f = await layout(t);
  const old = new DatabaseSync(f.stores.api);
  old.exec("CREATE TABLE api_ownership(kind TEXT,id TEXT,tenant TEXT); INSERT INTO api_ownership VALUES('execution','legacy-job','tenant-a')");
  old.close();
  await chmod(f.stores.api, 0o600);
  const resources = new ApiResources(f.requestDatabase);
  t.after(() => resources.close());
  resources.requestAccountDeletion(principal, 'legacy');
  const bound = await bindAccountDeletionInventory({...f, resources, principal});
  assert.equal(bound.summary.openSubjectExecutions, null);
  assert.equal(bound.summary.unattributedExecutions, null);
  assert.equal(bound.summary.creditReconciliation.status, 'NOT_AVAILABLE');
  assert.equal(bound.summary.unaccountedHcieRuns, null);
  assert.equal(bound.deletionAuthorized, false);
  assert.equal(bound.erasureExecuted, false);
});
