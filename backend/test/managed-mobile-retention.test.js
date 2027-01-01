import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash, generateKeyPairSync, randomUUID} from 'node:crypto';
import {chmod, copyFile, mkdir, mkdtemp, readFile, rm, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {test} from 'node:test';
import {fileURLToPath} from 'node:url';
import {ApiResources} from '../src/api-resources.js';
import {attestAccountRetentionInventory, bindAccountDeletionInventory} from '../src/deletion-inventory-binding.js';
import {MobileJobs, runMobileJob} from '../src/mobile-jobs.js';
import {RackCoordinator} from '../src/rack-coordinator.js';
import {inventoryAccountRetention} from '../src/retention-inventory.js';
import {mobileFixture} from './fixtures/mobile-queue.mjs';

const owner = {tenantId: 'tenant-private', userId: randomUUID(), sessionSha256: 'c'.repeat(64), expiresAt: Date.now() + 600000, aal2: true,
  projects: ['secret-project'], permissions: ['mobile:read', 'mobile:submit', 'account:erasure']};
const peer = {...owner, userId: randomUUID()};
const foreign = {...owner, tenantId: 'other-private'};
const cli = fileURLToPath(new URL('../../scripts/testlab-retention.mjs', import.meta.url));
const hash = async path => createHash('sha256').update(await readFile(path)).digest('hex');

async function fixture(t, {age = 0, platform = 'android'} = {}) {
  const root = await mkdtemp(join(tmpdir(), 'testlab-inactive-mobile-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const workspaceRoot = join(root, 'workspace');
  await mkdir(workspaceRoot);
  const stores = {api: join(root, 'api.sqlite'), mobile: join(root, 'mobile.sqlite')};
  const queue = join(root, 'coordinator.sqlite');
  const api = new ApiResources(stores.api);
  const {options, execute} = mobileFixture(t, root, 'private-profile', platform);
  const profiles = [owner, foreign].map(({tenantId}, index) => ({...options.profiles[0],
    id: 'private-profile-' + index, tenantId, project: owner.projects[0]}));
  const clock = () => Date.now() - age;
  const jobs = new MobileJobs(queue, {...options, profiles, clock, managed: {mayDispatch: async () => true}});
  const rack = new RackCoordinator(join(root, 'rack.sqlite'), {clock});
  const worker = {host: 'private-runner', platform};
  const ids = [];
  const submit = (principal = owner) => {
    const [profile] = jobs.managedCatalog(principal).profiles;
    const job = jobs.submitManaged({...principal, expiresAt: clock() + 600000}, {
      profileId: profile.profileId, definitionSha256: profile.definitionSha256,
      requestId: (ids.length + 1).toString(16).padStart(32, '0')
    });
    api.bind('mobile', job.jobId, principal.tenantId);
    ids.push(job.jobId);
    return job.jobId;
  };
  try {
    rack.heartbeatHost(worker.host, [{id: 'private-device', platform: worker.platform, ready: true}]);
    const target = submit();
    const job = await jobs.poll(worker);
    assert.equal(job.jobId, target);
    const rackClient = {
      claim: async () => ({lease: await jobs.allocate(job, rack)}),
      finish: async lease => ({accepted: jobs.release(job, lease, rack, lease.receipt)})
    };
    const result = await runMobileJob({job, rackClient, execute});
    assert.equal(jobs.finish({...job, result}), true);
    assert.equal(jobs.getManaged(owner, target).state, 'REVIEWED');
    assert.equal(jobs.cancelManaged(owner, submit()).state, 'CANCELLED');
    const stopping = submit();
    assert.equal((await jobs.poll(worker)).jobId, stopping);
    assert.equal(jobs.cancelManaged(owner, stopping).state, 'CANCEL_REQUESTED');
    submit();
    assert.equal(jobs.finish({...await jobs.poll(worker), result: {status: 'BLOCKED'}}), true);
    const active = submit();
    assert.equal((await jobs.poll(worker)).jobId, active);
    submit();
    submit(peer);
    submit(foreign);
  } finally {
    jobs.close();
    rack.close();
    api.close();
  }
  await copyFile(queue, stores.mobile);
  await Promise.all(Object.values(stores).map(path => chmod(path, 0o600)));
  return {root, queue, ids, requestDatabase: join(root, 'request.sqlite'),
    config: {workspaceRoot, stores, tenantId: owner.tenantId, subjectId: owner.userId}};
}

function privateCounts(value, ids) {
  const text = JSON.stringify(value);
  for (const secret of [...ids, owner.userId, peer.userId, owner.sessionSha256, owner.tenantId,
    foreign.tenantId, 'private-profile', 'private-runner', 'private-device', 'secret-project', 'Offline fixture']) {
    assert.ok(!text.includes(secret), 'retention evidence disclosed a private fixture value');
  }
}

test('inactive mobile custody compares API ownership, isolates subject counts and preserves read-only stores', async t => {
  const {config, ids, root} = await fixture(t);
  const inventory = await inventoryAccountRetention(config);
  const mobile = inventory.stores.mobile;
  assert.equal(inventory.deletionAuthorized, false);
  assert.equal(mobile.disposition, 'RETAIN_TENANT_CUSTODY');
  assert.equal(mobile.mode, 'MANAGED');
  assert.equal(mobile.receiptVerification, 'NOT_PERFORMED');
  assert.deepEqual(mobile.subjectJobs, ['QUEUED', 'RUNNING', 'CANCEL_REQUESTED', 'BLOCKED', 'CANCELLED', 'REVIEWED']
    .map(state => ({state, count: 1})));
  assert.equal(mobile.subjectCustodyHolds, 5);
  assert.deepEqual(inventory.stores.api.tenantAssets, [{kind: 'mobile', count: 7}]);
  const other = await inventoryAccountRetention({...config, subjectId: peer.userId});
  assert.deepEqual(other.stores.mobile.subjectJobs, [{state: 'QUEUED', count: 1}]);
  assert.notDeepEqual(other.scope, inventory.scope);
  const unassociated = await inventoryAccountRetention({...config, subjectId: randomUUID()});
  assert.equal(unassociated.stores.mobile.subjectCustodyHolds, 0);
  const path = join(root, 'private.json');
  await writeFile(path, JSON.stringify(config), {mode: 0o600});
  const run = spawnSync(process.execPath, [cli, path], {encoding: 'utf8', timeout: 15000});
  assert.ifError(run.error);
  assert.equal(run.status, 0, run.stderr);
  assert.deepEqual(JSON.parse(run.stdout), inventory);
  privateCounts([other, inventory, run.stdout], ids);
  const invalid = {...config, stores: {...config.stores, mobile: join(root, owner.userId)}};
  await writeFile(path, JSON.stringify(invalid));
  const refused = spawnSync(process.execPath, [cli, path], {encoding: 'utf8', timeout: 15000});
  assert.ifError(refused.error);
  assert.equal(refused.status, 1);
  assert.equal(refused.stdout, '');
  assert.match(refused.stderr, /Managed mobile retention inventory unavailable/);
  privateCounts(refused.stderr, ids);
  for (const [name, store] of Object.entries(config.stores)) {
    assert.equal(await hash(store), inventory.stores[name].storeSha256);
  }
});

test('omissions, an operator queue, ambiguous ownership and inconsistent evidence prevent retention binding', async t => {
  const {root, queue, config, requestDatabase} = await fixture(t);
  const {stores} = config;
  const resources = new ApiResources(requestDatabase);
  t.after(() => resources.close());
  resources.requestAccountDeletion(owner, 'custody-review');
  const bind = stores => bindAccountDeletionInventory({...config, stores, resources, principal: owner});
  await assert.rejects(bind({api: stores.api}), /requires the restored managed mobile/);
  await assert.rejects(bind({...stores, mobile: stores.api}), /mobile custody/);
  await chmod(queue, 0o600);
  await assert.rejects(bind({...stores, mobile: queue}), /inactive restored/);
  for (const [store, sql] of [
    ['api', "DELETE FROM api_ownership WHERE tenant='other-private'"],
    ['api', "UPDATE api_ownership SET tenant='other-private'"],
    ['api', "UPDATE api_ownership SET id='11111111-1111-4111-8111-111111111111' WHERE tenant='other-private'"],
    ['mobile', "UPDATE mobile_queue_mode SET mode='OPERATOR'"],
    ['mobile', 'DELETE FROM mobile_queue_mode'],
    ['mobile', 'DELETE FROM mobile_managed_jobs'],
    ['mobile', 'DELETE FROM mobile_dispatch'],
    ['mobile', "UPDATE mobile_managed_jobs SET user_id='" + randomUUID() + "' WHERE tenant='other-private'"],
    ['mobile', "UPDATE mobile_dispatch SET definition=lower(hex(randomblob(32)))"],
    ['mobile', "UPDATE mobile_jobs SET state='UNRECOGNIZED' WHERE state='BLOCKED'"],
    ['mobile', "UPDATE mobile_jobs SET state='CANCELLED' WHERE state='RUNNING'"],
    ['mobile', "UPDATE mobile_jobs SET token=NULL WHERE state='RUNNING'"],
    ['mobile', "UPDATE mobile_dispatch SET device='changed' WHERE receipt IS NOT NULL"],
    ['mobile', "UPDATE mobile_jobs SET result=json_set(result,'$.reason','other') WHERE state='CANCELLED'"],
    ['mobile', 'UPDATE mobile_dispatch SET receipt=NULL WHERE receipt IS NOT NULL'],
    ['mobile', 'UPDATE mobile_dispatch SET receipt=\'{}\' WHERE receipt IS NOT NULL']
  ]) {
    const copy = join(root, randomUUID() + '.sqlite');
    await copyFile(stores[store], copy);
    const db = new DatabaseSync(copy);
    try { db.exec(sql); } finally { db.close(); }
    await assert.rejects(bind({...stores, [store]: copy}), /mobile custody/, sql);
  }
  const db = new DatabaseSync(requestDatabase, {readOnly: true});
  try { assert.equal(db.prepare('SELECT count(*) AS n FROM api_account_deletion_bindings').get().n, 0); }
  finally { db.close(); }
});

test('expired heartbeat or expired admission blocks an apparently active restoration', async t => {
  for (const age of [31000, 610000]) {
    const {config} = await fixture(t, {age});
    await assert.rejects(inventoryAccountRetention(config), /stale active jobs/);
  }
});

test('two roles bind the same mobile custody without erasure authority and stale receipts cannot be reused', async t => {
  const {config, ids, requestDatabase, root} = await fixture(t, {platform: 'ios'});
  const resources = new ApiResources(requestDatabase);
  t.after(() => resources.close());
  const {id: requestId} = resources.requestAccountDeletion(owner, 'custody-review');
  const review = {};
  for (const role of ['collector', 'reviewer']) {
    const stores = {};
    for (const [name, path] of Object.entries(config.stores)) {
      stores[name] = join(root, role + name + '.sqlite');
      await copyFile(path, stores[name]);
    }
    const {privateKey, publicKey} = generateKeyPairSync('ed25519');
    review[role] = await attestAccountRetentionInventory({...config, stores, role, requestId, privateKey});
    review[role + 'Key'] = publicKey;
    privateCounts(review[role], ids);
  }
  const bind = () => bindAccountDeletionInventory({...config, resources, principal: owner, review});
  const binding = await bind();
  assert.deepEqual(await bind(), binding);
  assert.equal(binding.summary.mobile.subjectCustodyHolds, 5);
  assert.equal(binding.summary.mobile.disposition, 'RETAIN_TENANT_CUSTODY');
  assert.equal(binding.deletionAuthorized, false);
  assert.equal(binding.erasureExecuted, false);
  assert.match(binding.reviewSha256, /^[0-9a-f]{64}$/);
  privateCounts(binding, ids);
  // Change the restored queue bytes without changing the aggregate counts.
  const db = new DatabaseSync(config.stores.mobile);
  try { db.exec('PRAGMA user_version=3'); } finally { db.close(); }
  await assert.rejects(bind(), /receipt did not match/);
  assert.equal(resources.getAccountDeletion(owner).status, 'REQUESTED');
});
