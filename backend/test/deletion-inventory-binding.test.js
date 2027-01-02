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

test('both retention signers bind restored HCIE quota mismatch to pending request without erasure authority',async t=>{
 const f=await layout(t),{HcieRunAdmission}=await import('../src/hcie-run-admission.js'),{attestAccountRetentionInventory}=await import('../src/deletion-inventory-binding.js');
 const api=new ApiResources(f.stores.api);api.close();
 f.stores.hcie=join(f.root,'inactive-hcie.sqlite');
 const budget={runs:4,sourceBytes:100,tasks:4,workers:4,storageBytes:1000};
 const hcie=new HcieRunAdmission(f.stores.hcie,{tenant:budget,global:budget});
 hcie.reserve({runId:'retained-run',tenantId:principal.tenantId,coordinatorPath:join(f.root,'run'),revisionSha256:sha,policySha256:sha,maxSourceBytes:5,maxTasks:1,maxActive:1,maxStorageBytes:700});hcie.close();
 const db=new DatabaseSync(f.stores.hcie);db.exec('UPDATE hcie_run_storage SET bytes=600');db.close();
 await Promise.all(Object.values(f.stores).map(path=>chmod(path,0o600)));
 const resources=new ApiResources(f.requestDatabase);t.after(()=>resources.close());
 const request=resources.requestAccountDeletion(principal,'reservation-drift');
 const config={tenantId:principal.tenantId,subjectId:principal.userId,workspaceRoot:f.workspaceRoot,requestId:request.id};
 async function signRole(role){
  const stores={};for(const [name,path] of Object.entries(f.stores)){stores[name]=join(f.root,role+'-'+name+'.sqlite');await copyFile(path,stores[name]);await chmod(stores[name],0o600);}
  const keys=generateKeyPairSync('ed25519');
  return {key:keys.publicKey,receipt:await attestAccountRetentionInventory({...config,stores,role,privateKey:keys.privateKey})};
 }
 const collector=await signRole('collector'),reviewer=await signRole('reviewer'),review={collectorKey:collector.key,reviewerKey:reviewer.key,collector:collector.receipt,reviewer:reviewer.receipt};
 const bound=await bindAccountDeletionInventory({resources,principal,workspaceRoot:f.workspaceRoot,stores:f.stores,review});
 assert.deepEqual(bound.summary.hcieReservationReconciliation.issues,['RESERVATION_BINDING_MISMATCH']);assert.equal(bound.summary.hcieReservationReconciliation.authorization,false);
 assert.equal(bound.deletionAuthorized,false);assert.equal(bound.erasureExecuted,false);
 const changed=new DatabaseSync(f.stores.hcie);changed.exec('UPDATE hcie_run_storage SET bytes=700');changed.close();
 await assert.rejects(bindAccountDeletionInventory({resources,principal,workspaceRoot:f.workspaceRoot,stores:f.stores,review}),/did not match/);
});

test('deletion review binds separately retained current credit checkpoint and refuses authentic rollback without writing a binding',async t=>{
 const {attestInactiveCreditCheckpoint}=await import('../src/execution-credit-reconciliation.js');
 const {creditCheckpointDigest}=await import('../src/execution-credit-checkpoint.js');
 const {inventoryAccountRetention}=await import('../src/retention-inventory.js');
 const {attestAccountRetentionInventory}=await import('../src/deletion-inventory-binding.js');
 const {readFile}=await import('node:fs/promises');
 const f=await layout(t),options={database:f.stores.api,workspaceRoot:f.workspaceRoot,tenantId:principal.tenantId},
  inventoryOptions={tenantId:principal.tenantId,subjectId,workspaceRoot:f.workspaceRoot,stores:f.stores};
 const inactive=new ApiResources(f.stores.api);try{
  inactive.configureExecutionCredits(true);
  inactive.applyExecutionCreditEvent({id:'plan',tenant:principal.tenantId,kind:'ENTITLEMENT',generation:1,expires:Date.now()+300000,spendLimit:500000,simultaneous:1});
  inactive.applyExecutionCreditEvent({id:'credit',tenant:principal.tenantId,kind:'CREDIT',units:500000});
 }finally{inactive.close();}
 await settle(f.stores.api);await chmod(f.stores.api,0o600);
 const c=generateKeyPairSync('ed25519'),r=generateKeyPairSync('ed25519'),keys={collectorPublicKey:c.publicKey,reviewerPublicKey:r.publicKey},pub=k=>k.export({type:'spki',format:'pem'});
 async function capture(generation){
  const first=await attestInactiveCreditCheckpoint({...options,generation,role:'collector',privateKey:c.privateKey,...keys}),
   second=await attestInactiveCreditCheckpoint({...options,generation,role:'reviewer',privateKey:r.privateKey,...keys});
  assert.deepEqual(first.body,second.body);
  return {collectorPublicKeyPem:pub(c.publicKey),reviewerPublicKeyPem:pub(r.publicKey),expectedGeneration:generation,expectedCheckpointSha256:creditCheckpointDigest(first.body),envelope:{body:first.body,collectorSignature:first.signature,reviewerSignature:second.signature}};
 }
 const oldBytes=await readFile(f.stores.api),old=await capture(1);
 const newer=new ApiResources(f.stores.api);try{newer.configureExecutionCredits(true);newer.applyExecutionCreditEvent({id:'new-credit',tenant:principal.tenantId,kind:'CREDIT',units:20});}finally{newer.close();}
 await settle(f.stores.api);const latest=await capture(2),newBytes=await readFile(f.stores.api);
 const current=await inventoryAccountRetention({...inventoryOptions,currentCreditEvidence:latest});
 assert.equal(current.stores.api.creditReconciliation.currentCreditCheckpoint.status,'EXTERNAL_CURRENT_CREDIT_CHECKPOINT_MATCHED');assert.equal(current.deletionAuthorized,false);
 const legacy=await inventoryAccountRetention(inventoryOptions);assert.equal(legacy.stores.api.creditReconciliation.currentCreditCheckpoint,undefined);
 const resources=new ApiResources(f.requestDatabase);try{
  const request=resources.requestAccountDeletion(principal,'current-credit-review');
  const reviewKeys={collectorKey:c.publicKey,reviewerKey:r.publicKey},attest=(role,key,currentCreditEvidence)=>attestAccountRetentionInventory({...inventoryOptions,role,privateKey:key,requestId:request.id,currentCreditEvidence});
  const review={...reviewKeys,collector:await attest('collector',c.privateKey,latest),reviewer:await attest('reviewer',r.privateKey,latest)};
  const bindingOptions={resources,principal,workspaceRoot:f.workspaceRoot,stores:f.stores,expectedRequestId:request.id,review,currentCreditEvidence:latest};
  await assert.rejects(bindAccountDeletionInventory({...bindingOptions,currentCreditEvidence:{...latest,envelope:old.envelope}}),/Current credit retention checkpoint not confirmed/);
  await writeFile(f.stores.api,oldBytes);
  assert.equal((await inventoryAccountRetention(inventoryOptions)).stores.api.creditReconciliation.status,'MATCHED');
  await assert.rejects(attest('collector',c.privateKey,latest),/Current credit retention checkpoint not confirmed/);
  await assert.rejects(bindAccountDeletionInventory(bindingOptions),/Current credit retention checkpoint not confirmed/);
  assert.deepEqual(await readFile(f.stores.api),oldBytes);
  const read=new DatabaseSync(f.requestDatabase,{readOnly:true});try{assert.equal(read.prepare('SELECT COUNT(*) AS n FROM api_account_deletion_bindings').get().n,0);}finally{read.close();}
  await writeFile(f.stores.api,newBytes);
  const result=await bindAccountDeletionInventory(bindingOptions);
  assert.equal(result.deletionAuthorized,false);assert.equal(result.erasureExecuted,false);
  assert.equal(result.summary.creditReconciliation.currentCreditCheckpoint.generation,2);
  assert.deepEqual(await bindAccountDeletionInventory(bindingOptions),result);
  assert.deepEqual(await readFile(f.stores.api),newBytes);
  assert.equal(resources.getAccountDeletion(principal).status,'REQUESTED');
  // The existing protected CLI must retain the same authority, not silently omit it.
  const configPath=join(f.root,'current-retention.json'),base={...inventoryOptions,requestDatabase:f.requestDatabase,currentCreditEvidence:latest,
    review:{collectorPublicKeyPem:pub(c.publicKey),reviewerPublicKeyPem:pub(r.publicKey),collector:review.collector,reviewer:review.reviewer}};
  resources.close();await chmod(f.requestDatabase,0o600);
  const cli=fileURLToPath(new URL('../../scripts/testlab-deletion-binding.mjs',import.meta.url));
  await writeFile(configPath,JSON.stringify(base),{mode:0o600});
  const ok=spawnSync(process.execPath,[cli,configPath,request.id],{encoding:'utf8',timeout:10000});assert.equal(ok.status,0,ok.stderr);assert.deepEqual(JSON.parse(ok.stdout),result);
  await writeFile(configPath,JSON.stringify({...base,currentCreditEvidence:{...latest,expectedGeneration:1}}),{mode:0o600});
  const bad=spawnSync(process.execPath,[cli,configPath,request.id],{encoding:'utf8',timeout:10000});assert.equal(bad.status,1);assert.match(bad.stderr,/Current credit retention checkpoint not confirmed/);
 }finally{try{resources.close();}catch{}}
});
