import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash, generateKeyPairSync, randomBytes, randomUUID} from 'node:crypto';
import {chmod, copyFile, mkdir, mkdtemp, readFile, readdir, rename, rm, symlink, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {test} from 'node:test';
import {fileURLToPath} from 'node:url';
import {ApiResources} from '../src/api-resources.js';
import {DurableExecution} from '../src/durable-execution.js';
import {capturePreparedRestorePoint, inspectPreparedRestore} from '../src/prepared-restore.js';
import {createProtectedBackup, restoreProtectedBackup} from '../src/protected-backup.js';

const profile = {id: 'suite', definitionSha256: 'a'.repeat(64), execute: () => assert.fail('No dispatch'),
  verify: () => assert.fail('No worker receipt')};
const tenantId = 'fixture-tenant', userId = 'fixture-user';
const hash = bytes => createHash('sha256').update(bytes).digest('hex');

async function fixture(t, state = 'QUEUED') {
  const root = await mkdtemp(join(tmpdir(), 'prepared-restore-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const workspaceRoot = join(root, 'submission');
  await mkdir(workspaceRoot);
  const apiDatabase = join(root, 'api.sqlite'), journalDatabase = join(root, 'execution.sqlite');
  const api = new ApiResources(apiDatabase);
  const journal = new DurableExecution(journalDatabase, {profiles: [profile]});
  const preparation = journal.prepareSubmission({profileId: profile.id, revisionSha256: 'c'.repeat(64)});
  const jobId = preparation.runId;
  try {
    api.configureExecutionCredits(true);
    api.applyExecutionCreditEvent({kind: 'ENTITLEMENT', tenant: tenantId, id: 'grant', generation: 1,
      expires: Date.now() + 900000, simultaneous: 1, spendLimit: 200000});
    api.applyExecutionCreditEvent({kind: 'CREDIT', tenant: tenantId, id: 'topup', units: 200000});
    api.bindExecution({preparation, jobId, tenant: tenantId, expiresAt: Date.now() + 100000,
      authority: {tenantId, userId, aal2: true, sessionSha256: 'e'.repeat(64)},
      credit: {project: 'fixture-project', requestId: 'fixture-request', revision: preparation.revisionSha256}});
    if (state !== 'NO_ROW_AT_CAPTURE') {
      journal.submit({...preparation, expectedDefinitionSha256: preparation.definitionSha256, preparedRunId: jobId});
      if (state === 'CANCELLED_BEFORE_EXECUTION') assert.equal(journal.cancel(jobId).status, state);
    }
    assert.equal(api.executionJob(jobId).state, 'PREPARED');
    assert.equal(api.executionCreditUsage(tenantId).held, 180000);
  } finally { api.close(); journal.close(); }
  await chmod(apiDatabase, 0o600);
  await chmod(journalDatabase, 0o600);
  const {privateKey: signingKey, publicKey: signerPublicKey} = generateKeyPairSync('ed25519');
  const options = {workspaceRoot, tenantId, userId, jobId};
  const source = {...options, apiDatabase, journalDatabase};
  const encryptionKey = randomBytes(32);
  async function backup() {
    const saved = await createProtectedBackup({signingKey, encryptionKey, backupRoot: join(root, 'backups'),
      databases: [{name: 'state/api.sqlite', path: apiDatabase}, {name: 'state/execution.sqlite', path: journalDatabase}],
      maxBytes: 4 * 1024 * 1024, maxFileBytes: 2 * 1024 * 1024});
    const settings = {backupPath: saved.path, restoreRoot: join(root, 'restores'), encryptionKey,
      signerPublicKey, expectedManifestSha256: saved.manifestSha256};
    const restored = await restoreProtectedBackup(settings);
    return {settings, saved, target: {...options, restorePath: restored.path,
      expectedBackupId: saved.backupId, expectedManifestSha256: saved.manifestSha256},
      api: join(restored.path, 'state/api.sqlite'), journal: join(restored.path, 'state/execution.sqlite')};
  }
  return {root, source, backup};
}

async function edit(path, sql, ...values) {
  const db = new DatabaseSync(path);
  try { db.prepare(sql).run(...values); } finally { db.close(); }
}

for (const state of ['QUEUED', 'NO_ROW_AT_CAPTURE', 'CANCELLED_BEFORE_EXECUTION']) {
  test('quiesced encrypted prepared pair remains inactive after restore with ' + state, async t => {
    const {source, backup} = await fixture(t, state);
    const pin = await capturePreparedRestorePoint(source);
    assert.equal(pin.status, 'SOURCE_PAIR_CAPTURED');
    assert.equal(pin.journalState, state);
    const {target, api, journal, saved} = await backup();
    assert.deepEqual((await readdir(saved.path)).sort(), ['index.enc', 'manifest.json', 'objects']);
    assert.equal(hash(await readFile(api)), pin.apiSha256);
    assert.equal(hash(await readFile(journal)), pin.journalSha256);
    const request = {...target, expectedPairSha256: pin.pairSha256};
    await assert.rejects(capturePreparedRestorePoint({...source, apiDatabase: api, journalDatabase: journal}),
      /Original quiesced sources/);
    const report = await inspectPreparedRestore(request);
    assert.equal(report.status, 'INACTIVE_PAIR_MATCHED');
    assert.equal(report.journalState, state);
    for (const name of ['activationAuthorized', 'dispatchAuthorized', 'settlementAuthorized',
      'holdReleaseAuthorized', 'reexecutionAuthorized', 'productionReady']) assert.equal(report[name], false);
    assert.doesNotMatch(JSON.stringify(report), /fixture-|eeeeeeeeeeeeeeee/);
    assert.deepEqual(await inspectPreparedRestore(request), report);
    assert.equal(hash(await readFile(api)), pin.apiSha256);
    assert.equal(hash(await readFile(journal)), pin.journalSha256);
    assert.deepEqual((await readdir(join(target.restorePath, 'state'))).sort(), ['api.sqlite', 'execution.sqlite']);
  });
}

test('operator CLI requires independent scope and backup pins, hides owner data and fails closed', async t => {
  const {root, source, backup} = await fixture(t);
  const script = fileURLToPath(new URL('../../scripts/testlab-prepared-restore.mjs', import.meta.url));
  const config = join(root, 'operator.json');
  async function cli(operation, options) {
    await writeFile(config, JSON.stringify(options), {mode: 0o600});
    return spawnSync(process.execPath, [script, operation, config], {encoding: 'utf8', timeout: 15000});
  }
  const first = await cli('capture', source);
  assert.equal(first.status, 0, first.stderr);
  const {target} = await backup();
  const request = {...target, expectedPairSha256: JSON.parse(first.stdout).pairSha256};
  const inspected = await cli('inspect', request);
  assert.equal(inspected.status, 0, inspected.stderr);
  assert.equal(JSON.parse(inspected.stdout).status, 'INACTIVE_PAIR_MATCHED');
  assert.doesNotMatch(inspected.stdout, /fixture-|prepared-restore-/);
  for (const change of [{expectedPairSha256: '0'.repeat(64)}, {expectedManifestSha256: 'a'.repeat(64)},
    {expectedBackupId: randomUUID()}, {userId: 'another-user'}, {tenantId: 'another-tenant'},
    {jobId: randomUUID()}, {expectedPairSha256: undefined}, {dispatchAuthorized: true}]) {
    const invalid = await cli('inspect', {...request, ...change});
    assert.equal(invalid.status, 1);
    assert.equal(invalid.stdout, '');
    assert.doesNotMatch(invalid.stderr, /fixture-user|fixture-tenant/);
  }
  await chmod(config, 0o644);
  assert.equal((await cli('inspect', request)).status, 1);
});

test('a different valid signed restore cannot supply the missing half of a prepared pair', async t => {
  const one = await fixture(t), two = await fixture(t, 'NO_ROW_AT_CAPTURE');
  const pin = await capturePreparedRestorePoint(one.source);
  const original = await one.backup(), other = await two.backup();
  const request = {...original.target, expectedPairSha256: pin.pairSha256};
  // The second journal is genuine, structurally valid and contains no row for this run.
  await copyFile(other.journal, original.journal);
  await assert.rejects(inspectPreparedRestore(request), /independent source pair|receipt/);
  await copyFile(other.api, original.api);
  await assert.rejects(inspectPreparedRestore(request), /Interrupted recovery/);
  await assert.rejects(inspectPreparedRestore({...other.target, expectedPairSha256: pin.pairSha256}),
    /independent source pair/);
});

test('state-preserving journal drift and unrelated API writes invalidate the exact recovery point', async t => {
  const {source, backup} = await fixture(t);
  const pin = await capturePreparedRestorePoint(source);
  const {target, journal, api} = await backup();
  const request = {...target, expectedPairSha256: pin.pairSha256};
  const original = await readFile(journal);
  await edit(journal, 'UPDATE execution_runs SET created=created+1');
  await assert.rejects(inspectPreparedRestore(request), /independent source pair/);
  await writeFile(journal, original);
  await edit(api, "INSERT INTO api_limits VALUES('other-tenant',1,1)");
  await assert.rejects(inspectPreparedRestore(request), /independent source pair/);
});

test('inspection refuses an interrupted restore, substituted file, live sidecar and mismatched receipt', async t => {
  const {source, backup} = await fixture(t);
  const pin = await capturePreparedRestorePoint(source);
  const {target, journal} = await backup();
  const request = {...target, expectedPairSha256: pin.pairSha256};
  const stage = target.restorePath + '.stage';
  await rename(target.restorePath, stage);
  await assert.rejects(inspectPreparedRestore({...request, restorePath: stage}), /Published inactive/);
  await rename(stage, target.restorePath);
  await rename(journal, journal + '.saved');
  await assert.rejects(inspectPreparedRestore(request), /ENOENT|Partial/);
  await symlink(journal + '.saved', journal);
  await assert.rejects(inspectPreparedRestore(request), /Private database|Symlink/);
  await rm(journal);
  await rename(journal + '.saved', journal);
  await writeFile(journal + '-wal', 'uncommitted');
  await assert.rejects(inspectPreparedRestore(request), /inactive/);
  await rm(journal + '-wal');
  const receiptPath = join(target.restorePath, '.testlab-restore/receipt.json');
  const receipt = JSON.parse(await readFile(receiptPath));
  for (const mutation of [{activationAuthorized: true}, {restoredFiles: 1}, {totalBytes: 1}, {backupId: randomUUID()}]) {
    await writeFile(receiptPath, JSON.stringify({...receipt, ...mutation}));
    await assert.rejects(inspectPreparedRestore(request), /receipt|independent source pair/);
  }
});

test('source capture rejects altered ownership, holds, storage, authority, outbox and counter drift', async t => {
  const {source} = await fixture(t);
  const path = source.apiDatabase;
  const original = await readFile(path);
  for (const sql of [
    "UPDATE api_ownership SET tenant='different'",
    "UPDATE api_credit_jobs SET state='RELEASED'",
    "UPDATE api_credit_jobs SET consumed=1",
    "UPDATE api_credit_accounts SET held=held-1",
    "UPDATE api_credit_accounts SET balance=balance+1",
    "UPDATE api_run_reservations SET state='COMPLETE'",
    "UPDATE api_run_reservations SET bytes=bytes-1",
    "UPDATE api_execution_session SET digest='changed'",
    "UPDATE api_execution_authority SET user_id='wrong'",
    "UPDATE api_execution_jobs SET state='PENDING'",
    'DELETE FROM api_execution_outbox',
    'DELETE FROM api_credit_mode',
    "UPDATE api_execution_outbox SET profile='other'",
    "UPDATE api_execution_outbox SET digest='bad'"
  ]) {
    await edit(path, sql);
    await assert.rejects(capturePreparedRestorePoint(source), /Interrupted recovery|ledger mismatch/, sql);
    await writeFile(path, original);
  }
  const db = new DatabaseSync(path);
  try {
    db.exec('ALTER TABLE api_ownership RENAME TO original; CREATE TABLE api_ownership AS SELECT * FROM original; ' +
      'INSERT INTO api_ownership SELECT * FROM original');
  } finally { db.close(); }
  await assert.rejects(capturePreparedRestorePoint(source), /ambiguous admission/);
});

test('capture rejects running, verified, interrupted, plan-linked and late or malformed cancellation evidence', async t => {
  const {source} = await fixture(t);
  const journal = source.journalDatabase;
  const original = await readFile(journal);
  const interrupted = JSON.stringify({reason: 'INTERRUPTED_EXECUTION_REQUIRES_REVIEW', executionStarted: true});
  const late = JSON.stringify({reason: 'CANCELLED_BEFORE_EXECUTION', executionStarted: false, observation: {status: 'PASSED'}});
  for (const [sql, ...params] of [
    ["UPDATE execution_runs SET state='RUNNING'"],
    ["UPDATE execution_runs SET state='VERIFIED'"],
    ["UPDATE execution_runs SET state='BLOCKED',result=?,digest=?", interrupted, hash(interrupted)],
    ["UPDATE execution_runs SET state='BLOCKED',result=?,digest=?", late, hash(late)],
    ["UPDATE execution_runs SET token='uncertain'"],
    ["UPDATE execution_runs SET profile='wrong'"],
    ["UPDATE execution_runs SET revision=?", 'd'.repeat(64)],
    ["UPDATE execution_runs SET definition=?", 'd'.repeat(64)],
    ["UPDATE execution_runs SET result='null',digest=?", hash('null')],
    ["INSERT INTO execution_plan_jobs VALUES('cycle','test',?)", source.jobId],
    ["INSERT INTO execution_retests VALUES('parent',?,'root',1)", source.jobId]
  ]) {
    await edit(journal, sql, ...params);
    await assert.rejects(capturePreparedRestorePoint(source), /Interrupted recovery journal|unrelated plan/, sql);
    await writeFile(journal, original);
  }
});

test('altered encrypted paired backup fails before any additional inactive restore is published', async t => {
  const {backup} = await fixture(t);
  const {settings, saved} = await backup();
  const objects = join(saved.path, 'objects');
  const object = join(objects, (await readdir(objects))[0]);
  const bytes = await readFile(object);
  bytes[0] ^= 1;
  await writeFile(object, bytes);
  await assert.rejects(restoreProtectedBackup(settings));
  assert.equal((await readdir(settings.restoreRoot)).length, 1);
});

test('independently retained current credit checkpoint refuses an authentic but older prepared recovery pair',async t=>{
 const {attestInactiveCreditCheckpoint}=await import('../src/execution-credit-reconciliation.js'),{creditCheckpointDigest}=await import('../src/execution-credit-checkpoint.js');
 const {source,backup}=await fixture(t),collector=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519'),keys={collectorPublicKey:collector.publicKey,reviewerPublicKey:reviewer.publicKey};
 async function checkpoint(generation){
  const base={database:source.apiDatabase,workspaceRoot:source.workspaceRoot,tenantId:source.tenantId,generation,...keys};
  const c=await attestInactiveCreditCheckpoint({...base,role:'collector',privateKey:collector.privateKey}),r=await attestInactiveCreditCheckpoint({...base,role:'reviewer',privateKey:reviewer.privateKey});
  assert.deepEqual(c.body,r.body);
  return {collectorPublicKeyPem:collector.publicKey.export({type:'spki',format:'pem'}),reviewerPublicKeyPem:reviewer.publicKey.export({type:'spki',format:'pem'}),expectedGeneration:generation,expectedCheckpointSha256:creditCheckpointDigest(c.body),envelope:{body:c.body,collectorSignature:c.signature,reviewerSignature:r.signature}};
 }
 const oldAuthority=await checkpoint(1),pin=await capturePreparedRestorePoint({...source,currentCreditEvidence:oldAuthority}),{target,api}=await backup(),request={...target,expectedPairSha256:pin.pairSha256};
 const current=await inspectPreparedRestore({...request,currentCreditEvidence:oldAuthority});assert.equal(current.status,'INACTIVE_PAIR_MATCHED');assert.equal(current.currentCreditCheckpoint.status,'EXTERNAL_CURRENT_CREDIT_CHECKPOINT_MATCHED');
 assert.equal(current.activationAuthorized,false);assert.equal(current.settlementAuthorized,false);
 const before=await readFile(api),live=new ApiResources(source.apiDatabase);
 try{live.configureExecutionCredits(true);live.applyExecutionCreditEvent({kind:'CREDIT',tenant:source.tenantId,id:'fixture-new-credit',units:40});}finally{live.close();}
 const newer=await checkpoint(2);
 assert.equal((await inspectPreparedRestore(request)).status,'INACTIVE_PAIR_MATCHED');
 await assert.rejects(inspectPreparedRestore({...request,currentCreditEvidence:newer}),/Prepared credit ledger mismatch/);
 assert.deepEqual(await readFile(api),before);
});
