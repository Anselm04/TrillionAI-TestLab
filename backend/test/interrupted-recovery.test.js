import assert from 'node:assert/strict';
import {generateKeyPairSync, randomBytes, sign} from 'node:crypto';
import {chmod, mkdir, mkdtemp, rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {ApiResources} from '../src/api-resources.js';
import {EvidenceLedger} from '../src/evidence-ledger.js';
import {qualifyInterruptedRecovery, signRetentionPolicy} from '../src/interrupted-recovery.js';
import {createProtectedBackup, restoreProtectedBackup} from '../src/protected-backup.js';

const manifestSha256 = 'a'.repeat(64);
const reviewSha256 = 'b'.repeat(64);
const subjectId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';

async function layout(t) {
  const root = await mkdtemp(join(tmpdir(), 'testlab-interrupted-'));
  const workspaceRoot = join(root, 'workspace');
  await mkdir(workspaceRoot, {mode: 0o700});
  t.after(() => rm(root, {recursive: true, force: true}));
  return {
    root,
    workspaceRoot,
    tenantId: 'tenant-a',
    apiPath: join(root, 'api.sqlite'),
    ledgerPath: join(root, 'ledger.sqlite')
  };
}

function entitle(api, tenantId) {
  api.configureExecutionCredits(true);
  api.applyExecutionCreditEvent({id: tenantId + '-plan', tenant: tenantId, kind: 'ENTITLEMENT',
    generation: 1, expires: Date.now() + 600000, spendLimit: 500000, simultaneous: 2});
  api.applyExecutionCreditEvent({id: tenantId + '-credit', tenant: tenantId, kind: 'CREDIT', units: 500000});
}

function admit(api, jobId, tenantId, {unconfirmed = true} = {}) {
  api.bindExecution({
    jobId, tenant: tenantId, expiresAt: Date.now() + 60000,
    authority: {userId: subjectId, aal2: true},
    credit: {requestId: jobId, project: 'fixture', revision: 'c'.repeat(64)}
  });
  api.blockExecution(jobId, {unconfirmed});
}

async function restoreStores(root, sources) {
  const backupSigner = generateKeyPairSync('ed25519');
  const encryptionKey = randomBytes(32);
  const backup = await createProtectedBackup({
    backupRoot: join(root, 'backups'), encryptionKey, signingKey: backupSigner.privateKey,
    maxFileBytes: 8 * 1024 * 1024,
    databases: sources
  });
  const restore = await restoreProtectedBackup({
    backupPath: backup.path, restoreRoot: join(root, 'restores'), encryptionKey,
    signerPublicKey: backupSigner.publicKey, expectedManifestSha256: backup.manifestSha256
  });
  assert.equal(restore.activationAuthorized, false);
  return restore;
}

test('inactive restore keeps the hold only when the external checkpoint and retention policy cover it', async t => {
  const f = await layout(t);
  const ledgerKeys = generateKeyPairSync('ed25519');
  const policyKeys = generateKeyPairSync('ed25519');
  const api = new ApiResources(f.apiPath);
  const ledger = new EvidenceLedger(f.ledgerPath, {privateKey: ledgerKeys.privateKey});
  const stale = ledger.checkpoint();
  try {
    entitle(api, f.tenantId);
    admit(api, 'interrupted-run', f.tenantId);
    ledger.append({runId: 'interrupted-run', manifestSha256, reviewSha256});
  } finally {
    api.close();
    ledger.close();
  }
  const checkpoint = new EvidenceLedger(f.ledgerPath, {privateKey: ledgerKeys.privateKey});
  const retained = checkpoint.checkpoint();
  checkpoint.close();
  const policy = signRetentionPolicy({
    schemaVersion: 1, tenantId: f.tenantId, financialRecords: 'RETAIN', evidenceRecords: 'RETAIN',
    deletionAuthorized: false, minimumRetentionDays: 2555
  }, policyKeys.privateKey);
  const restore = await restoreStores(f.root, [
    {name: 'api.sqlite', path: f.apiPath},
    {name: 'ledger.sqlite', path: f.ledgerPath}
  ]);
  const restored = {
    ...f,
    apiDatabase: join(restore.path, 'api.sqlite'),
    ledgerDatabase: join(restore.path, 'ledger.sqlite'),
    checkpoint: retained,
    ledgerPublicKey: ledgerKeys.publicKey,
    retentionPolicy: policy,
    retentionPublicKey: policyKeys.publicKey,
    runId: 'interrupted-run',
    manifestSha256,
    reviewSha256
  };
  const observed = await qualifyInterruptedRecovery(restored);
  assert.equal(observed.activationAuthorized, false);
  assert.equal(observed.deletionAuthorized, false);
  assert.equal(observed.mode, 'INACTIVE_INTERRUPTED_RECOVERY');
  assert.equal(observed.executionState, 'NEEDS_RECONCILIATION');
  assert.equal(observed.creditState, 'RECONCILIATION');
  assert.equal(observed.heldUnits, 180000);
  assert.equal(observed.accountHeld, 180000);
  assert.equal(observed.ledgerSequence, 1);
  assert.equal(observed.retention.financialRecords, 'RETAIN');
  assert.equal(observed.retention.evidenceRecords, 'RETAIN');
  await assert.rejects(qualifyInterruptedRecovery({...restored, checkpoint: stale}), /checkpoint does not cover/);
  await assert.rejects(qualifyInterruptedRecovery({...restored, manifestSha256: 'd'.repeat(64)}), /digest does not match/);
  await assert.rejects(qualifyInterruptedRecovery({...restored, retentionPublicKey: ledgerKeys.publicKey,
    retentionPolicy: signRetentionPolicy(policy.body, ledgerKeys.privateKey)}), /independently of the evidence ledger/);
  const permissive = {schemaVersion: 1, tenantId: f.tenantId, financialRecords: 'RETAIN', evidenceRecords: 'RETAIN',
    deletionAuthorized: true, minimumRetentionDays: 1};
  await assert.rejects(qualifyInterruptedRecovery({...restored, retentionPolicy: {
    body: permissive,
    signature: sign(null, Buffer.from(JSON.stringify(permissive)), policyKeys.privateKey).toString('base64')
  }}), /does not preserve financial and evidence records/);
  const tampered = structuredClone(policy);
  tampered.body.minimumRetentionDays = 1;
  await assert.rejects(qualifyInterruptedRecovery({...restored, retentionPolicy: tampered}), /signature is not authentic/);
  await assert.rejects(qualifyInterruptedRecovery({...restored, runId: 'other-run'}), /hold was released or is uncertain/);
});

test('a released hold and a live database cannot authorize recovery', async t => {
  const f = await layout(t);
  const ledgerKeys = generateKeyPairSync('ed25519');
  const policyKeys = generateKeyPairSync('ed25519');
  const api = new ApiResources(f.apiPath);
  const ledger = new EvidenceLedger(f.ledgerPath, {privateKey: ledgerKeys.privateKey});
  try {
    entitle(api, f.tenantId);
    admit(api, 'released-run', f.tenantId, {unconfirmed: false});
    ledger.append({runId: 'released-run', manifestSha256, reviewSha256});
    await chmod(f.apiPath, 0o600);
    await chmod(f.ledgerPath, 0o600);
    const policy = signRetentionPolicy({
      schemaVersion: 1, tenantId: f.tenantId, financialRecords: 'RETAIN', evidenceRecords: 'RETAIN',
      deletionAuthorized: false, minimumRetentionDays: 30
    }, policyKeys.privateKey);
    const request = {
      ...f, runId: 'released-run', manifestSha256, reviewSha256,
      apiDatabase: f.apiPath, ledgerDatabase: f.ledgerPath, checkpoint: ledger.checkpoint(),
      ledgerPublicKey: ledgerKeys.publicKey, retentionPolicy: policy, retentionPublicKey: policyKeys.publicKey
    };
    await assert.rejects(qualifyInterruptedRecovery(request), /inactive restored SQLite copy/);
  } finally {
    ledger.close();
    api.close();
  }
  await chmod(f.apiPath, 0o600);
  await chmod(f.ledgerPath, 0o600);
  const closed = new EvidenceLedger(f.ledgerPath, {privateKey: ledgerKeys.privateKey});
  const checkpoint = closed.checkpoint();
  closed.close();
  const policy = signRetentionPolicy({
    schemaVersion: 1, tenantId: f.tenantId, financialRecords: 'RETAIN', evidenceRecords: 'RETAIN',
    deletionAuthorized: false, minimumRetentionDays: 30
  }, policyKeys.privateKey);
  await assert.rejects(qualifyInterruptedRecovery({
    ...f, runId: 'released-run', manifestSha256, reviewSha256,
    apiDatabase: f.apiPath, ledgerDatabase: f.ledgerPath, checkpoint,
    ledgerPublicKey: ledgerKeys.publicKey, retentionPolicy: policy, retentionPublicKey: policyKeys.publicKey
  }), /hold was released or is uncertain/);
});
