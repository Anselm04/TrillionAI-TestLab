import assert from 'node:assert/strict';
import {generateKeyPairSync, randomBytes, sign} from 'node:crypto';
import {chmod, mkdir, mkdtemp, rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {ApiResources} from '../src/api-resources.js';
import {EvidenceLedger} from '../src/evidence-ledger.js';
import {createProtectedBackup, restoreProtectedBackup} from '../src/protected-backup.js';
import {
  createRetentionTrust, createSimulatedCheckpointCustody, openRecoveryReplayJournal, qualifyInterruptedRecovery,
  retentionKeyId, signRetentionPolicy
} from '../src/interrupted-recovery.js';

const manifestSha256 = 'a'.repeat(64);
const reviewSha256 = 'b'.repeat(64);
const sourceRevision = 'c'.repeat(64);
const subjectId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';

async function layout(t) {
  const root = await mkdtemp(join(tmpdir(), 'testlab-interrupted-'));
  const workspaceRoot = join(root, 'workspace');
  await mkdir(workspaceRoot, {mode: 0o700});
  t.after(() => rm(root, {recursive: true, force: true}));
  const replayJournal = await openRecoveryReplayJournal(join(root, 'replay.sqlite'), {workspaceRoot});
  t.after(() => replayJournal.close());
  return {root, workspaceRoot, tenantId: 'tenant-a', apiPath: join(root, 'api.sqlite'), ledgerPath: join(root, 'ledger.sqlite'), replayJournal};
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
    authority: {userId: subjectId, tenantId, aal2: true},
    credit: {requestId: jobId, project: 'fixture', revision: sourceRevision}
  });
  api.blockExecution(jobId, {unconfirmed});
}

function policyBody(tenantId, privateKey) {
  const now = Date.now();
  return {
    schemaVersion: 1, tenantId, authorityKeyId: retentionKeyId(privateKey), algorithm: 'Ed25519',
    financialRecords: 'RETAIN', evidenceRecords: 'RETAIN', deletionAuthorized: false,
    permittedActions: ['RETAIN_EVIDENCE', 'RETAIN_FINANCIAL'], minimumRetentionDays: 2555,
    notBefore: now - 60_000, notAfter: now + 86_400_000
  };
}

function trustFor(publicKey) {
  return createRetentionTrust([{publicKey, status: 'ACTIVE', notBefore: 0, notAfter: Date.now() + 86_400_000 * 365}]);
}

async function restoreStores(root, sources) {
  const backupSigner = generateKeyPairSync('ed25519');
  const encryptionKey = randomBytes(32);
  const backup = await createProtectedBackup({
    backupRoot: join(root, 'backups'), encryptionKey, signingKey: backupSigner.privateKey,
    maxFileBytes: 8 * 1024 * 1024, databases: sources
  });
  const restore = await restoreProtectedBackup({
    backupPath: backup.path, restoreRoot: join(root, 'restores'), encryptionKey,
    signerPublicKey: backupSigner.publicKey, expectedManifestSha256: backup.manifestSha256
  });
  assert.equal(restore.activationAuthorized, false);
  return restore;
}

test('inactive restore keeps the hold only when trusted retention and simulated custody agree', async t => {
  const f = await layout(t);
  const ledgerKeys = generateKeyPairSync('ed25519');
  const policyKeys = generateKeyPairSync('ed25519');
  const custodyKeys = generateKeyPairSync('ed25519');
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
  const reopened = new EvidenceLedger(f.ledgerPath, {privateKey: ledgerKeys.privateKey});
  const retained = reopened.checkpoint();
  reopened.close();
  const policy = signRetentionPolicy(policyBody(f.tenantId, policyKeys.privateKey), policyKeys.privateKey);
  const custody = createSimulatedCheckpointCustody({privateKey: custodyKeys.privateKey});
  const custodyReceipt = custody.attest({
    tenantId: f.tenantId, runId: 'interrupted-run', sourceRevision, manifestSha256, reviewSha256,
    checkpoint: retained, retentionPolicy: policy, ledgerKeyId: retentionKeyId(ledgerKeys.publicKey)
  });
  const restore = await restoreStores(f.root, [
    {name: 'api.sqlite', path: f.apiPath}, {name: 'ledger.sqlite', path: f.ledgerPath}
  ]);
  const restored = {
    ...f, runId: 'interrupted-run', manifestSha256, reviewSha256,
    apiDatabase: join(restore.path, 'api.sqlite'), ledgerDatabase: join(restore.path, 'ledger.sqlite'),
    checkpoint: retained, ledgerPublicKey: ledgerKeys.publicKey, retentionPolicy: policy,
    retentionTrust: trustFor(policyKeys.publicKey), custody, custodyReceipt,
    activationAuthorized: true
  };
  const observed = await qualifyInterruptedRecovery(restored);
  assert.equal(observed.activationAuthorized, false);
  assert.equal(observed.deletionAuthorized, false);
  assert.equal(observed.custody, 'SIMULATED_LOCAL_NOT_EXTERNAL');
  assert.equal(observed.mode, 'INACTIVE_INTERRUPTED_RECOVERY');
  assert.equal(observed.executionState, 'NEEDS_RECONCILIATION');
  assert.equal(observed.creditState, 'RECONCILIATION');
  assert.equal(observed.heldUnits, 180000);
  assert.equal(observed.accountHeld, 180000);
  assert.equal(observed.sourceRevision, sourceRevision);
  assert.deepEqual(observed.retention.permittedActions, ['RETAIN_EVIDENCE', 'RETAIN_FINANCIAL']);
  const repeated = await qualifyInterruptedRecovery(restored);
  assert.equal(repeated.activationAuthorized, false);
  assert.equal(repeated.heldUnits, observed.heldUnits);
  await assert.rejects(qualifyInterruptedRecovery({...restored, checkpoint: stale}), /Custody receipt does not match/);
  await assert.rejects(qualifyInterruptedRecovery({...restored, manifestSha256: 'd'.repeat(64)}), /Custody receipt does not match/);
  const ledgerPolicy = signRetentionPolicy(policyBody(f.tenantId, ledgerKeys.privateKey), ledgerKeys.privateKey);
  await assert.rejects(qualifyInterruptedRecovery({
    ...restored, retentionPolicy: ledgerPolicy, retentionTrust: trustFor(ledgerKeys.publicKey)
  }), /independently of the evidence ledger/);
  const permissive = {...policy.body, deletionAuthorized: true};
  await assert.rejects(qualifyInterruptedRecovery({...restored, retentionPolicy: {
    body: permissive, signature: sign(null, Buffer.from(JSON.stringify(permissive)), policyKeys.privateKey).toString('base64')
  }}), /does not preserve financial and evidence records/);
  const tampered = structuredClone(policy);
  tampered.body.minimumRetentionDays = 1;
  await assert.rejects(qualifyInterruptedRecovery({...restored, retentionPolicy: tampered}), /signature is not authentic/);
  await assert.rejects(qualifyInterruptedRecovery({...restored, runId: 'other-run'}), /Cross-tenant checkpoint is refused|hold was released/);
});

test('a released hold and a live database cannot authorize recovery', async t => {
  const f = await layout(t);
  const ledgerKeys = generateKeyPairSync('ed25519');
  const policyKeys = generateKeyPairSync('ed25519');
  const custodyKeys = generateKeyPairSync('ed25519');
  const api = new ApiResources(f.apiPath);
  const ledger = new EvidenceLedger(f.ledgerPath, {privateKey: ledgerKeys.privateKey});
  const policy = signRetentionPolicy(policyBody(f.tenantId, policyKeys.privateKey), policyKeys.privateKey);
  const custody = createSimulatedCheckpointCustody({privateKey: custodyKeys.privateKey});
  try {
    entitle(api, f.tenantId);
    admit(api, 'released-run', f.tenantId, {unconfirmed: false});
    ledger.append({runId: 'released-run', manifestSha256, reviewSha256});
    await chmod(f.apiPath, 0o600);
    await chmod(f.ledgerPath, 0o600);
    const checkpoint = ledger.checkpoint();
    const request = {
      ...f, runId: 'released-run', manifestSha256, reviewSha256, apiDatabase: f.apiPath, ledgerDatabase: f.ledgerPath,
      checkpoint, ledgerPublicKey: ledgerKeys.publicKey, retentionPolicy: policy, retentionTrust: trustFor(policyKeys.publicKey),
      custody, custodyReceipt: custody.attest({
        tenantId: f.tenantId, runId: 'released-run', sourceRevision, manifestSha256, reviewSha256,
        checkpoint, retentionPolicy: policy, ledgerKeyId: retentionKeyId(ledgerKeys.publicKey)
      })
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
  await assert.rejects(qualifyInterruptedRecovery({
    ...f, runId: 'released-run', manifestSha256, reviewSha256, apiDatabase: f.apiPath, ledgerDatabase: f.ledgerPath,
    checkpoint, ledgerPublicKey: ledgerKeys.publicKey, retentionPolicy: policy, retentionTrust: trustFor(policyKeys.publicKey),
    custody, custodyReceipt: custody.attest({
      tenantId: f.tenantId, runId: 'released-run', sourceRevision, manifestSha256, reviewSha256,
      checkpoint, retentionPolicy: policy, ledgerKeyId: retentionKeyId(ledgerKeys.publicKey)
    })
  }), /hold was released or is uncertain/);
});
