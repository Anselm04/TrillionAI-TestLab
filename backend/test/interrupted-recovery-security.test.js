import assert from 'node:assert/strict';
import {execFile} from 'node:child_process';
import {generateKeyPairSync, randomUUID, sign} from 'node:crypto';
import {chmod, copyFile, link, lstat, mkdir, mkdtemp, readFile, readdir, rename, rm, symlink, truncate, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {test} from 'node:test';
import {promisify} from 'node:util';
import {ApiResources} from '../src/api-resources.js';
import {EvidenceLedger} from '../src/evidence-ledger.js';
import {
  beginRecoveryInspection, createRetentionTrust, createSimulatedCheckpointCustody, loadRetentionTrust,
  loadRetainedLocalCheckpoint, openRecoveryReplayJournal, qualifyInterruptedRecovery, retainLocalCheckpoint, readInactiveDatabase, retentionKeyId, signRetentionPolicy
} from '../src/interrupted-recovery.js';

const manifestSha256 = 'a'.repeat(64);
const reviewSha256 = 'b'.repeat(64);
const sourceRevision = 'c'.repeat(64);
const subjectId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const runNode = promisify(execFile);

async function fixture(t, {unconfirmed = true, runId = 'interrupted-run'} = {}) {
  const root = await mkdtemp(join(tmpdir(), 'testlab-recovery-security-'));
  const workspaceRoot = join(root, 'workspace');
  await mkdir(workspaceRoot, {mode: 0o700});
  t.after(() => rm(root, {recursive: true, force: true}));
  const apiPath = join(root, 'api.sqlite');
  const ledgerPath = join(root, 'ledger.sqlite');
  const ledgerKeys = generateKeyPairSync('ed25519');
  const policyKeys = generateKeyPairSync('ed25519');
  const custodyKeys = generateKeyPairSync('ed25519');
  const api = new ApiResources(apiPath);
  const ledger = new EvidenceLedger(ledgerPath, {privateKey: ledgerKeys.privateKey});
  const tenantId = 'tenant-a';
  try {
    api.configureExecutionCredits(true);
    api.applyExecutionCreditEvent({id: tenantId + '-plan', tenant: tenantId, kind: 'ENTITLEMENT',
      generation: 1, expires: Date.now() + 600000, spendLimit: 500000, simultaneous: 2});
    api.applyExecutionCreditEvent({id: tenantId + '-credit', tenant: tenantId, kind: 'CREDIT', units: 500000});
    api.bindExecution({
      jobId: runId, tenant: tenantId, expiresAt: Date.now() + 60000,
      authority: {userId: subjectId, tenantId, aal2: true},
      credit: {requestId: runId, project: 'fixture', revision: sourceRevision}
    });
    api.blockExecution(runId, {unconfirmed});
    ledger.append({runId, manifestSha256, reviewSha256});
  } finally {
    api.close();
    ledger.close();
  }
  await chmod(apiPath, 0o600);
  await chmod(ledgerPath, 0o600);
  const replayJournal = await openRecoveryReplayJournal(join(root, 'replay.sqlite'), {workspaceRoot});
  t.after(() => replayJournal.close());
  const closed = new EvidenceLedger(ledgerPath, {privateKey: ledgerKeys.privateKey});
  const checkpoint = closed.checkpoint();
  closed.close();
  const now = Date.now();
  const policy = signRetentionPolicy({
    schemaVersion: 1, tenantId, authorityKeyId: retentionKeyId(policyKeys.privateKey), algorithm: 'Ed25519',
    financialRecords: 'RETAIN', evidenceRecords: 'RETAIN', deletionAuthorized: false,
    permittedActions: ['RETAIN_EVIDENCE', 'RETAIN_FINANCIAL'], minimumRetentionDays: 2555,
    notBefore: now - 60_000, notAfter: now + 86_400_000
  }, policyKeys.privateKey);
  const custody = createSimulatedCheckpointCustody({privateKey: custodyKeys.privateKey});
  const request = {
    tenantId, runId, manifestSha256, reviewSha256, workspaceRoot, apiDatabase: apiPath, ledgerDatabase: ledgerPath,
    checkpoint, ledgerPublicKey: ledgerKeys.publicKey, retentionPolicy: policy,
    retentionTrust: createRetentionTrust([{publicKey: policyKeys.publicKey, status: 'ACTIVE', notBefore: 0, notAfter: now + 86_400_000 * 365}]),
    custody, custodyReceipt: custody.attest({
      tenantId, runId, sourceRevision, manifestSha256, reviewSha256, checkpoint, retentionPolicy: policy,
      ledgerKeyId: retentionKeyId(ledgerKeys.publicKey)
    }),
    replayJournal
  };
  return {root, request, policyKeys, ledgerKeys, custodyKeys, now};
}

test('authorised retention policy qualifies an inactive hold without activating it', async t => {
  const {request, root} = await fixture(t);
  const observed = await qualifyInterruptedRecovery({...request, activationAuthorized: true, retentionPublicKey: request.ledgerPublicKey});
  assert.equal(observed.activationAuthorized, false);
  assert.equal(observed.deletionAuthorized, false);
  assert.equal(observed.custody, 'SIMULATED_LOCAL_NOT_EXTERNAL');
  assert.equal(observed.executionState, 'NEEDS_RECONCILIATION');
  assert.equal(observed.creditState, 'RECONCILIATION');
  assert.equal(observed.heldUnits, 180000);
  const again = await readInactiveDatabase(request.apiDatabase, request.workspaceRoot, database =>
    database.prepare('SELECT state FROM api_credit_jobs WHERE job_id=?').get(request.runId));
  assert.equal(again.state, 'RECONCILIATION');
  const names = await readdir(root);
  assert.equal(names.some(name => name.startsWith('.interrupted-read-') || name.endsWith('-wal')), false);
});

test('unknown, forged, revoked, expired, malformed and self-authorised retention is refused', async t => {
  const {request, policyKeys, ledgerKeys, now} = await fixture(t);
  const stranger = generateKeyPairSync('ed25519');
  const foreign = signRetentionPolicy({
    ...request.retentionPolicy.body, authorityKeyId: retentionKeyId(stranger.privateKey)
  }, stranger.privateKey);
  await assert.rejects(qualifyInterruptedRecovery({
    ...request, retentionPolicy: foreign, retentionPublicKey: stranger.publicKey
  }), /Unknown retention authority/);
  const forged = structuredClone(request.retentionPolicy);
  forged.signature = 'A'.repeat(86) + '==';
  await assert.rejects(qualifyInterruptedRecovery({...request, retentionPolicy: forged}), /signature is not authentic/);
  const rotated = generateKeyPairSync('ed25519');
  const retiredBody = {...request.retentionPolicy.body, authorityKeyId: retentionKeyId(policyKeys.privateKey)};
  await assert.rejects(qualifyInterruptedRecovery({
    ...request,
    retentionTrust: createRetentionTrust([
      {publicKey: policyKeys.publicKey, status: 'REVOKED', notBefore: 0, notAfter: now + 86_400_000},
      {publicKey: rotated.publicKey, status: 'ACTIVE', notBefore: 0, notAfter: now + 86_400_000}
    ])
  }), /Revoked retention authority/);
  const expiredBody = {...retiredBody, notBefore: now - 120_000, notAfter: now - 1_000};
  const expired = signRetentionPolicy(expiredBody, policyKeys.privateKey);
  await assert.rejects(qualifyInterruptedRecovery({...request, retentionPolicy: expired, now}), /expired or not yet valid/);
  await assert.rejects(qualifyInterruptedRecovery({
    ...request, retentionPolicy: {...request.retentionPolicy, signature: 'not-a-signature'}
  }), /Malformed retention signature/);
  const ledgerPolicy = signRetentionPolicy({
    ...request.retentionPolicy.body, authorityKeyId: retentionKeyId(ledgerKeys.privateKey)
  }, ledgerKeys.privateKey);
  await assert.rejects(qualifyInterruptedRecovery({
    ...request, retentionPolicy: ledgerPolicy,
    retentionTrust: createRetentionTrust([{publicKey: ledgerKeys.publicKey, status: 'ACTIVE', notBefore: 0, notAfter: now + 86_400_000}])
  }), /independently of the evidence ledger/);
  await assert.rejects(qualifyInterruptedRecovery({
    ...request, retentionPolicy: {...request.retentionPolicy, publicKey: policyKeys.publicKey}
  }), /does not preserve financial and evidence records/);
  assert.throws(() => createRetentionTrust([]), /Invalid retention trust configuration/);
  assert.throws(() => createRetentionTrust([{publicKey: policyKeys.publicKey, status: 'ACTIVE', algorithm: 'RSA-SHA256', notBefore: 0, notAfter: now + 1000}]), /Invalid retention trust configuration/);
  await assert.rejects(qualifyInterruptedRecovery({...request, retentionTrust: {algorithm: 'Ed25519'}}), /Invalid retention trust configuration/);
  await assert.rejects(qualifyInterruptedRecovery({...request, custody: {kind: 'SIMULATED_LOCAL_CUSTODY', hostedExternally: false, verify() { return {}; }}}), /simulated custody provider required/);
});

test('missing, stale, substituted and cross-tenant custody receipts are refused', async t => {
  const {request, custodyKeys} = await fixture(t);
  await assert.rejects(qualifyInterruptedRecovery({...request, custodyReceipt: null}), /Missing simulated custody receipt/);
  const staleCustody = createSimulatedCheckpointCustody({privateKey: custodyKeys.privateKey});
  const older = staleCustody.attest({
    tenantId: request.tenantId, runId: request.runId, sourceRevision, manifestSha256, reviewSha256,
    checkpoint: request.checkpoint, retentionPolicy: request.retentionPolicy,
    ledgerKeyId: retentionKeyId(request.ledgerPublicKey)
  });
  staleCustody.attest({
    tenantId: request.tenantId, runId: request.runId, sourceRevision, manifestSha256, reviewSha256,
    checkpoint: request.checkpoint, retentionPolicy: request.retentionPolicy,
    ledgerKeyId: retentionKeyId(request.ledgerPublicKey)
  });
  await assert.rejects(qualifyInterruptedRecovery({...request, custody: staleCustody, custodyReceipt: older}), /Stale or rolled-back custody receipt/);
  const substituted = structuredClone(request.checkpoint);
  substituted.body = {...substituted.body, count: substituted.body.count + 1};
  await assert.rejects(qualifyInterruptedRecovery({...request, checkpoint: substituted}), /Custody receipt does not match/);
  const otherTenant = createSimulatedCheckpointCustody({privateKey: custodyKeys.privateKey});
  const foreignReceipt = otherTenant.attest({
    tenantId: 'tenant-b', runId: request.runId, sourceRevision, manifestSha256, reviewSha256,
    checkpoint: request.checkpoint, retentionPolicy: {...request.retentionPolicy, body: {...request.retentionPolicy.body, tenantId: 'tenant-b'}},
    ledgerKeyId: retentionKeyId(request.ledgerPublicKey)
  });
  await assert.rejects(qualifyInterruptedRecovery({...request, custody: otherTenant, custodyReceipt: foreignReceipt}), /Cross-tenant checkpoint is refused/);
  await assert.rejects(qualifyInterruptedRecovery({...request, manifestSha256: 'd'.repeat(64)}), /Custody receipt does not match/);
  await assert.rejects(qualifyInterruptedRecovery({...request, reviewSha256: 'e'.repeat(64)}), /Custody receipt does not match/);
  const malformed = structuredClone(request.custodyReceipt);
  malformed.signature = '%%%';
  await assert.rejects(qualifyInterruptedRecovery({...request, custodyReceipt: malformed}), /Malformed custody signature/);
});

test('duplicate, concurrent, traversal, symlink, partial, budget and released-hold restores are refused', async t => {
  const {request, root} = await fixture(t);
  const release = beginRecoveryInspection(request.apiDatabase);
  try {
    await assert.rejects(qualifyInterruptedRecovery(request), /Concurrent restoration is refused/);
  } finally {
    release();
  }
  const observed = await qualifyInterruptedRecovery(request);
  assert.equal(observed.activationAuthorized, false);
  const copyRoot = join(root, 'other');
  await mkdir(copyRoot, {mode: 0o700});
  const apiCopy = join(copyRoot, 'api.sqlite');
  const ledgerCopy = join(copyRoot, 'ledger.sqlite');
  await copyFile(request.apiDatabase, apiCopy);
  await copyFile(request.ledgerDatabase, ledgerCopy);
  await chmod(apiCopy, 0o600);
  await chmod(ledgerCopy, 0o600);
  await assert.rejects(qualifyInterruptedRecovery({...request, apiDatabase: apiCopy, ledgerDatabase: ledgerCopy}), /Duplicate restoration is refused/);
  await assert.rejects(readInactiveDatabase(`${request.workspaceRoot}/../api.sqlite`, request.workspaceRoot, () => true), /not canonical/);
  const link = join(root, 'api-link.sqlite');
  await symlink(request.apiDatabase, link);
  await assert.rejects(readInactiveDatabase(link, request.workspaceRoot, () => true), /Symlink substitution is refused/);
  await assert.rejects(readInactiveDatabase(request.apiDatabase, request.workspaceRoot, () => true, {
    afterByteRead: async () => {
      await rename(request.apiDatabase, request.apiDatabase + '.moved');
      await writeFile(request.apiDatabase, 'replacement');
      await chmod(request.apiDatabase, 0o600);
    }
  }), /changed during inspection/);
  await rename(request.apiDatabase + '.moved', request.apiDatabase);
  await chmod(request.apiDatabase, 0o600);
  const partial = await fixture(t, {runId: 'partial-run'});
  await rm(partial.request.ledgerDatabase);
  await assert.rejects(qualifyInterruptedRecovery(partial.request), /Partial restoration is refused/);
  await truncate(request.ledgerDatabase, 32);
  await assert.rejects(qualifyInterruptedRecovery(request), /could not be read/);
  const leftovers = await readdir(root);
  assert.equal(leftovers.some(name => name.startsWith('.interrupted-read-')), false);
  await assert.rejects(qualifyInterruptedRecovery({...request, maxStoreBytes: 32}), /byte budget/);

  const released = await fixture(t, {unconfirmed: false, runId: 'released-run'});
  await assert.rejects(qualifyInterruptedRecovery(released.request), /hold was released or is uncertain/);
});

test('reopening the replay journal preserves exact snapshot bindings and simulated custody fails closed on recreation', async t => {
  const {request, root, custodyKeys} = await fixture(t);
  const {workspaceRoot} = request;
  await assert.rejects(qualifyInterruptedRecovery({...request, replayJournal: {lookup() { return null; }, remember() {}}}), /Durable recovery replay journal required/);
  await assert.rejects(qualifyInterruptedRecovery({...request, workspaceRoot: root}), /Durable recovery replay journal required/);
  const first = await qualifyInterruptedRecovery(request);
  assert.equal(first.replay, 'DURABLE_LOCAL_JOURNAL');
  assert.equal(first.deletionAuthorized, false);
  request.replayJournal.close();
  const reopened = await openRecoveryReplayJournal(join(root, 'replay.sqlite'), {workspaceRoot});
  t.after(() => reopened.close());
  const reread = {...request, replayJournal: reopened};
  const again = await qualifyInterruptedRecovery(reread);
  assert.deepEqual(again, first);
  const apiCopy = join(root, 'substituted-api.sqlite');
  await copyFile(request.apiDatabase, apiCopy);
  await chmod(apiCopy, 0o600);
  await assert.rejects(qualifyInterruptedRecovery({...reread, apiDatabase: apiCopy}), /Duplicate restoration is refused/);

  const ledgerCopy = join(root, 'substituted-ledger.sqlite');
  await copyFile(request.ledgerDatabase, ledgerCopy);
  await chmod(ledgerCopy, 0o600);
  await assert.rejects(qualifyInterruptedRecovery({...reread, ledgerDatabase: ledgerCopy}), /Duplicate restoration is refused/);
  const changedSnapshot = new DatabaseSync(apiCopy);
  try {
    changedSnapshot.exec('PRAGMA user_version=42');
  } finally {
    changedSnapshot.close();
  }
  await rename(apiCopy, request.apiDatabase);
  await assert.rejects(qualifyInterruptedRecovery(reread), /Duplicate restoration is refused/);
  await assert.rejects(qualifyInterruptedRecovery({
    ...reread, custody: createSimulatedCheckpointCustody({privateKey: custodyKeys.privateKey})
  }), /Missing simulated custody receipt/);
});

test('the replay journal refuses insecure paths and preserves existing files', async t => {
  const {root, request} = await fixture(t);
  const options = {workspaceRoot: request.workspaceRoot};
  const parent = join(root, 'public-directory');
  await mkdir(parent);
  await chmod(parent, 0o755);
  await assert.rejects(openRecoveryReplayJournal(join(parent, 'replay.sqlite'), options), /Private owner directory required/);
  await assert.rejects(openRecoveryReplayJournal('relative.sqlite', options), /Absolute recovery replay journal required/);
  await assert.rejects(openRecoveryReplayJournal(`${parent}/../replay.sqlite`, options), /path is not canonical/);
  await assert.rejects(openRecoveryReplayJournal(join(request.workspaceRoot, 'replay.sqlite'), options), /Database must be outside submitted sources/);

  const foreignPath = join(root, 'foreign.sqlite');
  await writeFile(foreignPath, 'dummy');
  await chmod(foreignPath, 0o644);
  await assert.rejects(openRecoveryReplayJournal(foreignPath, options), /Private database file required/);
  assert.equal((await lstat(foreignPath)).mode & 0o777, 0o644);
  const symlinkPath = join(root, 'alias.sqlite');
  await symlink(foreignPath, symlinkPath);
  await assert.rejects(openRecoveryReplayJournal(symlinkPath, options), /Private database file required/);
  await assert.rejects(openRecoveryReplayJournal(join(root, 'replay.sqlite'), {workspaceRoot: symlinkPath}), /Canonical workspace root required/);
  const hardlinkPath = join(root, 'hardlink.sqlite');
  await chmod(foreignPath, 0o600);
  await link(foreignPath, hardlinkPath);
  await assert.rejects(openRecoveryReplayJournal(hardlinkPath, options), /Private database file required/);
  assert.equal(await readFile(foreignPath, 'utf8'), 'dummy');

  const alternativePath = join(root, 'alternative.sqlite');
  const unsafeSidecar = alternativePath + '-journal';
  await symlink(foreignPath, unsafeSidecar);
  await assert.rejects(openRecoveryReplayJournal(alternativePath, options), /Private recovery replay journal file required/);
  await assert.rejects(lstat(alternativePath), {code: 'ENOENT'});
  await rm(unsafeSidecar);
  const otherDatabase = new DatabaseSync(alternativePath);
  otherDatabase.exec('CREATE TABLE unrelated(value INTEGER); INSERT INTO unrelated VALUES (1)');
  otherDatabase.close();
  await chmod(alternativePath, 0o600);
  const before = await readFile(alternativePath);
  await assert.rejects(openRecoveryReplayJournal(alternativePath, options), /Dedicated recovery replay database required/);
  assert.deepEqual(await readFile(alternativePath), before);

  const journalPath = join(root, 'replay.sqlite');
  assert.equal((await lstat(journalPath)).mode & 0o777, 0o600);
  await rename(journalPath, join(root, 'retired-journal.sqlite'));
  await writeFile(journalPath, '', {mode: 0o600});
  await assert.rejects(qualifyInterruptedRecovery(request), /Protected recovery replay journal changed/);
});

test('a disappearing private rollback sidecar is re-observed without allowing an unsafe replacement', async t => {
  const {root, request} = await fixture(t);
  for (const replace of [false, true]) {
    const path = join(root, replace ? 'replacement.sqlite' : 'vanishing.sqlite');
    const {stdout} = await runNode(process.execPath, ['--input-type=module', '--eval', `
      import fs from 'node:fs';
      import {syncBuiltinESMExports} from 'node:module';
      const [path, workspaceRoot, replace] = process.argv.slice(1);
      const sidecar = path + '-journal';
      fs.writeFileSync(sidecar, '', {mode: 0o600});
      const original = fs.lstatSync;
      let observed = false;
      fs.lstatSync = function(candidate, options) {
        const stat = original(candidate, options);
        if (candidate === sidecar && !observed) {
          observed = true;
          // Model unlink between pathname resolution and kernel stat: the
          // observed inode is regular/private but no longer linked.
          fs.unlinkSync(sidecar);
          if (replace === 'true') fs.symlinkSync(workspaceRoot, sidecar);
          stat.nlink = 0n;
        }
        return stat;
      };
      syncBuiltinESMExports();
      const {openRecoveryReplayJournal} = await import(${JSON.stringify(new URL('../src/interrupted-recovery.js', import.meta.url).href)});
      try {
        const journal = await openRecoveryReplayJournal(path, {workspaceRoot});
        journal.close();
        console.log(observed ? 'opened' : 'not-observed');
      } catch (error) {
        if (error.message !== 'Private recovery replay journal file required') throw error;
        console.log('refused');
      }
    `, path, request.workspaceRoot, String(replace)], {timeout: 15_000});
    assert.equal(stdout.trim(), replace ? 'refused' : 'opened');
  }
});

test('independent processes persist one binding for a receipt and refuse a conflicting binding', async t => {
  const {root, request} = await fixture(t);
  const path = join(root, 'concurrent.sqlite');
  const receiptId = randomUUID();
  const run = async snapshotSha256 => {
    const {stdout} = await runNode(process.execPath, ['--input-type=module', '--eval', `
      import {openRecoveryReplayJournal} from ${JSON.stringify(new URL('../src/interrupted-recovery.js', import.meta.url).href)};
      const [path, workspaceRoot, receiptId, apiDatabase, ledgerDatabase, snapshotSha256] = process.argv.slice(1);
      const journal = await openRecoveryReplayJournal(path, {workspaceRoot});
      try {
        const inserted = journal.remember({receiptId, tenantId: 'tenant-a', runId: 'run-a', apiDatabase, ledgerDatabase,
          checkpointDigest: 'a'.repeat(64), snapshotSha256, recorded: Date.now()});
        console.log(inserted ? 'recorded' : 'reopened');
      } catch (error) {
        if (error.message !== 'Duplicate restoration is refused') throw error;
        console.log('conflict');
      } finally {
        journal.close();
      }
    `, path, request.workspaceRoot, receiptId, request.apiDatabase, request.ledgerDatabase, snapshotSha256], {timeout: 15_000});
    return stdout.trim();
  };
  const first = 'b'.repeat(64);
  const second = 'c'.repeat(64);
  const results = await Promise.all([run(first), run(second)]);
  assert.deepEqual([...results].sort(), ['conflict', 'recorded']);
  const winner = results[0] === 'recorded' ? first : second;
  assert.equal(await run(winner), 'reopened');
  assert.equal(await run(winner === first ? second : first), 'conflict');
});

test('a protected retention trust file rejects revoked or private keys', async t => {
  const {request, root, policyKeys} = await fixture(t);
  const revokedKeys = generateKeyPairSync('ed25519');
  const trustPath = join(root, 'retention-trust.json');
  const authority = (key, status) => ({
    publicKeyPem: key.export({type: 'spki', format: 'pem'}), status, notBefore: 0, notAfter: Date.now() + 86_400_000 * 365
  });
  await writeFile(trustPath, JSON.stringify({
    schemaVersion: 1, algorithm: 'Ed25519',
    authorities: [authority(policyKeys.publicKey, 'ACTIVE'), authority(revokedKeys.publicKey, 'REVOKED')]
  }), {mode: 0o600});
  const loaded = await loadRetentionTrust(trustPath);
  const trusted = await qualifyInterruptedRecovery({...request, retentionTrust: loaded});
  assert.equal(trusted.retention.authorityKeyId, retentionKeyId(policyKeys.publicKey));
  const revokedBody = {...request.retentionPolicy.body, authorityKeyId: retentionKeyId(revokedKeys.privateKey)};
  const revokedPolicy = signRetentionPolicy(revokedBody, revokedKeys.privateKey);
  await assert.rejects(qualifyInterruptedRecovery({
    ...request, retentionTrust: loaded, retentionPolicy: revokedPolicy
  }), /Revoked retention authority/);
  const link = join(root, 'trust-link.json');
  await symlink(trustPath, link);
  await assert.rejects(loadRetentionTrust(link), /Canonical protected operator configuration required/);
  await chmod(trustPath, 0o644);
  await assert.rejects(loadRetentionTrust(trustPath), /Private owner configuration required/);
  await chmod(trustPath, 0o600);
  await writeFile(trustPath, JSON.stringify({
    schemaVersion: 1, algorithm: 'Ed25519',
    authorities: [{publicKeyPem: policyKeys.privateKey.export({type: 'pkcs8', format: 'pem'}), status: 'ACTIVE', notBefore: 0, notAfter: Date.now() + 1000}]
  }), {mode: 0o600});
  await assert.rejects(loadRetentionTrust(trustPath), /Invalid retention trust configuration/);
});

test('protected checkpoint export survives custody restart without its signing key', async t => {
  const {root, request, custodyKeys} = await fixture(t);
  const path = join(root, 'retained-checkpoint.json');
  const exportScope = {path, workspaceRoot: request.workspaceRoot, checkpoint: request.checkpoint,
    receipt: request.custodyReceipt, custody: request.custody};
  const anchor = await retainLocalCheckpoint(exportScope);
  assert.deepEqual(await retainLocalCheckpoint(exportScope), anchor);
  const load = {path, workspaceRoot: request.workspaceRoot, expectedSha256: anchor.sha256,
    custodyPublicKey: custodyKeys.publicKey};
  const moduleUrl = new URL('../src/interrupted-recovery.js', import.meta.url).href;
  const reader = `
    import {createPublicKey} from 'node:crypto';
    import {loadRetainedLocalCheckpoint} from ${JSON.stringify(moduleUrl)};
    const [path, workspaceRoot, expectedSha256, pem] = process.argv.slice(1);
    const record = await loadRetainedLocalCheckpoint({path, workspaceRoot, expectedSha256,
      custodyPublicKey: createPublicKey(pem)});
    process.stdout.write(JSON.stringify(record.receipt));
  `;
  const read = await runNode(process.execPath, ['--input-type=module', '-e', reader,
    path, request.workspaceRoot, anchor.sha256, custodyKeys.publicKey.export({type: 'spki', format: 'pem'})], {timeout: 5000});
  assert.deepEqual(JSON.parse(read.stdout), request.custodyReceipt);
  const restored = await loadRetainedLocalCheckpoint(load);
  const result = await qualifyInterruptedRecovery({...request, custody: restored.custody,
    checkpoint: restored.checkpoint, custodyReceipt: restored.receipt});
  assert.equal(result.custody, 'RETAINED_LOCAL_OPERATOR_PIN');
  assert.equal(result.activationAuthorized, false);
  assert.equal(result.creditState, 'RECONCILIATION');
  await assert.rejects(loadRetainedLocalCheckpoint({...load, expectedSha256: '0'.repeat(64)}), /anchor/);
  await assert.rejects(loadRetainedLocalCheckpoint({...load,
    custodyPublicKey: generateKeyPairSync('ed25519').publicKey}), /authentic/);

  const replacement = request.custody.attest({
    tenantId: request.tenantId, runId: request.runId, sourceRevision,
    manifestSha256, reviewSha256, checkpoint: request.checkpoint, retentionPolicy: request.retentionPolicy,
    ledgerKeyId: retentionKeyId(request.ledgerPublicKey)
  });
  await assert.rejects(retainLocalCheckpoint({...exportScope, receipt: replacement}), /conflict/);
  assert.deepEqual((await loadRetainedLocalCheckpoint(load)).receipt, request.custodyReceipt);
});
