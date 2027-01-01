import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {chmod, mkdir, mkdtemp, readFile, rm, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {dirname, join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {DatabaseSync} from 'node:sqlite';
import {test} from 'node:test';
import {ApiResources} from '../src/api-resources.js';
import {providerCreditStatementPayload} from '../src/provider-credit-statement.js';
import {reconcileInactiveExecutionCredits} from '../src/execution-credit-reconciliation.js';

async function snapshot(t) {
  const root = await mkdtemp(join(tmpdir(), 'credit-reconciliation-'));
  t.after(() => rm(root, {recursive: true, force: true}));
  const database = join(root, 'api.sqlite');
  const workspaceRoot = join(root, 'submitted');
  await mkdir(workspaceRoot);
  const api = new ApiResources(database);
  try {
    api.configureExecutionCredits(true);
    for (const [tenant, units] of [['tenant-a', 900000], ['tenant-b', 777777]]) {
      api.applyExecutionCreditEvent({id: tenant + '-entitlement', tenant, kind: 'ENTITLEMENT',
        generation: 1, expires: Date.now() + 100000, simultaneous: 4, spendLimit: 1000000});
      api.applyExecutionCreditEvent({id: tenant + '-topup', tenant, kind: 'CREDIT', units});
    }
    for (const jobId of ['settled', 'uncertain', 'released', 'pending']) {
      api.bindExecution({jobId, tenant: 'tenant-a', expiresAt: Date.now() + 60000,
        authority: {userId: 'fixture', tenantId: 'tenant-a', aal2: true},
        credit: {requestId: jobId, project: 'fixture', revision: 'a'.repeat(64)}});
    }
    api.completeRun(api.executionJob('settled').reservationId,
      {runId: 'reviewed', bytes: 200, jobId: 'settled', consumed: 75});
    api.applyExecutionCreditEvent({id: 'refund', tenant: 'tenant-a', kind: 'REFUND', jobId: 'settled', units: 20});
    api.blockExecution('uncertain', {unconfirmed: true});
    api.blockExecution('released');
  } finally {
    api.close();
  }
  await chmod(database, 0o600);
  return {database, workspaceRoot, tenantId: 'tenant-a'};
}

test('inactive reconciliation reconstructs held, spent and credited units for one tenant', async t => {
  const options = await snapshot(t);
  const bytes = await readFile(options.database);
  const report = await reconcileInactiveExecutionCredits(options);
  assert.equal(report.status, 'MATCHED');
  assert.equal(report.snapshotSha256, createHash('sha256').update(bytes).digest('hex'));
  assert.deepEqual(report.expected, {balance: '899945', held: '360000', spent: '75'});
  assert.equal(report.unresolvedHolds, 1);
  assert.equal(report.settlementAuthorized, false);
  assert.deepEqual(await readFile(options.database), bytes);
  assert.doesNotMatch(JSON.stringify(report), /tenant-b|777777|fixture/);
});

test('counter drift and an impossible refund stay visible even when totals agree', async t => {
  const options = await snapshot(t);
  const db = new DatabaseSync(options.database);
  try {
    db.exec("UPDATE api_credit_accounts SET held=held-1 WHERE tenant='tenant-a'");
    db.exec("UPDATE api_credit_jobs SET refunded=0 WHERE job_id='settled'");
  } finally {
    db.close();
  }
  const report = await reconcileInactiveExecutionCredits(options);
  assert.equal(report.status, 'MISMATCH');
  assert.deepEqual(report.issues, ['ACCOUNT_COUNTER_MISMATCH', 'JOB_REFUND_MISMATCH']);
  assert.equal(report.settlementAuthorized, false);
});

test('unknown tenants and live WAL stores cannot produce a match', async t => {
  const options = await snapshot(t);
  assert.equal((await reconcileInactiveExecutionCredits({...options, tenantId: 'unknown'})).status, 'ACCOUNT_UNAVAILABLE');
  const db = new ApiResources(options.database);
  try {
    await assert.rejects(reconcileInactiveExecutionCredits(options), /Inactive|sidecar|live/i);
  } finally {
    db.close();
  }
});

test('the protected operator CLI emits a scoped report', async t => {
  const options = await snapshot(t);
  const config = join(dirname(options.database), 'credit-review.json');
  await writeFile(config, JSON.stringify(options), {mode: 0o600});
  const cli = fileURLToPath(new URL('../../scripts/testlab-credit-reconciliation.mjs', import.meta.url));
  const result = spawnSync(process.execPath, [cli, config], {encoding: 'utf8', timeout: 5000});
  assert.equal(result.status, 0, result.stderr);
  assert.equal(JSON.parse(result.stdout).status, 'MATCHED');
  await chmod(config, 0o644);
  const refused = spawnSync(process.execPath, [cli, config], {encoding: 'utf8', timeout: 5000});
  assert.equal(refused.status, 1);
  assert.equal(refused.stdout, '');
});

test('scoped distinct reviewers reconcile normalized provider rows without crediting the ledger', async t => {
  const options = await snapshot(t);
  const collector = generateKeyPairSync('ed25519'), reviewer = generateKeyPairSync('ed25519');
  const original = await reconcileInactiveExecutionCredits(options);
  const expectedProvider = 'billing-fixture';
  const body = {schemaVersion: 1, provider: expectedProvider, tenantId: options.tenantId,
    snapshotSha256: original.snapshotSha256, statementSha256: 'b'.repeat(64),
    entries: [{eventId: 'tenant-a-topup', transactionId: 'provider-receipt-1', units: 900000}]};
  function review(body) {
    const data = providerCreditStatementPayload(body);
    return {body, expectedProvider, collectorKey: collector.publicKey, reviewerKey: reviewer.publicKey,
      collectorSignature: sign(null, data, collector.privateKey).toString('base64'),
      reviewerSignature: sign(null, data, reviewer.privateKey).toString('base64')};
  }
  const evidence = review(body);
  const match = await reconcileInactiveExecutionCredits({...options, providerEvidence: evidence});
  assert.equal(match.status, 'MATCHED');
  assert.equal(match.provider.status, 'MATCHED_REVIEWED_NORMALIZED_STATEMENT');
  assert.equal(match.provider.matchedCredits, 1);
  assert.equal(match.settlementAuthorized, false);
  assert.doesNotMatch(JSON.stringify(match), /provider-receipt-1|tenant-a-topup/);

  const mismatch = await reconcileInactiveExecutionCredits({...options,
    providerEvidence: review({...body, entries: [{...body.entries[0], units: 899999}]})});
  assert.equal(mismatch.status, 'MISMATCH');
  assert.equal(mismatch.provider.amountMismatches, 1);
  assert.equal(mismatch.provider.status, 'REVIEWED_NORMALIZED_STATEMENT_MISMATCH');
  const omitted = await reconcileInactiveExecutionCredits({...options, providerEvidence: review({...body, entries: []})});
  assert.equal(omitted.provider.unlistedLedgerCredits, 1);
  await assert.rejects(reconcileInactiveExecutionCredits({...options,
    providerEvidence: review({...body, snapshotSha256: 'c'.repeat(64)})}), /scope/);
  await assert.rejects(reconcileInactiveExecutionCredits({...options,
    providerEvidence: {...evidence, body: {...body, statementSha256: 'c'.repeat(64)}}}), /signature/);
  await assert.rejects(reconcileInactiveExecutionCredits({...options,
    providerEvidence: {...evidence, reviewerKey: collector.publicKey}}), /distinct/);
  assert.throws(() => review({...body, entries: [...body.entries,
    {...body.entries[0], eventId: 'tenant-a-topup-2'}]}), /duplicate/);
});

test('prepared credit holds reconcile only with complete matching admission bindings', async t => {
  const options = await snapshot(t);
  const api = new ApiResources(options.database);
  const jobId = 'dd9febc3-cf58-4d12-9f80-84e08f95fc8d';
  const revision = 'd'.repeat(64);
  try {
    api.configureExecutionCredits(true);
    api.bindExecution({jobId, tenant: options.tenantId, expiresAt: Date.now() + 60000,
      authority: {userId: 'fixture', tenantId: options.tenantId, aal2: true},
      credit: {requestId: 'prepared-request', project: 'fixture', revision},
      preparation: {runId: jobId, profileId: 'suite', definitionSha256: 'f'.repeat(64), revisionSha256: revision}});
  } finally {
    api.close();
  }
  const report = await reconcileInactiveExecutionCredits(options);
  assert.equal(report.status, 'MATCHED');
  assert.equal(report.preparedHolds, 1);
  assert.equal(report.unresolvedHolds, 1);
  assert.equal(report.expected.held, '540000');
  assert.equal(report.settlementAuthorized, false);
  for (const sql of ["UPDATE api_execution_outbox SET profile='other'", "DROP TABLE api_execution_outbox"]) {
    const db = new DatabaseSync(options.database);
    try { db.exec(sql); } finally { db.close(); }
    const drift = await reconcileInactiveExecutionCredits(options);
    assert.equal(drift.status, 'MISMATCH');
    assert.deepEqual(drift.issues, ['JOB_STATE_OR_OWNERSHIP_MISMATCH']);
    assert.equal(drift.preparedHolds, 0);
  }
});

test('older ledger snapshots without an outbox still reconcile pending holds', async t => {
  const options = await snapshot(t);
  const db = new DatabaseSync(options.database);
  try { db.exec('DROP TABLE api_execution_outbox'); } finally { db.close(); }
  const report = await reconcileInactiveExecutionCredits(options);
  assert.equal(report.status, 'MATCHED');
  assert.equal(report.preparedHolds, 0);
  assert.equal(report.expected.held, '360000');
});
