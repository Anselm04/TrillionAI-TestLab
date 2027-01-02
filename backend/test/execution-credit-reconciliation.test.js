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

async function reviewedLifecycle(t) {
  const options = await snapshot(t);
  const now = Date.now();
  const api = new ApiResources(options.database);
  const plan = {eventId: 'renew-entitlement-2', generation: 2, expires: now + 900000,
    spendLimit: 2000000, simultaneous: 3};
  const finalPlan = {eventId: 'changed-plan-3', generation: 3, expires: now + 1800000,
    spendLimit: 3000000, simultaneous: 5};
  let initialPlan;
  try {
    api.configureExecutionCredits(true);
    // Read the initial fixture's historical expiry before renewing; all
    // remaining expected values are supplied independently below.
    initialPlan = {eventId: 'tenant-a-entitlement', generation: 1,
      expires: api.executionCreditUsage(options.tenantId, now).expiresAt,
      spendLimit: 1000000, simultaneous: 4};
    for (const {eventId, ...fields} of [plan, finalPlan]) {
      assert.equal(api.applyExecutionCreditEvent({id: eventId, tenant: options.tenantId,
        kind: 'ENTITLEMENT', ...fields}), true);
      if (fields.generation === 2) {
        const renewal = {id: 'renew-credit-2', tenant: options.tenantId, kind: 'CREDIT', units: 450000};
        assert.equal(api.applyExecutionCreditEvent(renewal), true);
        assert.equal(api.applyExecutionCreditEvent(renewal), false);
        assert.equal(api.applyExecutionCreditEvent({id: eventId, tenant: options.tenantId,
          kind: 'ENTITLEMENT', ...fields}), false);
      }
    }
    assert.equal(api.applyExecutionCreditEvent({id: 'extra-topup', tenant: options.tenantId,
      kind: 'CREDIT', units: 200000}), true);
  } finally { api.close(); }
  const snapshotReport = await reconcileInactiveExecutionCredits(options);
  const expectedProvider = 'provider-sandbox-lifecycle';
  const body = {schemaVersion: 2, provider: expectedProvider, tenantId: options.tenantId,
    snapshotSha256: snapshotReport.snapshotSha256, statementSha256: 'd'.repeat(64),
    entries: [
      {kind: 'RENEWAL', transactionId: 'initial-transaction',
        credit: {eventId: 'tenant-a-topup', units: 900000}, entitlement: initialPlan},
      {kind: 'RENEWAL', transactionId: 'renewal-transaction',
        credit: {eventId: 'renew-credit-2', units: 450000}, entitlement: plan},
      {kind: 'PLAN_CHANGE', transactionId: 'plan-change-transaction', entitlement: finalPlan},
      {kind: 'TOPUP', transactionId: 'topup-transaction', credit: {eventId: 'extra-topup', units: 200000}}
    ]};
  const collector = generateKeyPairSync('ed25519'), reviewer = generateKeyPairSync('ed25519');
  function review(candidate) {
    const data = providerCreditStatementPayload(candidate);
    return {body: candidate, expectedProvider, collectorKey: collector.publicKey, reviewerKey: reviewer.publicKey,
      collectorSignature: sign(null, data, collector.privateKey).toString('base64'),
      reviewerSignature: sign(null, data, reviewer.privateKey).toString('base64')};
  }
  return {options, body, review, collector, reviewer};
}

test('v2 independently reviewed renewal statement reconciles credit and every historical entitlement without touching the ledger', async t => {
  const {options, body, review} = await reviewedLifecycle(t);
  const before = await readFile(options.database);
  const evidence = review(body);
  const shuffled = {...evidence, body: {...body, entries: [...body.entries].reverse()}};
  assert.deepEqual(providerCreditStatementPayload(shuffled.body), providerCreditStatementPayload(body));
  const report = await reconcileInactiveExecutionCredits({...options, providerEvidence: shuffled});
  assert.equal(report.status, 'MATCHED');
  assert.equal(report.settlementAuthorized, false);
  assert.deepEqual(report.expected, {balance: '1549945', held: '360000', spent: '75'});
  assert.deepEqual(report.provider, {
    status: 'MATCHED_REVIEWED_NORMALIZED_STATEMENT', statementSha256: body.statementSha256,
    scope: 'REVIEWED_NORMALIZED_CREDIT_AND_ENTITLEMENT_EVENTS', transactionPairing: 'REVIEWED_NOT_LEDGER_BOUND',
    matchedCredits: 3, missingLedgerCredits: 0, amountMismatches: 0, unlistedLedgerCredits: 0,
    matchedEntitlements: 3, missingLedgerEntitlements: 0, entitlementMismatches: 0,
    unlistedLedgerEntitlements: 0, reviewedRenewals: 2, matchedRenewals: 2
  });
  // The internal VM usage refund remains reconciled by the local job rows;
  // it must not be mistaken for an additional provider topup or cash refund.
  assert.doesNotMatch(JSON.stringify(report), /tenant-b|renew-credit-2|renewal-transaction|extra-topup|refund|initial-transaction/i);
  assert.deepEqual(await readFile(options.database), before);
});

test('v2 distinguishes missing, omitted and incorrect historical renewal halves including amount and entitlement values', async t => {
  const {options, body, review} = await reviewedLifecycle(t);
  const check = entries => reconcileInactiveExecutionCredits({...options, providerEvidence: review({...body, entries})});
  const [initial, renewal, finalPlan, topup] = body.entries;
  const missingHalf = await check([initial, {...renewal,
    entitlement: {...renewal.entitlement, eventId: 'nonexistent-entitlement'}}, finalPlan, topup]);
  assert.equal(missingHalf.status, 'MISMATCH');
  assert.equal(missingHalf.provider.missingLedgerEntitlements, 1);
  assert.equal(missingHalf.provider.unlistedLedgerEntitlements, 1);
  assert.equal(missingHalf.provider.matchedRenewals, 1);
  assert.deepEqual(missingHalf.issues, ['PROVIDER_STATEMENT_MISMATCH']);

  // A previously superseded generation must match too, not merely the
  // current account's generation and limits.
  for (const changes of [{generation: 11}, {expires: initial.entitlement.expires + 1},
    {spendLimit: 1000001}, {simultaneous: 2}]) {
    const drift = await check([{...initial, entitlement: {...initial.entitlement, ...changes}}, renewal, finalPlan, topup]);
    assert.equal(drift.status, 'MISMATCH');
    assert.equal(drift.provider.entitlementMismatches, 1);
    assert.equal(drift.provider.matchedRenewals, 1);
  }
  const omitted = await check([initial, finalPlan, topup]);
  assert.equal(omitted.provider.unlistedLedgerCredits, 1);
  assert.equal(omitted.provider.unlistedLedgerEntitlements, 1);
  const wrongCredit = await check([initial, {...renewal, credit: {...renewal.credit, units: 1}}, finalPlan, topup]);
  assert.equal(wrongCredit.provider.amountMismatches, 1);
  assert.equal(wrongCredit.provider.matchedRenewals, 1);
  const foreign = await check([initial, renewal, finalPlan, {...topup, credit: {...topup.credit, eventId: 'tenant-b-topup'}}]);
  assert.equal(foreign.provider.missingLedgerCredits, 1);
  assert.doesNotMatch(JSON.stringify(foreign), /tenant-b-topup|777777/);
});

test('v2 rejects ambiguous identities, malformed lifecycle terms, and tampered signatures', async t => {
  const {options, body, review, collector} = await reviewedLifecycle(t);
  const [initial, renewal, finalPlan, topup] = body.entries;
  for (const duplicate of [
    {...topup, transactionId: initial.transactionId},
    {...topup, credit: {...topup.credit, eventId: initial.credit.eventId}},
    {...topup, credit: {...topup.credit, eventId: renewal.entitlement.eventId}}
  ]) assert.throws(() => review({...body, entries: [initial, renewal, finalPlan, duplicate]}), /duplicate/);
  for (const malformed of [
    {...renewal, entitlement: undefined},
    {...renewal, credit: undefined},
    {...renewal, entitlement: {...renewal.entitlement, simultaneous: 101}},
    {...renewal, entitlement: {...renewal.entitlement, expires: -1}},
    {...renewal, entitlement: {...renewal.entitlement, generation: 0}},
    {...renewal, credit: {...renewal.credit, units: 0}},
    {...renewal, credit: {...renewal.credit, kind: 'REFUND'}},
    {...renewal, kind: 'REFUND'}
  ]) assert.throws(() => review({...body, entries: [initial, malformed, finalPlan, topup]}), /Invalid/);

  const evidence = review(body);
  await assert.rejects(reconcileInactiveExecutionCredits({...options, providerEvidence: {...evidence,
    body: {...body, entries: [initial, {...renewal, transactionId: 'different'}, finalPlan, topup]}}}), /signature/);
  await assert.rejects(reconcileInactiveExecutionCredits({...options,
    providerEvidence: {...evidence, reviewerKey: collector.publicKey}}), /distinct/);
  await assert.rejects(reconcileInactiveExecutionCredits({...options,
    providerEvidence: review({...body, snapshotSha256: 'e'.repeat(64)})}), /scope/);
});

test('protected operator CLI accepts v2 signed lifecycle evidence and fails closed on drift', async t => {
  const {options, body, review, collector, reviewer} = await reviewedLifecycle(t);
  const config = join(dirname(options.database), 'provider-lifecycle-review.json');
  const cli = fileURLToPath(new URL('../../scripts/testlab-credit-reconciliation.mjs', import.meta.url));
  const publicPem = key => key.export({type: 'spki', format: 'pem'});
  async function run(candidate) {
    const {collectorKey, reviewerKey, ...evidence} = review(candidate);
    await writeFile(config, JSON.stringify({...options, providerEvidence: {...evidence,
      collectorPublicKeyPem: publicPem(collector.publicKey), reviewerPublicKeyPem: publicPem(reviewer.publicKey)}}),
    {mode: 0o600});
    return spawnSync(process.execPath, [cli, config], {encoding: 'utf8', timeout: 5000});
  }
  const pass = await run(body);
  assert.equal(pass.status, 0, pass.stderr);
  assert.equal(JSON.parse(pass.stdout).provider.matchedEntitlements, 3);
  const fail = await run({...body, entries: body.entries.slice(1)});
  assert.equal(fail.status, 1);
  assert.equal(JSON.parse(fail.stdout).status, 'MISMATCH');
});

test('v2 detects historical entitlement tampering invisible to final counters and v1 credit-only review', async t => {
  const {options, body, review, collector, reviewer} = await reviewedLifecycle(t);
  const db = new DatabaseSync(options.database);
  try {
    const event = db.prepare('SELECT contents FROM api_credit_events WHERE id=?').get('renew-entitlement-2');
    const fields = JSON.parse(event.contents);
    db.prepare('UPDATE api_credit_events SET contents=? WHERE id=?')
      .run(JSON.stringify({...fields, spendLimit: fields.spendLimit + 1}), 'renew-entitlement-2');
  } finally { db.close(); }
  const countersOnly = await reconcileInactiveExecutionCredits(options);
  assert.equal(countersOnly.status, 'MATCHED');
  assert.notEqual(countersOnly.snapshotSha256, body.snapshotSha256);
  const v1 = {...body, schemaVersion: 1, snapshotSha256: countersOnly.snapshotSha256,
    entries: body.entries.filter(entry => entry.credit)
      .map(entry => ({...entry.credit, transactionId: entry.transactionId}))};
  const legacy = await reconcileInactiveExecutionCredits({...options, providerEvidence: review(v1)});
  assert.equal(legacy.status, 'MATCHED');
  const evidence = review({...body, snapshotSha256: countersOnly.snapshotSha256});
  // A reviewer must explicitly sign this exact restored snapshot.
  assert.equal(evidence.collectorKey, collector.publicKey);
  assert.equal(evidence.reviewerKey, reviewer.publicKey);
  const reviewed = await reconcileInactiveExecutionCredits({...options, providerEvidence: evidence});
  assert.equal(reviewed.status, 'MISMATCH');
  assert.equal(reviewed.provider.entitlementMismatches, 1);
  assert.equal(reviewed.provider.matchedCredits, 3);
  assert.equal(reviewed.provider.matchedRenewals, 1);
  assert.equal(reviewed.settlementAuthorized, false);
});

test('credit reconciliation detects active execution omitted from ledger even with adjusted balances',async t=>{
 const options=await snapshot(t),db=new DatabaseSync(options.database);
 try{
  db.exec("UPDATE api_credit_accounts SET held=held-(SELECT reserved FROM api_credit_jobs WHERE job_id='pending') WHERE tenant='tenant-a'");
  db.exec("DELETE FROM api_credit_jobs WHERE job_id='pending'");
 }finally{db.close();}
 const report=await reconcileInactiveExecutionCredits(options);
 assert.equal(report.status,'MISMATCH');assert.ok(report.issues.includes('ACTIVE_EXECUTION_CREDIT_BINDING_MISMATCH'));assert.equal(report.issues.includes('ACCOUNT_COUNTER_MISMATCH'),false);
 assert.equal(report.settlementAuthorized,false);assert.doesNotMatch(JSON.stringify(report),/pending|tenant-b/);
});
test('credit reconciliation detects active reservation and ownership drift without leaking other tenants',async t=>{
 const options=await snapshot(t),db=new DatabaseSync(options.database);
 try{
  db.exec("UPDATE api_run_reservations SET tenant='tenant-b' WHERE id=(SELECT reservation_id FROM api_execution_jobs WHERE job_id='pending')");
 }finally{db.close();}
 const report=await reconcileInactiveExecutionCredits(options);
 assert.equal(report.status,'MISMATCH');assert.ok(report.issues.includes('ACTIVE_EXECUTION_CREDIT_BINDING_MISMATCH'));
 assert.doesNotMatch(JSON.stringify(report),/tenant-b|pending/);
});

test('inactive reconciliation refuses to qualify a previously enforced credit store whose durable mode marker was removed',async t=>{
 const options=await snapshot(t),db=new DatabaseSync(options.database);
 try{db.exec('DELETE FROM api_credit_mode');}finally{db.close();}
 const report=await reconcileInactiveExecutionCredits(options);
 assert.equal(report.status,'MISMATCH');assert.ok(report.issues.includes('CREDIT_ENFORCEMENT_MODE_MISSING'));
 assert.equal(report.issues.includes('ACCOUNT_COUNTER_MISMATCH'),false);assert.equal(report.settlementAuthorized,false);
});

test('inactive reconciliation also refuses a stripped credit enforcement schema',async t=>{
 const options=await snapshot(t),db=new DatabaseSync(options.database);
 try{db.exec('DROP TABLE api_credit_mode');}finally{db.close();}
 const report=await reconcileInactiveExecutionCredits(options);
 assert.equal(report.status,'MISMATCH');assert.ok(report.issues.includes('CREDIT_ENFORCEMENT_MODE_MISSING'));assert.equal(report.settlementAuthorized,false);
});
