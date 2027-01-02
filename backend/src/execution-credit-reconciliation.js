import {maximumGuestMilliseconds, validCreditQuantity as quantity} from './execution-credits.js';
import {readPreparedExecution} from './api-resources.js';
import {readInactiveDatabase} from './interrupted-recovery.js';
import {compareReviewedProviderCredits} from './provider-credit-statement.js';
import {inspectSandboxLifecyclePairing} from './sandbox-provider-lifecycle.js';
import {creditLedgerLogicalProjection,signObservedCreditCheckpoint,verifyCurrentCreditAuthority} from './execution-credit-checkpoint.js';

const tenantPattern = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const jobStates = new Map([
  ['HELD', 'PENDING'], ['RECONCILIATION', 'NEEDS_RECONCILIATION'],
  ['RELEASED', 'BLOCKED'], ['SETTLED', 'COMPLETE']
]);
const maximumLedgerRows = 20000;
const strings = counters => Object.fromEntries(Object.entries(counters).map(([key, value]) => [key, String(value)]));

function integers(database, sql) {
  const query = database.prepare(sql);
  query.setReadBigInts(true);
  return query;
}

// Inactive imports can lose their original UNIQUE/PRIMARY KEY constraints.
// Counter sums alone therefore cannot establish that one reservation, event,
// credit request or account represents one genuine ledger identity.
function ambiguousLedgerIdentity(database,tenantId){
  const relevant=`
    WITH relevant_jobs AS (
      SELECT job_id FROM api_credit_jobs WHERE tenant=?1
      UNION SELECT id FROM api_ownership WHERE kind='execution' AND tenant=?1
      UNION SELECT j.job_id FROM api_execution_jobs j JOIN api_run_reservations r ON r.id=j.reservation_id WHERE r.tenant=?1
    ), relevant_reservations AS (
      SELECT reservation_id FROM api_execution_jobs WHERE job_id IN (SELECT job_id FROM relevant_jobs)
    )
  `;
  const checks=[
    "SELECT 1 FROM api_credit_events WHERE id IN (SELECT id FROM api_credit_events WHERE tenant=?1) GROUP BY id HAVING COUNT(*)>1 LIMIT 1",
    "SELECT 1 FROM api_credit_events WHERE tenant=?1 AND (typeof(id)<>'text' OR length(id)<1 OR length(id)>128) LIMIT 1",
    "SELECT 1 FROM api_credit_jobs WHERE tenant=?1 GROUP BY request_id HAVING COUNT(*)>1 LIMIT 1",
    "SELECT 1 FROM api_credit_jobs WHERE tenant=?1 AND (typeof(job_id)<>'text' OR length(job_id)<1 OR length(job_id)>128 OR typeof(request_id)<>'text' OR length(request_id)<1 OR length(request_id)>128) LIMIT 1",
    relevant+"SELECT 1 FROM api_credit_jobs WHERE job_id IN (SELECT job_id FROM relevant_jobs) GROUP BY job_id HAVING COUNT(*)>1 LIMIT 1",
    relevant+"SELECT 1 FROM api_execution_jobs WHERE job_id IN (SELECT job_id FROM relevant_jobs) GROUP BY job_id HAVING COUNT(*)>1 LIMIT 1",
    relevant+"SELECT 1 FROM api_execution_jobs WHERE reservation_id IN (SELECT reservation_id FROM relevant_reservations) GROUP BY reservation_id HAVING COUNT(*)>1 LIMIT 1",
    relevant+"SELECT 1 FROM api_run_reservations WHERE id IN (SELECT reservation_id FROM relevant_reservations) GROUP BY id HAVING COUNT(*)>1 LIMIT 1",
    relevant+"SELECT 1 FROM api_ownership WHERE kind='execution' AND id IN (SELECT job_id FROM relevant_jobs) GROUP BY id HAVING COUNT(*)>1 LIMIT 1"
  ];
  for(const sql of checks)if(database.prepare(sql).get({'?1':tenantId}))return true;
  for(const table of ['api_execution_outbox','api_credit_profile_bindings','api_execution_authority','api_execution_session']){
    if(database.prepare("SELECT 1 FROM pragma_table_list WHERE schema='main' AND type='table' AND name=?").get(table)&&
       database.prepare(relevant+"SELECT 1 FROM "+table+" WHERE job_id IN (SELECT job_id FROM relevant_jobs) GROUP BY job_id HAVING COUNT(*)>1 LIMIT 1").get({'?1':tenantId}))return true;
  }
  // Missing irreversible mode marker remains separately diagnosed below.
  return Boolean(database.prepare("SELECT 1 FROM pragma_table_list WHERE schema='main' AND type='table' AND name='api_credit_mode'").get()&&database.prepare('SELECT COUNT(*) AS count FROM api_credit_mode').get().count>1);
}

function inspect(database, tenantId, snapshotSha256) {
  const report = {schemaVersion: 1, tenantId, snapshotSha256,
    scope: 'INACTIVE_EXECUTION_CREDIT_COUNTERS', unit: 'VM_MILLISECOND', settlementAuthorized: false};
  const accounts = integers(database, `
    SELECT balance,held,spent,generation,expires,spend_limit,simultaneous FROM api_credit_accounts WHERE tenant=? LIMIT 2
  `).all(tenantId);
  if (!accounts.length) return {...report, status: 'ACCOUNT_UNAVAILABLE'};
  if(accounts.length!==1||ambiguousLedgerIdentity(database,tenantId))return {...report,status:'MISMATCH',issues:['AMBIGUOUS_CREDIT_LEDGER_IDENTITY']};
  const [account]=accounts;
  const events = database.prepare(`
    SELECT id,contents FROM api_credit_events WHERE tenant=? ORDER BY rowid LIMIT ?
  `).all(tenantId, maximumLedgerRows + 1);
  const jobs = integers(database, `
    SELECT c.job_id AS id,c.reserved,c.consumed,c.refunded,c.state,j.state AS executionState,o.tenant AS owner
    FROM api_credit_jobs c
    LEFT JOIN api_execution_jobs j ON j.job_id=c.job_id
    LEFT JOIN api_ownership o ON o.kind='execution' AND o.id=c.job_id
    WHERE c.tenant=? ORDER BY c.rowid LIMIT ?
  `).all(tenantId, maximumLedgerRows + 1);
  if (events.length > maximumLedgerRows || jobs.length > maximumLedgerRows) {
    return {...report, status: 'BUDGET_EXCEEDED'};
  }

  const issues = new Set();
  // An existing credit account can exist only after enforcement was pinned
  // through the admitted API. Removing that irreversible mode marker is
  // material restoration drift even when every numeric counter agrees.
  try{
    if(database.prepare('SELECT id FROM api_credit_mode WHERE id=1').get()?.id!==1)issues.add('CREDIT_ENFORCEMENT_MODE_MISSING');
  }catch{issues.add('CREDIT_ENFORCEMENT_MODE_MISSING');}
  // Reconstruct both directions of the active admission relationship. A
  // missing credit row otherwise disappears from the counter sum; changing
  // the held counter to match would incorrectly qualify the snapshot.
  // Completed historical jobs may predate credit enforcement, so only
  // active states require a concurrent credit/owner/reservation binding.
  const active = database.prepare(`
    WITH candidates AS (
      SELECT id AS job_id FROM api_ownership WHERE kind='execution' AND tenant=?
      UNION
      SELECT j.job_id FROM api_run_reservations r JOIN api_execution_jobs j ON j.reservation_id=r.id WHERE r.tenant=?
      UNION
      SELECT job_id FROM api_credit_jobs WHERE tenant=?
    )
    SELECT j.state AS executionState,c.state AS creditState,c.tenant AS creditTenant,
           o.tenant AS owner,r.tenant AS reservationTenant,r.state AS reservationState
      FROM candidates q JOIN api_execution_jobs j ON j.job_id=q.job_id
      LEFT JOIN api_credit_jobs c ON c.job_id=j.job_id
      LEFT JOIN api_ownership o ON o.kind='execution' AND o.id=j.job_id
      LEFT JOIN api_run_reservations r ON r.id=j.reservation_id
      WHERE j.state IN ('PREPARED','PENDING','NEEDS_RECONCILIATION')
      LIMIT ?
  `).all(tenantId,tenantId,tenantId,maximumLedgerRows+1);
  if(active.length>maximumLedgerRows)return {...report,status:'BUDGET_EXCEEDED'};
  if(active.some(row=>row.creditTenant!==tenantId||row.owner!==tenantId||row.reservationTenant!==tenantId||
      row.reservationState!=='RESERVED'||row.creditState!==(row.executionState==='NEEDS_RECONCILIATION'?'RECONCILIATION':'HELD')))
    issues.add('ACTIVE_EXECUTION_CREDIT_BINDING_MISMATCH');
  const expected = {balance: 0n, held: 0n, spent: 0n};
  const byJob = new Map(jobs.map(job => [job.id, job]));
  const refunds = new Map();
  const credits = new Map();
  const entitlements = new Map();
  let entitlement;
  for (const {id, contents} of events) {
    let event;
    try { event = JSON.parse(contents); } catch { /* record malformed event below */ }
    if (event?.kind === 'CREDIT' && quantity(event.units)) {
      expected.balance += BigInt(event.units);
      credits.set(id, event.units);
    } else if (event?.kind === 'REFUND' && quantity(event.units) && byJob.has(event.jobId)) {
      const sum = (refunds.get(event.jobId) ?? 0n) + BigInt(event.units);
      refunds.set(event.jobId, sum);
      expected.balance += BigInt(event.units);
    } else if (event?.kind === 'ENTITLEMENT' && quantity(event.generation) &&
               (entitlement === undefined || event.generation > entitlement.generation) &&
               Number.isSafeInteger(event.expires) && event.expires >= 0 &&
               quantity(event.spendLimit) && quantity(event.simultaneous) && event.simultaneous <= 100) {
      entitlement = event;
      entitlements.set(id, {generation: event.generation, expires: event.expires,
        spendLimit: event.spendLimit, simultaneous: event.simultaneous});
    } else {
      issues.add('INVALID_LEDGER_EVENT');
    }
  }

  if (!entitlement || account.generation !== BigInt(entitlement.generation) ||
      account.expires !== BigInt(entitlement.expires) || account.spend_limit !== BigInt(entitlement.spendLimit) ||
      account.simultaneous !== BigInt(entitlement.simultaneous)) {
    issues.add('ENTITLEMENT_MISMATCH');
  }

  // Older snapshots have no outbox. A prepared hold needs all original
  // ownership, reservation, request, authority and profile bindings.
  const outbox = database.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='api_execution_outbox'").get()
    ? database.prepare('SELECT 1 FROM api_execution_outbox WHERE job_id=?') : null;
  let preparedHolds = 0;
  let unresolvedHolds = 0;
  for (const job of jobs) {
    const refunded = refunds.get(job.id) ?? 0n;
    let matches = jobStates.has(job.state) && jobStates.get(job.state) === job.executionState;
    if (outbox?.get(job.id)) {
      matches = false;
      if (job.state === 'HELD' && job.executionState === 'PREPARED') {
        try {
          matches = readPreparedExecution(database, job.id).tenant === tenantId;
          if (matches) preparedHolds++;
        } catch { /* inconsistent outbox below */ }
      }
    }
    if (job.owner !== tenantId || !matches) {
      issues.add('JOB_STATE_OR_OWNERSHIP_MISMATCH');
    }
    if (job.reserved !== BigInt(maximumGuestMilliseconds) || typeof job.consumed !== 'bigint' ||
        (job.state === 'SETTLED' ? job.consumed < 1n || job.consumed > job.reserved : job.consumed !== 0n)) {
      issues.add('INVALID_RESERVATION_OR_USAGE');
    }
    if (job.refunded !== refunded || refunded > job.consumed || (refunded > 0n && job.state !== 'SETTLED')) {
      issues.add('JOB_REFUND_MISMATCH');
    }
    if (job.state === 'HELD' || job.state === 'RECONCILIATION') {
      if (typeof job.reserved === 'bigint') expected.held += job.reserved;
      if (job.state === 'RECONCILIATION') unresolvedHolds++;
    }
    if (job.state === 'SETTLED' && typeof job.consumed === 'bigint') {
      expected.spent += job.consumed;
      expected.balance -= job.consumed;
    }
  }
  if (expected.balance < expected.held || expected.held < 0n || expected.spent < 0n ||
      Object.keys(expected).some(key => account[key] !== expected[key])) {
    issues.add('ACCOUNT_COUNTER_MISMATCH');
  }
  return {...report, status: issues.size ? 'MISMATCH' : 'MATCHED', unresolvedHolds, preparedHolds, credits, entitlements,
    expected: strings(expected), observed: strings({balance: account.balance, held: account.held, spent: account.spent}),
    issues: [...issues].sort()};
}

// The independent collector and reviewer each read a protected inactive
// snapshot. Signatures are not created for locally inconsistent credit ledgers.
export async function attestInactiveCreditCheckpoint({database,workspaceRoot,tenantId,generation,role,privateKey,collectorPublicKey,reviewerPublicKey}={}){
  if(typeof tenantId!=='string'||!tenantPattern.test(tenantId))throw Error('Valid tenant required');
  return readInactiveDatabase(database,workspaceRoot,(snapshot,sha256)=>{
    if(inspect(snapshot,tenantId,sha256).status!=='MATCHED')throw Error('Credit checkpoint ledger inconsistent');
    const logical=creditLedgerLogicalProjection(snapshot,tenantId);
    return signObservedCreditCheckpoint({logical,generation,role,privateKey,collectorPublicKey,reviewerPublicKey});
  },{temporarySnapshot:true});
}

export async function reconcileInactiveExecutionCredits({database, workspaceRoot, tenantId, providerEvidence, sandboxCheckpoint, currentCreditEvidence} = {}) {
  if (typeof tenantId !== 'string' || !tenantPattern.test(tenantId)) throw Error('Valid tenant required');
  const {credits, entitlements, sandboxPairing, ...report} = await readInactiveDatabase(database, workspaceRoot,
    (snapshot, sha256) => {
      const observed=inspect(snapshot,tenantId,sha256),sandboxPairing=inspectSandboxLifecyclePairing(snapshot,{tenantId,providerEvidence,sandboxCheckpoint});
      if(currentCreditEvidence===undefined)return {...observed,sandboxPairing};
      try{
        if(observed.status!=='MATCHED')throw Error('Credit ledger inconsistent');
        const currentCreditCheckpoint=verifyCurrentCreditAuthority(currentCreditEvidence,creditLedgerLogicalProjection(snapshot,tenantId));
        return {...observed,sandboxPairing,currentCreditCheckpoint};
      }catch{
        const {credits,entitlements,...rest}=observed;
        return {...rest,status:'MISMATCH',issues:[...new Set([...(rest.issues??[]),'CURRENT_CREDIT_CHECKPOINT_MISMATCH'])].sort(),sandboxPairing,currentCreditCheckpoint:{status:'CURRENT_CREDIT_CHECKPOINT_NOT_CONFIRMED',settlementAuthorized:false,activationAuthorized:false,deploymentAuthorized:false}};
      }
    }, {temporarySnapshot: true});
  if (providerEvidence === undefined || !credits) {
    if(sandboxPairing!==undefined){
      report.sandboxTransactionEvidence=sandboxPairing;
      if(sandboxPairing.status==='SANDBOX_TRANSACTION_PAIRING_MISMATCH'){
        report.issues=[...(report.issues??[]),'SANDBOX_TRANSACTION_PAIRING_MISMATCH'];report.status='MISMATCH';
      }
    }
    return report;
  }
  const provider = compareReviewedProviderCredits(providerEvidence, {
    tenantId, snapshotSha256: report.snapshotSha256, credits, entitlements
  });
  if (provider.status !== 'MATCHED_REVIEWED_NORMALIZED_STATEMENT') {
    report.issues.push('PROVIDER_STATEMENT_MISMATCH');
    report.status = 'MISMATCH';
  }
  if(sandboxPairing!==undefined){
    provider.sandboxTransactionEvidence=sandboxPairing;
    if(sandboxPairing.status!=='MATCHED_ATOMIC_SANDBOX_TRANSACTION_JOURNAL'){
      report.issues.push('SANDBOX_TRANSACTION_PAIRING_MISMATCH');report.status='MISMATCH';
    }else if(provider.status==='MATCHED_REVIEWED_NORMALIZED_STATEMENT'){
      provider.transactionPairing='MATCHED_ATOMIC_SANDBOX_JOURNAL';
    }
  }
  return {...report, provider};
}
