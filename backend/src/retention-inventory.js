import {stagedSubmissionRows,observeStagedSubmissionCustody} from './staged-submission-retention.js';
import {createHash,createPublicKey} from 'node:crypto';
import {providerCreditStatementPayload} from './provider-credit-statement.js';
import {sandboxCurrentCheckpointPayload} from './sandbox-provider-lifecycle.js';
import {reconcileInactiveExecutionCredits} from './execution-credit-reconciliation.js';
import {readInactiveDatabase} from './interrupted-recovery.js';
import {verifyBackupStoreDigests} from './protected-backup.js';
import {inspectSubmissionReservationAccounting} from './submission-admission.js';
import {inspectHcieReservationAccounting} from './hcie-run-admission.js';
import {observeProtectedRestorationSet} from './protected-restoration-set.js';
import {reservationLogicalCheckpoint,verifyCurrentReservationAuthority} from './reservation-current-checkpoint.js';
import {requireProtectedDatabase} from './protected-config.js';
import {cancellationReviewed,readMobileCancellationReview} from './mobile-cancellation-review.js';

const tenantPattern = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$/;
const subjectPattern = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i;
const storeNames = ['api', 'submissions', 'hcie'];
async function readStore(path, workspaceRoot, query) {
  await requireProtectedDatabase(path, workspaceRoot);
  return readInactiveDatabase(path, workspaceRoot,
    (database, storeSha256) => ({status: 'INVENTORIED', storeSha256, ...query(database)}),
    {temporarySnapshot: true});
}

function hasTable(database, name) {
  return Boolean(database.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?").get(name));
}

// Restore files can lack original UNIQUE constraints or lose one side of
// an admission. Enumerate the tenant's known job identities independently
// from ownership, reservation and credit links before counting subjects.
function executionCustody(database,tenantId,subjectId){
 const available=['api_execution_authority','api_execution_jobs','api_run_reservations'].every(name=>hasTable(database,name));
 if(!available)return {subjectExecutions:null,unattributedExecutions:null,executionCustodyIntegrity:{status:'NOT_AVAILABLE'}};
 const credit=hasTable(database,'api_credit_jobs');
 const identities=`
  WITH jobs AS (
   SELECT id FROM api_ownership WHERE kind='execution' AND tenant=?1
   UNION SELECT j.job_id FROM api_execution_jobs j
    JOIN api_run_reservations r ON r.id=j.reservation_id WHERE r.tenant=?1
   ${credit?'UNION SELECT job_id FROM api_credit_jobs WHERE tenant=?1':''}
  )
 `;
 const candidates=database.prepare(identities+'SELECT id FROM jobs ORDER BY id COLLATE BINARY LIMIT 20001').all({'?1':tenantId});
 if(candidates.length>20000)return {subjectExecutions:null,unattributedExecutions:null,executionCustodyIntegrity:{status:'BUDGET_EXCEEDED'}};
 const owner=database.prepare("SELECT tenant FROM api_ownership WHERE kind='execution' AND id=? LIMIT 2");
 const job=database.prepare('SELECT reservation_id,state FROM api_execution_jobs WHERE job_id=? LIMIT 2');
 const grant=database.prepare('SELECT user_id,aal2 FROM api_execution_authority WHERE job_id=? LIMIT 2');
 const reservation=database.prepare('SELECT tenant FROM api_run_reservations WHERE id=? LIMIT 2');
 const consumers=database.prepare('SELECT job_id FROM api_execution_jobs WHERE reservation_id=? LIMIT 2');
 const financial=credit?database.prepare('SELECT tenant FROM api_credit_jobs WHERE job_id=? LIMIT 2'):null;
 // If a restored job or grant has no remaining tenant anchor anywhere,
 // no tenant-specific empty result can establish complete custody. Report
 // only the existence of an unscopable identity, never its ID or count.
 const unscopable=Boolean(database.prepare(`
  WITH anchored AS (
   SELECT id FROM api_ownership WHERE kind='execution' AND typeof(tenant)='text' AND length(tenant)>0
   UNION SELECT j.job_id FROM api_execution_jobs j JOIN api_run_reservations r ON r.id=j.reservation_id WHERE typeof(r.tenant)='text' AND length(r.tenant)>0
   ${credit?"UNION SELECT job_id FROM api_credit_jobs WHERE typeof(tenant)='text' AND length(tenant)>0":''}
  ), observed AS (SELECT job_id FROM api_execution_jobs UNION SELECT job_id FROM api_execution_authority)
  SELECT 1 FROM observed q WHERE NOT EXISTS(SELECT 1 FROM anchored a WHERE a.id=q.job_id) LIMIT 1
 `).get());
 const states=new Map(),knownStates=new Set(['PREPARED','PENDING','BLOCKED','COMPLETE','NEEDS_RECONCILIATION']);
 let unattributed=0;
 for(const {id} of candidates){
  if(typeof id!=='string'||id.length<1||id.length>128){unattributed++;continue;}
  const o=owner.all(id),j=job.all(id),a=grant.all(id),c=financial?.all(id)??[];
  if(o.length!==1||o[0].tenant!==tenantId||j.length!==1||typeof j[0].reservation_id!=='string'||j[0].reservation_id.length<1||j[0].reservation_id.length>128||
     a.length!==1||typeof a[0].user_id!=='string'||!a[0].user_id||a[0].user_id.length>128||![0,1].includes(a[0].aal2)||
     c.length>1||c.some(row=>row.tenant!==tenantId)){
   unattributed++;continue;
  }
  const r=reservation.all(j[0].reservation_id),links=consumers.all(j[0].reservation_id);
  if(r.length!==1||r[0].tenant!==tenantId||links.length!==1||links[0].job_id!==id||!knownStates.has(j[0].state)){
   unattributed++;continue;
  }
  if(a[0].user_id===subjectId)states.set(j[0].state,(states.get(j[0].state)??0)+1);
 }
 return {subjectExecutions:unattributed||unscopable?null:[...states].sort(([a],[b])=>a.localeCompare(b)).map(([state,count])=>({state,count})),
  unattributedExecutions:unattributed,
  executionCustodyIntegrity:{status:unattributed||unscopable?'INCOMPLETE':'MATCHED',knownTenantJobIdentities:candidates.length,unattributedIdentities:unattributed,unscopableRestoreIdentity:unscopable}};
}

function apiInventory(database, tenantId, subjectId) {
  const custody=executionCustody(database,tenantId,subjectId);
  const tenantAssets = database.prepare(`
    SELECT CASE WHEN kind IN ('run','mobile','execution') THEN kind ELSE 'unknown' END AS kind,
      COUNT(*) AS count FROM api_ownership WHERE tenant=? GROUP BY 1 ORDER BY 1
  `).all(tenantId).map(row => ({...row}));
  const creditEvents = hasTable(database, 'api_credit_events') ?
    database.prepare('SELECT COUNT(*) AS count FROM api_credit_events WHERE tenant=?').get(tenantId).count:null;
  const creditLedgerAvailable = ['api_credit_accounts','api_credit_events','api_credit_jobs','api_execution_jobs']
    .every(name => hasTable(database, name));
  return {...custody, tenantAssets, creditEvents, creditLedgerAvailable,
    sharedAssetsDisposition: 'RETAIN_TENANT_CUSTODY', financialDisposition: 'RETAIN_FINANCIAL_RECORDS'};
}

const mobileUuid = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const sha256 = /^[0-9a-f]{64}$/;
const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const matches = (pattern, value) => typeof value === 'string' && pattern.test(value);
const mobileStates = ['QUEUED', 'RUNNING', 'CANCEL_REQUESTED', 'BLOCKED', 'CANCELLED', cancellationReviewed.status, 'REVIEWED'];
function requireMobile(condition) {
  if (!condition) throw Error('Evidence for managed mobile custody is incomplete or inconsistent');
}

// Compare every job and tenant in both restorations in binary job order.
// No per-job or foreign tenant identifier enters the published inventory.
function ownershipDigest(rows, inspect) {
  const index = createHash('sha256');
  let previous = '', count = 0;
  for (const row of rows) {
    requireMobile(matches(mobileUuid, row.jobId) && row.jobId > previous && matches(tenantPattern, row.tenantId));
    index.update(JSON.stringify([row.jobId, row.tenantId]) + '\n');
    previous = row.jobId;
    count++;
    inspect?.(row);
  }
  return {count, digest: index.digest('hex')};
}

// Reproduce the v1 immutable admission binding written by MobileJobs without
// opening a coordinator, which would mutate in-flight work during recovery.
function checkMobileJob(row) {
  const {jobId, tenantId, userId, project, aal2, session, expires, requestId,
    profile, platform, definition, created, binding, state, host, token,
    device, fence, deadline, result, hasReceipt, linkedReceipt} = row;
  requireMobile(matches(subjectPattern, userId) && matches(tenantPattern, project) &&
    matches(tenantPattern, profile) && ['android', 'ios'].includes(platform) &&
    aal2 === 1 && matches(sha256, session) && matches(sha256, definition) &&
    matches(/^[a-f0-9]{32}$/, requestId) && Number.isSafeInteger(created) && created >= 0 &&
    created <= Date.now() && Number.isSafeInteger(expires) && expires > created &&
    binding === digest(['testlab-managed-mobile-v1', jobId, tenantId, userId, project, aal2, session,
      expires, requestId, profile, platform, definition, created]) && mobileStates.includes(state));

  const dispatched = host !== null;
  if (dispatched) {
    requireMobile(matches(tenantPattern, host) && Number.isSafeInteger(deadline) && deadline > created &&
      !['QUEUED', 'CANCELLED'].includes(state));
  } else {
    requireMobile(['QUEUED', 'CANCELLED', 'BLOCKED'].includes(state) && deadline === null && device === null);
  }
  requireMobile(device === null ? fence === null && !hasReceipt :
    matches(tenantPattern, device) && Number.isSafeInteger(fence) && fence > 0);
  requireMobile(!hasReceipt || linkedReceipt === 1);
  requireMobile(state === 'RUNNING' ? matches(mobileUuid, token) : token === null);
  if (state === 'QUEUED' || state === 'RUNNING') {
    requireMobile(result === null);
    return Math.min(expires, deadline ?? expires);
  }
  requireMobile(typeof result === 'string' && result.length <= 1024);
  const summary = JSON.parse(result);
  requireMobile(summary?.status === state && summary.productionReady === false &&
    summary.deploymentAuthorized === false && Object.keys(summary).length === 4);
  if (state === 'REVIEWED') requireMobile(hasReceipt && summary.reason === null);
  else if (state === 'CANCELLED') requireMobile(summary.reason === 'Cancelled before dispatch');
  else if (state === cancellationReviewed.status) requireMobile(summary.reason === cancellationReviewed.reason);
  else requireMobile(typeof summary.reason === 'string' && summary.reason.length > 0);
  return Infinity;
}

function mobileInventory(db, ownership, tenantId, subjectId) {
  for (const table of ['mobile_jobs', 'mobile_dispatch', 'mobile_managed_jobs', 'mobile_queue_mode', 'mobile_requests']) {
    requireMobile(hasTable(db, table));
  }
  const modes = db.prepare('SELECT id, mode FROM mobile_queue_mode LIMIT 2').all();
  requireMobile(modes.length === 1 && modes[0].id === 1 && modes[0].mode === 'MANAGED' &&
    !db.prepare('SELECT 1 FROM mobile_requests LIMIT 1').get());
  for (const table of ['mobile_jobs', 'mobile_dispatch', 'mobile_managed_jobs']) {
    requireMobile(db.prepare('SELECT COUNT(*) AS n FROM ' + table).get().n === ownership.count);
  }
  // Legacy snapshots need no new table unless they contain a confirmed
  // cancellation. A confirmed record is retained as tenant custody and
  // must have an exact corresponding queue review; no deletion authority.
  const confirmed=db.prepare('SELECT COUNT(*) AS n FROM mobile_jobs WHERE state=?').get(cancellationReviewed.status).n;
  requireMobile(hasTable(db,'mobile_cancellation_reviews')?
    db.prepare('SELECT COUNT(*) AS n FROM mobile_cancellation_reviews').get().n===confirmed:confirmed===0);
  requireMobile(!db.prepare(`SELECT 1 FROM mobile_managed_jobs
    GROUP BY tenant,user_id,request_id HAVING COUNT(*) > 1 LIMIT 1`).get());
  const rows = db.prepare(`SELECT j.id AS jobId, j.profile, j.platform, j.created, j.state, j.host, j.token,
    substr(j.result,1,1025) AS result, d.definition, d.deadline, d.device, d.fence,
    d.receipt IS NOT NULL AS hasReceipt,
    json_extract(d.receipt,'$.manifest.reviewChallengeId') = j.id AND
    json_extract(d.receipt,'$.manifest.deviceId') = CASE j.platform WHEN 'ios' THEN 'ios:'||d.device ELSE d.device END AND
    json_extract(d.receipt,'$.manifest.runId') = json_extract(d.receipt,'$.attestation.body.runId') AND
    json_extract(d.receipt,'$.review.body.decision') = 'EVIDENCE_ACCEPTED' AS linkedReceipt,
    m.tenant AS tenantId, m.user_id AS userId, m.project, m.aal2, m.session, m.expires,
    m.request_id AS requestId, m.binding
    FROM mobile_jobs j JOIN mobile_dispatch d ON d.job=j.id JOIN mobile_managed_jobs m ON m.job=j.id
    ORDER BY j.id COLLATE BINARY`).iterate();
  const totals = new Map();
  let validUntil = Infinity, subjectCustodyHolds = 0;
  const observed = ownershipDigest(rows, row => {
    validUntil = Math.min(validUntil, checkMobileJob(row));
    if(row.state===cancellationReviewed.status)requireMobile(readMobileCancellationReview(db,row.jobId)!==null);
    if (row.tenantId === tenantId && row.userId === subjectId) {
      totals.set(row.state, (totals.get(row.state) ?? 0) + 1);
      // An offline queue row cannot prove rack cleanup or signed review.
      if (row.state !== 'CANCELLED') subjectCustodyHolds++;
    }
  });
  requireMobile(observed.count === ownership.count && observed.digest === ownership.digest);
  const subjectJobs = mobileStates.filter(state => totals.has(state)).map(state => ({state, count: totals.get(state)}));
  return {validUntil, summary: {mode: 'MANAGED', subjectJobs, subjectCustodyHolds,
    receiptVerification: 'NOT_PERFORMED', disposition: 'RETAIN_TENANT_CUSTODY'}};
}

// The API and queue are separate databases. Check both across the whole
// collection window as well as the per-store checks in readInactiveDatabase.

function submissionInventory(database, tenantId) {
  const states = database.prepare(`
    SELECT CASE WHEN state IN ('RESERVED','STAGED','UNCERTAIN') THEN state ELSE 'UNKNOWN' END AS state,
      COUNT(*) AS count, COALESCE(SUM(bytes),0) AS bytes
    FROM submissions WHERE tenant=? GROUP BY 1 ORDER BY 1
  `).all(tenantId).map(row => ({...row}));
  return {states, reservationReconciliation:inspectSubmissionReservationAccounting(database), disposition: 'RETAIN_TENANT_CUSTODY'};
}

function hcieInventory(database, tenantId) {
  const row = hasTable(database, 'hcie_run_storage') ? database.prepare(`
    SELECT COUNT(*) AS count, COUNT(*)-COUNT(s.bytes) AS unaccountedRuns,
      CASE WHEN COUNT(*)=COUNT(s.bytes) THEN COALESCE(SUM(s.bytes),0) END AS accountedStorageBytes
    FROM hcie_runs r LEFT JOIN hcie_run_storage s ON r.run_id=s.run_id WHERE r.tenant=?
  `).get(tenantId) : database.prepare(
    'SELECT COUNT(*) AS count, COUNT(*) AS unaccountedRuns, NULL AS accountedStorageBytes FROM hcie_runs WHERE tenant=?'
  ).get(tenantId);
  return {...row, reservationReconciliation:inspectHcieReservationAccounting(database), disposition: 'RETAIN_TENANT_CUSTODY'};
}

export async function inventoryAccountRetention({tenantId, subjectId, workspaceRoot, stores, backupBinding, reservationAuthority, currentCreditEvidence, sandboxReview, submissionCustodyRoot} = {}) {
  if (typeof tenantId !== 'string' || !tenantPattern.test(tenantId) ||
      typeof subjectId !== 'string' || !subjectPattern.test(subjectId) ||
      !stores || typeof stores !== 'object' || Array.isArray(stores) ||
      Object.keys(stores).some(name => !storeNames.includes(name) && name !== 'mobile') || typeof stores.api !== 'string') {
    throw Error('Authorized subject and restored API state are required');
  }
  const sources = {...stores};
  let ownership, validUntil, stagedRows;
  if(submissionCustodyRoot!==undefined&&typeof sources.submissions!=='string')throw Error('Submission custody requires the restored admission store');
  const mobile = Object.hasOwn(sources, 'mobile');
  if (mobile) {
    requireMobile(typeof sources.mobile === 'string' &&
      !storeNames.some(name => sources.mobile === sources[name]));

  }
  const before=await observeProtectedRestorationSet(sources,workspaceRoot);
  const logicalReservations={};
  const queries = {
    api: database => {
      ownership = ownershipDigest(database.prepare(
        "SELECT id AS jobId, tenant AS tenantId FROM api_ownership WHERE kind='mobile' ORDER BY id COLLATE BINARY"
      ).iterate());
      if (ownership.count && !mobile) throw Error('Evidence requires the restored managed mobile queue');
      return apiInventory(database, tenantId, subjectId);
    },
    submissions: database => {if(submissionCustodyRoot!==undefined)stagedRows=stagedSubmissionRows(database,tenantId);if(reservationAuthority!==undefined)logicalReservations.submissions=reservationLogicalCheckpoint(database,'submissions');return submissionInventory(database, tenantId);},
    hcie: database => {if(reservationAuthority!==undefined)logicalReservations.hcie=reservationLogicalCheckpoint(database,'hcie');return hcieInventory(database, tenantId);}
  };
  const results = {};
  for (const name of storeNames) {
    results[name] = sources[name] === undefined ? {status: 'NOT_INCLUDED'} :
      await readStore(sources[name], workspaceRoot, queries[name]);
  }
  if (mobile) {
    results.mobile = await readStore(sources.mobile, workspaceRoot, database => {
      const observed = mobileInventory(database, ownership, tenantId, subjectId);
      validUntil = observed.validUntil;
      return observed.summary;
    });
  }
  const api = results.api;
  let providerEvidence,sandboxCheckpoint;
  if(sandboxReview!==undefined){
    if(!sandboxReview||Object.keys(sandboxReview).sort().join(',')!=='providerEvidence,sandboxCheckpoint'||
      !sandboxReview.providerEvidence||Object.keys(sandboxReview.providerEvidence).sort().join(',')!=='body,collectorPublicKeyPem,collectorSignature,expectedProvider,reviewerPublicKeyPem,reviewerSignature')throw Error('Current sandbox retention review required');
    const {collectorPublicKeyPem,reviewerPublicKeyPem,...evidence}=sandboxReview.providerEvidence;
    if(![collectorPublicKeyPem,reviewerPublicKeyPem].every(key=>typeof key==='string'&&key.length<=4096&&key.startsWith('-----BEGIN PUBLIC KEY-----'))||
      !sandboxReview.sandboxCheckpoint)throw Error('Current sandbox retention review required');
    providerEvidence={...evidence,collectorKey:createPublicKey(collectorPublicKeyPem),reviewerKey:createPublicKey(reviewerPublicKeyPem)};
    sandboxCheckpoint=sandboxReview.sandboxCheckpoint;
  }
  if (api.creditLedgerAvailable) {
    // Reuse the existing accounting checks without exposing the ledger or
    // attaching a financial result taken from a different restoration.
    let credit;
    try{credit=await reconcileInactiveExecutionCredits({database: sources.api, workspaceRoot, tenantId,currentCreditEvidence,providerEvidence,sandboxCheckpoint});}
    catch(error){if(sandboxReview!==undefined)throw Error('Current sandbox retention checkpoint not confirmed');throw error;}
    if (credit.snapshotSha256 !== api.storeSha256) throw Error('Retention snapshot changed during credit reconciliation');
    if(currentCreditEvidence!==undefined&&(credit.status!=='MATCHED'||credit.currentCreditCheckpoint?.status!=='EXTERNAL_CURRENT_CREDIT_CHECKPOINT_MATCHED')){
      throw Error('Current credit retention checkpoint not confirmed');
    }
    if(sandboxReview!==undefined&&(credit.status!=='MATCHED'||credit.provider?.status!=='MATCHED_REVIEWED_NORMALIZED_STATEMENT'||
      credit.provider.sandboxTransactionEvidence?.status!=='MATCHED_ATOMIC_SANDBOX_TRANSACTION_JOURNAL'||
      credit.provider.sandboxTransactionEvidence.rollbackQualification!=='EXACT_EXTERNAL_CURRENT_CHECKPOINT_MATCHED'))throw Error('Current sandbox retention checkpoint not confirmed');
    api.creditReconciliation = {
      status: credit.status, heldMilliseconds: credit.observed?.held ?? null,
      unresolvedHolds: credit.unresolvedHolds ?? null, issues: credit.issues ?? [],
      ...(credit.sandboxTransactionEvidence?{sandboxTransactionEvidence:credit.sandboxTransactionEvidence}:{}),
      ...(currentCreditEvidence!==undefined?{currentCreditCheckpoint:credit.currentCreditCheckpoint}:{}),
      ...(sandboxReview!==undefined?{sandboxCurrentReview:{
        statementSha256:createHash('sha256').update(providerCreditStatementPayload(providerEvidence.body)).digest('hex'),checkpointSha256:createHash('sha256').update(sandboxCurrentCheckpointPayload(sandboxCheckpoint.body)).digest('hex'),
        ...credit.provider.sandboxTransactionEvidence
      }}:{})
    };
  } else {
    if(currentCreditEvidence!==undefined)throw Error('Current credit retention checkpoint not confirmed');
    if(sandboxReview!==undefined)throw Error('Current sandbox retention checkpoint not confirmed');
    api.creditReconciliation = {status: 'NOT_AVAILABLE', heldMilliseconds: null, unresolvedHolds: null, issues: []};
  }
  if (mobile) {
    if (Date.now() >= validUntil) throw Error('Managed mobile retention snapshot has stale active jobs');
  }
  let backup;
  if (backupBinding !== undefined) {
    const {backupPath, expectedManifestSha256, encryptionKeyHex, signerPublicKeyPem, storeNames} = backupBinding ?? {};
    if (!/^[a-f0-9]{64}$/.test(encryptionKeyHex ?? '') ||
        typeof signerPublicKeyPem !== 'string' || signerPublicKeyPem.length > 4096 ||
        !signerPublicKeyPem.startsWith('-----BEGIN PUBLIC KEY-----')) {
      throw Error('Pinned backup trust configuration required');
    }
    const storeDigests = Object.fromEntries(Object.entries(results)
      .filter(([,value]) => value.status === 'INVENTORIED').map(([name,value])=>[name,value.storeSha256]));
    backup = await verifyBackupStoreDigests({backupPath,expectedManifestSha256,
      encryptionKey:Buffer.from(encryptionKeyHex,'hex'),signerPublicKey:createPublicKey(signerPublicKeyPem),
      storeNames,storeDigests});
  }
  const reservationCheckpoint=reservationAuthority===undefined?undefined:verifyCurrentReservationAuthority(reservationAuthority,logicalReservations);
  if(submissionCustodyRoot!==undefined){
    if(results.submissions.reservationReconciliation?.status!=='MATCHED')throw Error('Submission reservation custody not confirmed');
    results.submissions.stagedFileCustody=await observeStagedSubmissionCustody({root:submissionCustodyRoot,workspaceRoot,tenantId,rows:stagedRows});
  }
  const after=await observeProtectedRestorationSet(sources,workspaceRoot);
  if(Object.keys(before).some(name=>after[name]!==before[name]))throw Error('Retention database set changed during collection');
  if(mobile&&Date.now()>=validUntil)throw Error('Managed mobile retention snapshot has stale active jobs');
  // Preserve legacy inventory digests when no managed queue is involved.
  const scope = mobile ? {subjectScopeSha256: digest(['testlab-retention-scope-v1', tenantId, subjectId])}
    : {tenantId, subjectId};
  return {
    schemaVersion: 1, scope, mode: 'INACTIVE_RETENTION_INVENTORY', stores: results,
    ...(backup ? {backup} : {}),
    ...(reservationCheckpoint?{reservationCheckpoint}:{}),
    disposition: 'OPERATOR_REVIEW_REQUIRED', deletionAuthorized: false
  };
}
