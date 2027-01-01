import {reconcileInactiveExecutionCredits} from './execution-credit-reconciliation.js';
import {readInactiveDatabase} from './interrupted-recovery.js';
import {requireProtectedDatabase} from './protected-config.js';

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

function apiInventory(database, tenantId, subjectId) {
  const scopeAvailable = hasTable(database, 'api_execution_authority') && hasTable(database, 'api_execution_jobs');
  const subjectExecutions = scopeAvailable ? database.prepare(`
    SELECT CASE WHEN j.state IN ('PREPARED','PENDING','BLOCKED','COMPLETE','NEEDS_RECONCILIATION')
      THEN j.state ELSE 'UNKNOWN' END AS state, COUNT(*) AS count
    FROM api_execution_jobs j JOIN api_ownership o ON o.kind='execution' AND o.id=j.job_id
    JOIN api_execution_authority a ON a.job_id=j.job_id
    WHERE o.tenant=? AND a.user_id=?
    GROUP BY 1 ORDER BY 1
  `).all(tenantId, subjectId).map(row => ({...row})) : null;
  // A missing job or authority row is a custody gap. It cannot establish
  // that an account has no remaining executions.
  const unattributedExecutions = scopeAvailable ? database.prepare(`
    SELECT COUNT(*) AS count FROM api_ownership o
    LEFT JOIN api_execution_jobs j ON j.job_id=o.id
    LEFT JOIN api_execution_authority a ON a.job_id=o.id
    WHERE o.kind='execution' AND o.tenant=? AND (j.job_id IS NULL OR a.user_id IS NULL OR a.user_id='')
  `).get(tenantId).count : null;
  const tenantAssets = database.prepare(`
    SELECT CASE WHEN kind IN ('run','mobile','execution') THEN kind ELSE 'unknown' END AS kind,
      COUNT(*) AS count FROM api_ownership WHERE tenant=? GROUP BY 1 ORDER BY 1
  `).all(tenantId).map(row => ({...row}));
  const creditEvents = hasTable(database, 'api_credit_events') ?
    database.prepare('SELECT COUNT(*) AS count FROM api_credit_events WHERE tenant=?').get(tenantId).count:null;
  const creditLedgerAvailable = ['api_credit_accounts','api_credit_events','api_credit_jobs','api_execution_jobs']
    .every(name => hasTable(database, name));
  return {subjectExecutions, unattributedExecutions, tenantAssets, creditEvents, creditLedgerAvailable,
    sharedAssetsDisposition: 'RETAIN_TENANT_CUSTODY', financialDisposition: 'RETAIN_FINANCIAL_RECORDS'};
}

function submissionInventory(database, tenantId) {
  const states = database.prepare(`
    SELECT CASE WHEN state IN ('RESERVED','STAGED','UNCERTAIN') THEN state ELSE 'UNKNOWN' END AS state,
      COUNT(*) AS count, COALESCE(SUM(bytes),0) AS bytes
    FROM submissions WHERE tenant=? GROUP BY 1 ORDER BY 1
  `).all(tenantId).map(row => ({...row}));
  return {states, disposition: 'RETAIN_TENANT_CUSTODY'};
}

function hcieInventory(database, tenantId) {
  const row = hasTable(database, 'hcie_run_storage') ? database.prepare(`
    SELECT COUNT(*) AS count, COUNT(*)-COUNT(s.bytes) AS unaccountedRuns,
      CASE WHEN COUNT(*)=COUNT(s.bytes) THEN COALESCE(SUM(s.bytes),0) END AS accountedStorageBytes
    FROM hcie_runs r LEFT JOIN hcie_run_storage s ON r.run_id=s.run_id WHERE r.tenant=?
  `).get(tenantId) : database.prepare(
    'SELECT COUNT(*) AS count, COUNT(*) AS unaccountedRuns, NULL AS accountedStorageBytes FROM hcie_runs WHERE tenant=?'
  ).get(tenantId);
  return {...row, disposition: 'RETAIN_TENANT_CUSTODY'};
}

export async function inventoryAccountRetention({tenantId, subjectId, workspaceRoot, stores} = {}) {
  if (typeof tenantId !== 'string' || !tenantPattern.test(tenantId) ||
      typeof subjectId !== 'string' || !subjectPattern.test(subjectId) ||
      !stores || typeof stores !== 'object' || Array.isArray(stores) ||
      Object.keys(stores).some(name => !storeNames.includes(name)) || typeof stores.api !== 'string') {
    throw Error('Authorized subject and restored API state are required');
  }
  const sources = {...stores};
  const queries = {
    api: database => apiInventory(database, tenantId, subjectId),
    submissions: database => submissionInventory(database, tenantId),
    hcie: database => hcieInventory(database, tenantId)
  };
  const results = {};
  for (const name of storeNames) {
    results[name] = sources[name] === undefined ? {status: 'NOT_INCLUDED'} :
      await readStore(sources[name], workspaceRoot, queries[name]);
  }
  const api = results.api;
  if (api.creditLedgerAvailable) {
    // Reuse the existing accounting checks without exposing the ledger or
    // attaching a financial result taken from a different restoration.
    const credit = await reconcileInactiveExecutionCredits({database: sources.api, workspaceRoot, tenantId});
    if (credit.snapshotSha256 !== api.storeSha256) throw Error('Retention snapshot changed during credit reconciliation');
    api.creditReconciliation = {
      status: credit.status, heldMilliseconds: credit.observed?.held ?? null,
      unresolvedHolds: credit.unresolvedHolds ?? null, issues: credit.issues ?? []
    };
  } else {
    api.creditReconciliation = {status: 'NOT_AVAILABLE', heldMilliseconds: null, unresolvedHolds: null, issues: []};
  }
  return {
    schemaVersion: 1, scope: {tenantId, subjectId}, mode: 'INACTIVE_RETENTION_INVENTORY', stores: results,
    disposition: 'OPERATOR_REVIEW_REQUIRED', deletionAuthorized: false
  };
}
