import {createHash} from 'node:crypto';
import {open, lstat} from 'node:fs/promises';
import {constants} from 'node:fs';
import {DatabaseSync} from 'node:sqlite';
import {pathToFileURL} from 'node:url';
import {requireProtectedDatabase} from './protected-config.js';

const tenantPattern = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$/;
const subjectPattern = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i;
const storeNames = ['api', 'submissions', 'hcie'];
const maxStoreBytes = 128 * 1024 * 1024;

async function requireNoOpenJournal(path) {
  for (const suffix of ['-wal', '-shm', '-journal']) {
    try {
      await lstat(path + suffix);
      throw Error('Use an inactive restored SQLite copy for retention inventory');
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
  }
}

async function readStore(path, workspaceRoot, query) {
  await requireProtectedDatabase(path, workspaceRoot);
  await requireNoOpenJournal(path);
  const fd = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const before = await fd.stat({bigint: true});
    if (!before.isFile() || before.size < 1n || before.size > BigInt(maxStoreBytes)) {
      throw Error('Retention inventory store exceeds its byte budget');
    }
    const sum = createHash('sha256');
    for await (const chunk of fd.createReadStream({autoClose: false, start: 0, end: Number(before.size) - 1})) sum.update(chunk);
    const databaseUri = pathToFileURL(path);
    databaseUri.searchParams.set('immutable', '1');
    databaseUri.searchParams.set('mode', 'ro');
    const database = new DatabaseSync(databaseUri.href, {readOnly: true});
    let data;
    try {
      database.exec('PRAGMA query_only=ON; BEGIN');
      data = query(database);
      database.exec('COMMIT');
    } finally {
      database.close();
    }
    await requireNoOpenJournal(path);
    const after = await lstat(path, {bigint: true});
    if (['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs', 'mode', 'nlink', 'uid'].some(key => before[key] !== after[key])) {
      throw Error('Retention inventory store changed during inspection');
    }
    return {status: 'INVENTORIED', storeSha256: sum.digest('hex'), ...data};
  } finally {
    await fd.close();
  }
}

function hasTable(database, name) {
  return Boolean(database.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?").get(name));
}

function apiInventory(database, tenantId, subjectId) {
  const scopeAvailable = hasTable(database, 'api_execution_authority') && hasTable(database, 'api_execution_jobs');
  const subjectExecutions = scopeAvailable ? database.prepare(`
    SELECT CASE WHEN j.state IN ('PENDING','BLOCKED','COMPLETE','NEEDS_RECONCILIATION')
      THEN j.state ELSE 'UNKNOWN' END AS state, COUNT(*) AS count
    FROM api_execution_jobs j JOIN api_ownership o ON o.kind='execution' AND o.id=j.job_id
    JOIN api_execution_authority a ON a.job_id=j.job_id
    WHERE o.tenant=? AND a.user_id=?
    GROUP BY 1 ORDER BY 1
  `).all(tenantId, subjectId).map(row => ({...row})) : null;
  const tenantAssets = database.prepare(`
    SELECT CASE WHEN kind IN ('run','mobile','execution') THEN kind ELSE 'unknown' END AS kind,
      COUNT(*) AS count FROM api_ownership WHERE tenant=? GROUP BY 1 ORDER BY 1
  `).all(tenantId).map(row => ({...row}));
  const creditEvents = hasTable(database, 'api_credit_events') ?
    database.prepare('SELECT COUNT(*) AS count FROM api_credit_events WHERE tenant=?').get(tenantId).count:null;
  return {subjectExecutions, tenantAssets, creditEvents,
    sharedAssetsDisposition: 'RETAIN_TENANT_CUSTODY', financialDisposition: 'RETAIN_FINANCIAL_RECORDS'};
}

function submissionInventory(database, tenantId) {
  const states = database.prepare(`
    SELECT state, COUNT(*) AS count, COALESCE(SUM(bytes),0) AS bytes
    FROM submissions WHERE tenant=? GROUP BY state ORDER BY state
  `).all(tenantId).map(row => ({...row}));
  return {states, disposition: 'RETAIN_TENANT_CUSTODY'};
}

function hcieInventory(database, tenantId) {
  const row = hasTable(database, 'hcie_run_storage') ? database.prepare(`
    SELECT COUNT(*) AS count, COALESCE(SUM(s.bytes),0) AS accountedStorageBytes
    FROM hcie_runs r LEFT JOIN hcie_run_storage s ON r.run_id=s.run_id WHERE r.tenant=?
  `).get(tenantId) : database.prepare(
    'SELECT COUNT(*) AS count, NULL AS accountedStorageBytes FROM hcie_runs WHERE tenant=?'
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
  const queries = {
    api: database => apiInventory(database, tenantId, subjectId),
    submissions: database => submissionInventory(database, tenantId),
    hcie: database => hcieInventory(database, tenantId)
  };
  const results = {};
  for (const name of storeNames) {
    results[name] = stores[name] === undefined ? {status: 'NOT_INCLUDED'} :
      await readStore(stores[name], workspaceRoot, queries[name]);
  }
  return {
    schemaVersion: 1, scope: {tenantId, subjectId}, mode: 'INACTIVE_RETENTION_INVENTORY', stores: results,
    disposition: 'OPERATOR_REVIEW_REQUIRED', deletionAuthorized: false
  };
}
