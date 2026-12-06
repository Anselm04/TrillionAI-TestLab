import {resolve} from 'node:path';
import {DatabaseSync} from 'node:sqlite';

const id = /^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/;
const sha = /^[a-f0-9]{64}$/;
const dimensions = ['runs', 'sourceBytes', 'tasks', 'workers'];

function limits(raw) {
 if (!raw || dimensions.some(key => !Number.isSafeInteger(raw[key]) || raw[key] < 1)) {
  throw Error('Invalid distributed run budget');
 }
 const selected = Object.fromEntries(dimensions.map(key => [key, raw[key]]));
 if (raw.storageBytes !== undefined) {
  if (!Number.isSafeInteger(raw.storageBytes) || raw.storageBytes < 1) throw Error('Invalid physical storage budget');
  selected.storageBytes = raw.storageBytes;
 }
 return selected;
}

// Place this ledger on protected coordinator storage. Reservations account
// for retained runs, including interrupted runs, until operator reconciliation.
export class HcieRunAdmission {
 #db;
 #tenant;
 #global;

 constructor(path, {tenant, global} = {}) {
  if (typeof path !== 'string' || resolve(path) !== path) throw Error('Persistent run admission required');
  this.#tenant = limits(tenant);
  this.#global = limits(global);
  if (dimensions.some(key => this.#tenant[key] > this.#global[key])) throw Error('Invalid distributed run budget');
  if ((this.#tenant.storageBytes === undefined) !== (this.#global.storageBytes === undefined) ||
      this.#tenant.storageBytes > this.#global.storageBytes) throw Error('Invalid physical storage budget');
  this.#db = new DatabaseSync(path);
  try {
   this.#db.exec(`
    PRAGMA busy_timeout=5000;
    PRAGMA journal_mode=WAL;
    PRAGMA synchronous=FULL;
    CREATE TABLE IF NOT EXISTS hcie_run_budget(id INTEGER PRIMARY KEY CHECK(id=1), policy TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS hcie_runs(
     run_id TEXT PRIMARY KEY, tenant TEXT NOT NULL, coordinator_path TEXT NOT NULL UNIQUE,
     binding TEXT NOT NULL, source_bytes INTEGER NOT NULL, tasks INTEGER NOT NULL, workers INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS hcie_runs_tenant ON hcie_runs(tenant);
    CREATE TABLE IF NOT EXISTS hcie_run_storage(run_id TEXT PRIMARY KEY, bytes INTEGER NOT NULL);
   `);
   const policy = JSON.stringify({tenant: this.#tenant, global: this.#global});
   this.#db.prepare('INSERT OR IGNORE INTO hcie_run_budget VALUES(1,?)').run(policy);
   if (this.#db.prepare('SELECT policy FROM hcie_run_budget WHERE id=1').get().policy !== policy) {
    throw Error('Distributed run budget policy mismatch');
   }
  } catch (error) {
   this.#db.close();
   throw error;
  }
 }

 reserve({
  runId, tenantId, coordinatorPath, revisionSha256, policySha256, maxSourceBytes, maxTasks, maxActive, maxStorageBytes
 } = {}) {
  if (typeof runId !== 'string' || !id.test(runId) || typeof tenantId !== 'string' || !id.test(tenantId) ||
      typeof coordinatorPath !== 'string' || resolve(coordinatorPath) !== coordinatorPath ||
      typeof revisionSha256 !== 'string' || !sha.test(revisionSha256) ||
      typeof policySha256 !== 'string' || !sha.test(policySha256)) throw Error('Invalid run reservation scope');
  if ((maxStorageBytes === undefined) !== (this.#tenant.storageBytes === undefined)) {
   throw Error('Physical storage reservation policy mismatch');
  }
  const requested = limits({
   runs: 1, sourceBytes: maxSourceBytes, tasks: maxTasks, workers: maxActive, storageBytes: maxStorageBytes
  });
  const binding = JSON.stringify({tenantId, coordinatorPath, revisionSha256, policySha256, requested});

  this.#db.exec('BEGIN IMMEDIATE');
  try {
   const existing = this.#db.prepare('SELECT binding FROM hcie_runs WHERE run_id=?').get(runId);
   if (existing) {
    if (existing.binding !== binding) throw Error('Distributed run reservation mismatch');
   } else {
    const totals = `COUNT(*) AS runs, COALESCE(SUM(source_bytes),0) AS sourceBytes,
      COALESCE(SUM(tasks),0) AS tasks, COALESCE(SUM(workers),0) AS workers`;
    const tenantUsed = this.#db.prepare(`SELECT ${totals} FROM hcie_runs WHERE tenant=?`).get(tenantId);
    const globalUsed = this.#db.prepare(`SELECT ${totals} FROM hcie_runs`).get();
    if (dimensions.some(key => requested[key] > this.#tenant[key] - tenantUsed[key] ||
                               requested[key] > this.#global[key] - globalUsed[key])) {
     throw Error('Distributed run budget exceeded');
    }
    if (requested.storageBytes !== undefined) {
     const used = this.#db.prepare('SELECT COALESCE(SUM(bytes),0) AS bytes FROM hcie_run_storage').get().bytes;
     const tenantBytes = this.#db.prepare(`
      SELECT COALESCE(SUM(s.bytes),0) AS bytes FROM hcie_run_storage s JOIN hcie_runs r ON s.run_id=r.run_id
      WHERE r.tenant=?`).get(tenantId).bytes;
     if (requested.storageBytes > this.#tenant.storageBytes - tenantBytes ||
         requested.storageBytes > this.#global.storageBytes - used) throw Error('Physical storage budget exceeded');
     this.#db.prepare('INSERT INTO hcie_run_storage VALUES(?,?)').run(runId, requested.storageBytes);
    }
    this.#db.prepare('INSERT INTO hcie_runs VALUES(?,?,?,?,?,?,?)')
     .run(runId, tenantId, coordinatorPath, binding, requested.sourceBytes, requested.tasks, requested.workers);
   }
   this.#db.exec('COMMIT');
  } catch (error) {
   this.#db.exec('ROLLBACK');
   throw error;
  }
 }

 close() {
  this.#db.close();
 }
}
