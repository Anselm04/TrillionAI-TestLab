import {resolve} from 'node:path';
import {DatabaseSync} from 'node:sqlite';

const id = /^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/;
const sha = /^[a-f0-9]{64}$/;
const dimensions = ['runs', 'sourceBytes', 'tasks', 'workers'];
const runTotals = `COUNT(*) AS runs, COALESCE(SUM(source_bytes),0) AS sourceBytes,
  COALESCE(SUM(tasks),0) AS tasks, COALESCE(SUM(workers),0) AS workers`;

function validateTenantBudget(tenant, global) {
 if (dimensions.some(key => tenant[key] > global[key])) throw Error('Invalid distributed run budget');
 if ((tenant.storageBytes === undefined) !== (global.storageBytes === undefined) ||
     tenant.storageBytes > global.storageBytes) throw Error('Invalid physical storage budget');
}

function normalizeOverrides(raw, global) {
 if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw Error('Invalid tenant run budgets');
 const entries = Object.entries(raw);
 if (entries.length > 1024) throw Error('Tenant run budget limit exceeded');
 return new Map(entries.sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0).map(([tenantId, budget]) => {
  if (!id.test(tenantId)) throw Error('Invalid tenant run budget identity');
  const effective = limits(budget);
  validateTenantBudget(effective, global);
  return [tenantId, effective];
 }));
}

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
 #overrides;

 constructor(path, {tenant, global, tenantOverrides = {}} = {}) {
  if (typeof path !== 'string' || resolve(path) !== path) throw Error('Persistent run admission required');
  this.#tenant = limits(tenant);
  this.#global = limits(global);
  validateTenantBudget(this.#tenant, this.#global);
  this.#overrides = normalizeOverrides(tenantOverrides, this.#global);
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
   const policy = JSON.stringify({
    tenant: this.#tenant, global: this.#global,
    ...(this.#overrides.size ? {tenantOverrides: Object.fromEntries(this.#overrides)} : {}),
   });
   this.#db.prepare('INSERT OR IGNORE INTO hcie_run_budget VALUES(1,?)').run(policy);
   if (this.#db.prepare('SELECT policy FROM hcie_run_budget WHERE id=1').get().policy !== policy) {
    throw Error('Distributed run budget policy mismatch');
   }
  } catch (error) {
   this.#db.close();
   throw error;
  }
 }

 #tenantLimits(tenantId) {
  return this.#overrides.get(tenantId) ?? this.#tenant;
 }

 // Verify denormalized counters and physical reservations in the same snapshot
 // as admission. A lost storage row must never become newly available capacity.
 #assertAccounting() {
  const invalid = this.#db.prepare(`
   SELECT 1 FROM hcie_runs AS r LEFT JOIN hcie_run_storage AS s ON s.run_id=r.run_id
   WHERE NOT json_valid(r.binding)
      OR json_extract(r.binding,'$.tenantId') IS NOT r.tenant
      OR json_extract(r.binding,'$.coordinatorPath') IS NOT r.coordinator_path
      OR json_extract(r.binding,'$.requested.runs') IS NOT 1
      OR json_extract(r.binding,'$.requested.sourceBytes') IS NOT r.source_bytes
      OR json_extract(r.binding,'$.requested.tasks') IS NOT r.tasks
      OR json_extract(r.binding,'$.requested.workers') IS NOT r.workers
      OR json_extract(r.binding,'$.requested.storageBytes') IS NOT s.bytes
      OR (s.bytes IS NOT NULL) != ?
      OR r.source_bytes<1 OR r.tasks<1 OR r.workers<1 OR s.bytes<1
   LIMIT 1
  `).get(Number(this.#global.storageBytes !== undefined));
  const orphan = this.#db.prepare(`
   SELECT 1 FROM hcie_run_storage AS s LEFT JOIN hcie_runs AS r ON r.run_id=s.run_id
   WHERE r.run_id IS NULL LIMIT 1
  `).get();
  if (invalid || orphan) throw Error('HCIE reservation accounting mismatch');
 }

 #usage(tenantId) {
  const tenant = {...this.#db.prepare(`SELECT ${runTotals} FROM hcie_runs WHERE tenant=?`).get(tenantId)};
  const global = {...this.#db.prepare(`SELECT ${runTotals} FROM hcie_runs`).get()};
  if (this.#global.storageBytes !== undefined) {
   global.storageBytes = this.#db.prepare('SELECT COALESCE(SUM(bytes),0) AS bytes FROM hcie_run_storage').get().bytes;
   tenant.storageBytes = this.#db.prepare(`
    SELECT COALESCE(SUM(s.bytes),0) AS bytes FROM hcie_run_storage s JOIN hcie_runs r ON s.run_id=r.run_id
    WHERE r.tenant=?`).get(tenantId).bytes;
  }
  return {tenant, global};
 }

 // Trusted coordinator snapshot of retained reservations. The admission
 // transaction still decides whether a subsequent reservation can fit.
 inspectCapacity(tenantId) {
  if (typeof tenantId !== 'string' || !id.test(tenantId)) throw Error('Invalid run reservation tenant');
  this.#db.exec('BEGIN');
  try {
   this.#assertAccounting();
   const used = this.#usage(tenantId);
   const limits = {tenant: {...this.#tenantLimits(tenantId)}, global: {...this.#global}};
   const available = Object.fromEntries(Object.keys(limits.global).map(key => [key,
    Math.min(limits.tenant[key] - used.tenant[key], limits.global[key] - used.global[key])]));
   this.#db.exec('COMMIT');
   return {tenantId, scope: 'RETAINED_HCIE_RESERVATIONS', limits, used, available};
  } catch (error) {
   this.#db.exec('ROLLBACK');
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
  const tenant = this.#tenantLimits(tenantId);
  if ((maxStorageBytes === undefined) !== (tenant.storageBytes === undefined)) {
   throw Error('Physical storage reservation policy mismatch');
  }
  const requested = limits({
   runs: 1, sourceBytes: maxSourceBytes, tasks: maxTasks, workers: maxActive, storageBytes: maxStorageBytes
  });
  const binding = JSON.stringify({tenantId, coordinatorPath, revisionSha256, policySha256, requested});

  this.#db.exec('BEGIN IMMEDIATE');
  try {
   this.#assertAccounting();
   const existing = this.#db.prepare('SELECT binding FROM hcie_runs WHERE run_id=?').get(runId);
   if (existing) {
    if (existing.binding !== binding) throw Error('Distributed run reservation mismatch');
   } else {
    const used = this.#usage(tenantId);
    if (dimensions.some(key => requested[key] > tenant[key] - used.tenant[key] ||
                               requested[key] > this.#global[key] - used.global[key])) {
     throw Error('Distributed run budget exceeded');
    }
    if (requested.storageBytes !== undefined) {
     if (requested.storageBytes > tenant.storageBytes - used.tenant.storageBytes ||
         requested.storageBytes > this.#global.storageBytes - used.global.storageBytes) {
      throw Error('Physical storage budget exceeded');
     }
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
