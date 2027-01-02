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

// Shared pure read-only accounting integrity check for live admission and
// protected inactive retention inventory. No opening of a writer or policy
// creation is permitted on the offline path.
function rowsMatchAccounting(database, storageRequired) {
  const invalid = database.prepare(`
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
      OR typeof(r.source_bytes)!='integer' OR typeof(r.tasks)!='integer' OR typeof(r.workers)!='integer'
      OR (s.bytes IS NOT NULL AND typeof(s.bytes)!='integer')
      OR r.source_bytes<1 OR r.tasks<1 OR r.workers<1 OR s.bytes<1
   LIMIT 1
  `).get(Number(storageRequired));
  const orphan = database.prepare(`
   SELECT 1 FROM hcie_run_storage AS s LEFT JOIN hcie_runs AS r ON r.run_id=s.run_id
   WHERE r.run_id IS NULL LIMIT 1
  `).get();
  return !invalid && !orphan;
}
export function inspectHcieReservationAccounting(database) {
 const exists=name=>Boolean(database.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?").get(name));
 const base={authorization:false,scope:'RETAINED_RESERVATION_ACCOUNTING'};
 if(!exists('hcie_run_budget')&&!exists('hcie_run_storage')){
  const columns=new Set(database.prepare('PRAGMA table_info(hcie_runs)').all().map(c=>c.name));
  if(['run_id','tenant','coordinator_path','binding','source_bytes','tasks','workers'].every(c=>columns.has(c)))return {...base,status:'MISMATCH',storageRequired:null,issues:['RESERVATION_SCHEMA_OR_POLICY_INVALID']};
  return {...base,status:'NOT_AVAILABLE',storageRequired:null,issues:['LEGACY_ACCOUNTING_NOT_AVAILABLE']};
 }
 try{
  if(!['hcie_run_budget','hcie_runs','hcie_run_storage'].every(exists))throw Error('Incomplete schema');
  const rows=database.prepare('SELECT id,policy FROM hcie_run_budget LIMIT 2').all();
  if(rows.length!==1||rows[0].id!==1||typeof rows[0].policy!=='string'||rows[0].policy.length>262144)throw Error('Missing policy');
  const saved=JSON.parse(rows[0].policy),tenant=limits(saved.tenant),global=limits(saved.global);
  validateTenantBudget(tenant,global);
  const overrides=normalizeOverrides(saved.tenantOverrides??{},global);
  const policy=JSON.stringify({tenant,global,...(overrides.size?{tenantOverrides:Object.fromEntries(overrides)}:{})});
  if(policy!==rows[0].policy)throw Error('Noncanonical policy');
  const storageRequired=global.storageBytes!==undefined;
  const issues=[];
  if(!rowsMatchAccounting(database,storageRequired))issues.push('RESERVATION_BINDING_MISMATCH');
  const totals=database.prepare('SELECT r.tenant,'+runTotals+(storageRequired?',COALESCE(SUM(s.bytes),0) AS storageBytes':'')+' FROM hcie_runs r'+(storageRequired?' LEFT JOIN hcie_run_storage s ON s.run_id=r.run_id':'')+' GROUP BY r.tenant').all();
  const used=Object.fromEntries(Object.keys(global).map(k=>[k,0]));
  for(const row of totals){
   const cap=overrides.get(row.tenant)??tenant;
   if(!id.test(row.tenant)||Object.keys(cap).some(k=>!Number.isSafeInteger(row[k])||row[k]<0||row[k]>cap[k])){if(!issues.includes('TENANT_RESERVATION_BUDGET_MISMATCH'))issues.push('TENANT_RESERVATION_BUDGET_MISMATCH');}
   for(const k of Object.keys(global))used[k]+=row[k];
  }
  if(Object.keys(global).some(k=>!Number.isSafeInteger(used[k])||used[k]<0||used[k]>global[k]))issues.push('GLOBAL_RESERVATION_BUDGET_MISMATCH');
  return {...base,status:issues.length?'MISMATCH':'MATCHED',storageRequired,issues};
 }catch{return {...base,status:'MISMATCH',storageRequired:null,issues:['RESERVATION_SCHEMA_OR_POLICY_INVALID']};}
}

// Place this ledger on protected coordinator storage. Reservations account
// for retained runs, including interrupted runs, until operator reconciliation.
export class HcieRunAdmission {
 #db;
 #tenant;
 #global;
 #overrides;
 #policy;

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
   this.#policy=policy;
   if(!this.#db.prepare('SELECT policy FROM hcie_run_budget WHERE id=1').get()&&(this.#db.prepare('SELECT 1 FROM hcie_runs LIMIT 1').get()||this.#db.prepare('SELECT 1 FROM hcie_run_storage LIMIT 1').get()))throw Error('Distributed run budget policy mismatch');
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
  const current=this.#db.prepare('SELECT policy FROM hcie_run_budget WHERE id=1').get();
  if(current?.policy!==this.#policy||inspectHcieReservationAccounting(this.#db).status!=='MATCHED')throw Error('HCIE reservation accounting mismatch');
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
