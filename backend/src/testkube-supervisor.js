import {randomUUID} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {isAbsolute} from 'node:path';

const id = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const sha = /^[a-f0-9]{64}$/;
const name = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const valid = (value, pattern) => typeof value === 'string' && pattern.test(value);
const active = reference => ['QUEUED','RUNNING'].includes(reference?.status);
const terminal = reference => ['ABORTED','TIMEOUT','ENGINE_REPORTED_PASS','ENGINE_REPORTED_FAIL'].includes(reference?.status);

function binding(scope) {
 const {runId, profileId, revisionSha256, definitionSha256, fixtureSha256, environmentId, testName} = scope ?? {};
 if (![runId, profileId, environmentId].every(value => valid(value,id)) ||
     ![revisionSha256, definitionSha256, fixtureSha256].every(value => valid(value,sha)) ||
     !valid(testName,name)) throw Error('Invalid Testkube run binding');
 return {runId, profileId, revisionSha256, definitionSha256, fixtureSha256, environmentId, testName};
}

function identity(observed, scope, executionName) {
 const {engine, testName, executionId, executionNumber, engineExecutionName} = observed ?? {};
 if (engine !== 'testkube-v1.16.0' || testName !== scope.testName || !valid(executionId, /^[A-Za-z0-9-]{1,128}$/) ||
     observed.executionName !== executionName || !Number.isSafeInteger(executionNumber) || executionNumber < 1 ||
     engineExecutionName !== executionName + '-' + executionNumber) throw Error('Testkube execution ownership mismatch');
 return {engine, testName, executionId, executionName, executionNumber, engineExecutionName};
}

// This is an external execution registry, not a second work queue. Prepared
// rows are retained through ambiguous submission and process interruption.
export class TestkubeSupervisor {
 #db;
 #limit;
 constructor(path, {maxRuns = 10000} = {}) {
  if (typeof path !== 'string' || !isAbsolute(path) || !Number.isSafeInteger(maxRuns) ||
      maxRuns < 1 || maxRuns > 1000000) throw Error('Invalid Testkube supervisor storage');
  this.#limit = maxRuns;
  this.#db = new DatabaseSync(path);
  try {
   this.#db.exec(`PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
    CREATE TABLE IF NOT EXISTS testkube_supervisor_policy(id INTEGER PRIMARY KEY CHECK(id=1), max_runs INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS testkube_runs(
     run_id TEXT PRIMARY KEY, scope TEXT NOT NULL, execution_name TEXT NOT NULL UNIQUE,
     reference TEXT, workload TEXT, settled INTEGER NOT NULL DEFAULT 0, terminal_status TEXT
    );`);
   this.#db.prepare('INSERT OR IGNORE INTO testkube_supervisor_policy VALUES(1,?)').run(maxRuns);
   if (this.#db.prepare('SELECT max_runs FROM testkube_supervisor_policy WHERE id=1').get().max_runs !== maxRuns) {
    throw Error('Testkube supervisor storage policy mismatch');
   }
  } catch (error) {
   this.#db.close();
   throw error;
  }
 }
 get(runId) {
  const row = this.#db.prepare('SELECT * FROM testkube_runs WHERE run_id=?').get(runId);
  return row ? {scope:JSON.parse(row.scope), executionName:row.execution_name,
   reference:row.reference ? JSON.parse(row.reference) : null,
   workload:row.workload ? JSON.parse(row.workload) : null,
   settled:row.settled === 1, terminalStatus:row.terminal_status} : null;
 }
 prepare(scope) {
  const normalized = binding(scope);
  const executionName = 'testlab-' + randomUUID();
  const inserted = this.#db.prepare(`INSERT INTO testkube_runs(run_id,scope,execution_name)
    SELECT ?,?,? WHERE (SELECT COUNT(*) FROM testkube_runs)<? ON CONFLICT(run_id) DO NOTHING`)
   .run(normalized.runId, JSON.stringify(normalized), executionName, this.#limit);
  if (inserted.changes !== 1) throw Error('Testkube dispatch already reserved or capacity exhausted');
  return executionName;
 }
 attach(scope, execution) {
  const bound = binding(scope);
  const row = this.get(bound.runId);
  if (!row || JSON.stringify(row.scope) !== JSON.stringify(bound) || row.settled) throw Error('Testkube reservation mismatch');
  const reference = JSON.stringify(identity(execution, bound, row.executionName));
  const result = this.#db.prepare(`UPDATE testkube_runs SET reference=?
   WHERE run_id=? AND settled=0 AND (reference IS NULL OR reference=?)`).run(reference,bound.runId,reference);
  if (result.changes !== 1) throw Error('Testkube reference changed');
 }
 markReviewed(scope, execution) {
  const bound = binding(scope);
  const row = this.get(bound.runId);
  if (!row?.reference || JSON.stringify(row.scope) !== JSON.stringify(bound) || !terminal(execution) ||
      JSON.stringify(row.reference) !== JSON.stringify(identity(execution, bound, row.executionName))) {
   throw Error('Testkube completion identity mismatch');
  }
  this.#db.prepare('UPDATE testkube_runs SET settled=1,terminal_status=? WHERE run_id=? AND settled=0')
   .run(execution.status,bound.runId);
 }
 async reconcile({runId, client, verifyStopped, captureWorkload, discoveredReference, signal} = {}) {
  const row = this.get(runId);
  if (!row || row.settled) return {status:row ? 'SETTLED' : 'NOT_FOUND'};
  if (typeof client?.inspect !== 'function' || typeof client?.abort !== 'function' ||
      typeof verifyStopped !== 'function') throw Error('Trusted Testkube reconciliation required');
  const reference = row.reference ?? discoveredReference;
  if (signal?.aborted) return {status:'PENDING'};
  if (!reference) return {status:'DISCOVERY_REQUIRED', executionName:row.executionName};
  const expected = identity(reference,row.scope,row.executionName);
  let result = await client.inspect(expected);
  const check = observed => {
   if (JSON.stringify(identity(observed,row.scope,row.executionName)) !== JSON.stringify(expected)) {
    throw Error('Testkube identity changed during reconciliation');
   }
  };
  check(result);
  this.attach(row.scope,result);
  let workload = row.workload;
  if (active(result) && !signal?.aborted) {
   if (!workload && typeof captureWorkload === 'function') {
    workload = await captureWorkload(result,row.scope,signal);
    if (workload) {
     this.#db.prepare('UPDATE testkube_runs SET workload=? WHERE run_id=? AND workload IS NULL')
      .run(JSON.stringify(workload), runId);
     workload = this.get(runId).workload;
    }
   }
   if (!signal?.aborted) result = await client.abort(expected);
  }
  check(result);
  if (signal?.aborted || !terminal(result) || await verifyStopped(result,row.scope,signal,workload) !== true ||
      signal?.aborted) return {status:'PENDING'};
  this.markReviewed(row.scope,result);
  return {status:'TERMINATION_VERIFIED'};
 }
 close() { this.#db.close(); }
}
