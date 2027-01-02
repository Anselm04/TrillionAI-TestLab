import {AccessError} from './api-access.js';

const identifier = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const sha = /^[0-9a-f]{64}$/;
const maxCredits = 1_000_000_000_000;
export const maximumGuestMilliseconds = 180_000;

const validId = value => typeof value === 'string' && identifier.test(value);
const units = (value, max = maxCredits) => Number.isSafeInteger(value) && value > 0 && value <= max;
export const validCreditQuantity = value => units(value);

// Only open holds belong in the online check. Historical charge and refund
// reconciliation remains a separate check against the inactive event log.
export function assertCreditHolds(database,tenant) {
  const row=database.prepare(`
    SELECT a.held,a.balance,count(c.job_id) AS active,
      count(CASE WHEN c.reserved=? AND c.consumed=0 AND c.refunded=0 THEN 1 END) AS valid
    FROM api_credit_accounts a
    LEFT JOIN api_credit_jobs c ON c.tenant=a.tenant AND c.state IN ('HELD','RECONCILIATION')
    WHERE a.tenant=? GROUP BY a.tenant
  `).get(maximumGuestMilliseconds,tenant);
  if(!row || row.active!==row.valid || row.active>100 ||
      row.held!==row.active*maximumGuestMilliseconds || row.balance<row.held ||
      !Number.isSafeInteger(row.balance) || row.balance>maxCredits) {
    throw new AccessError(503,'EXECUTION_CREDIT_RECONCILIATION_REQUIRED');
  }
  return row.active;
}

// This ledger shares the API admission transaction. Reservations cannot
// get ahead of ownership, queue admission, or the existing quota records.
export class ExecutionCredits {
  #db;
  constructor(db) {
    this.#db = db;
    db.exec(`
      CREATE TABLE IF NOT EXISTS api_credit_mode(id INTEGER PRIMARY KEY CHECK(id=1));
      CREATE TABLE IF NOT EXISTS api_credit_accounts(
        tenant TEXT PRIMARY KEY, generation INTEGER NOT NULL, expires INTEGER NOT NULL,
        spend_limit INTEGER NOT NULL, simultaneous INTEGER NOT NULL, balance INTEGER NOT NULL DEFAULT 0,
        held INTEGER NOT NULL DEFAULT 0, spent INTEGER NOT NULL DEFAULT 0
      );
      CREATE TABLE IF NOT EXISTS api_credit_events(
        id TEXT PRIMARY KEY, tenant TEXT NOT NULL, contents TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS api_credit_jobs(
        job_id TEXT PRIMARY KEY, tenant TEXT NOT NULL, request_id TEXT NOT NULL, project TEXT NOT NULL,
        revision TEXT NOT NULL, reserved INTEGER NOT NULL, consumed INTEGER NOT NULL DEFAULT 0,
        refunded INTEGER NOT NULL DEFAULT 0, state TEXT NOT NULL,
        UNIQUE(tenant,request_id)
      );
      CREATE TABLE IF NOT EXISTS api_credit_profile_bindings(
        job_id TEXT PRIMARY KEY REFERENCES api_credit_jobs(job_id) ON DELETE CASCADE,
        profile TEXT NOT NULL, definition TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS api_credit_jobs_tenant ON api_credit_jobs(tenant);
      CREATE INDEX IF NOT EXISTS api_credit_open_holds ON api_credit_jobs(tenant)
        WHERE state IN ('HELD','RECONCILIATION');`);
  }

  configureMode(enabled) {
    if (enabled) {
      if (this.#db.prepare(`
        SELECT 1 FROM api_execution_jobs j LEFT JOIN api_credit_jobs c ON c.job_id=j.job_id
        WHERE j.state IN ('PREPARED','PENDING','NEEDS_RECONCILIATION') AND c.job_id IS NULL LIMIT 1
      `).get()) throw Error('Resolve existing unmetered executions before enabling credits');
      this.#db.prepare('INSERT OR IGNORE INTO api_credit_mode VALUES(1)').run();
    }
    else if (this.#db.prepare('SELECT 1 FROM api_credit_mode WHERE id=1').get()) {
      throw Error('Execution credit enforcement required for this database');
    }
  }

  apply(event) {
    const {id, tenant, kind} = event ?? {};
    if (!validId(id) || !validId(tenant)) throw Error('Invalid credit event');
    let contents;
    if (kind === 'ENTITLEMENT') {
      const {generation, expires, spendLimit, simultaneous} = event;
      if (!units(generation) || !Number.isSafeInteger(expires) || expires < 0 ||
          !units(spendLimit) || !units(simultaneous, 100)) throw Error('Invalid execution entitlement');
      contents = {kind, generation, expires, spendLimit, simultaneous};
    } else if (kind === 'CREDIT') {
      if (!validCreditQuantity(event.units)) throw Error('Invalid credit quantity');
      contents = {kind, units: event.units};
    } else if (kind === 'REFUND') {
      if (!validId(event.jobId) || !validCreditQuantity(event.units)) throw Error('Invalid refund');
      contents = {kind, jobId: event.jobId, units: event.units};
    } else {
      throw Error('Unknown credit event');
    }
    const body = JSON.stringify(contents);
    const prior = this.#db.prepare('SELECT tenant,contents FROM api_credit_events WHERE id=?').get(id);
    if (prior) {
      if (prior.tenant !== tenant || prior.contents !== body) throw Error('Conflicting credit event');
      return false;
    }
    if (kind === 'ENTITLEMENT') {
      const result = this.#db.prepare(`
        INSERT INTO api_credit_accounts(tenant,generation,expires,spend_limit,simultaneous) VALUES (?,?,?,?,?)
        ON CONFLICT(tenant) DO UPDATE SET generation=excluded.generation,expires=excluded.expires,
          spend_limit=excluded.spend_limit,simultaneous=excluded.simultaneous
        WHERE excluded.generation>api_credit_accounts.generation
      `).run(tenant, contents.generation, contents.expires, contents.spendLimit, contents.simultaneous);
      if (result.changes !== 1) throw Error('Stale execution entitlement');
    } else if (kind === 'CREDIT') {
      const result = this.#db.prepare(
        'UPDATE api_credit_accounts SET balance=balance+? WHERE tenant=? AND balance<=?'
      ).run(contents.units, tenant, maxCredits - contents.units);
      if (result.changes !== 1) throw Error('Credit account unavailable or credit limit exceeded');
    } else {
      const refund = this.#db.prepare(`
        UPDATE api_credit_jobs SET refunded=refunded+?
        WHERE job_id=? AND tenant=? AND state='SETTLED' AND consumed-refunded>=?
      `).run(contents.units, contents.jobId, tenant, contents.units);
      if (refund.changes !== 1) throw Error('Refund exceeds verified charge');
      const credited = this.#db.prepare(
        'UPDATE api_credit_accounts SET balance=balance+? WHERE tenant=? AND balance<=?'
      ).run(contents.units, tenant, maxCredits - contents.units);
      if (credited.changes !== 1) throw Error('Refund balance limit exceeded');
    }
    this.#db.prepare('INSERT INTO api_credit_events VALUES(?,?,?)').run(id, tenant, body);
    return true;
  }

  find(tenant, {requestId, project, revision, profileId, definitionSha256}) {
    const explicit=profileId!==undefined||definitionSha256!==undefined;
    if(explicit&&(!validId(profileId)||typeof definitionSha256!=='string'||!sha.test(definitionSha256)))throw new AccessError(400,'EXECUTION_REQUEST_ID_REQUIRED');
    if (![tenant, requestId, project].every(validId) || typeof revision !== 'string' || !sha.test(revision)) {
      throw new AccessError(400, 'EXECUTION_REQUEST_ID_REQUIRED');
    }
    const row = this.#db.prepare(
      `SELECT c.job_id,c.project,c.revision,b.profile,b.definition FROM api_credit_jobs c
      LEFT JOIN api_credit_profile_bindings b ON b.job_id=c.job_id WHERE c.tenant=? AND c.request_id=?`
    ).get(tenant, requestId);
    if (row && (row.project !== project || row.revision !== revision || (explicit&&(row.profile!==profileId||row.definition!==definitionSha256)))) {
      throw new AccessError(409, 'EXECUTION_REQUEST_CONFLICT');
    }
    return row?.job_id ?? null;
  }

  // Direct callers supply an existing job ID. Deferred creation runs only
  // inside the admission transaction, after deduplication and a provisional
  // hold. A queue, storage or journal error rolls the hold back with admission.
  reserve(tenant, jobId, request, now) {
    const deferred = typeof jobId === 'function';
    if (deferred && !this.#db.isTransaction) throw Error('Deferred admission requires a transaction');
    const prior = this.find(tenant, request);
    if (prior) return prior;
    if (!this.active(tenant, now)) throw new AccessError(403, 'EXECUTION_ENTITLEMENT_REQUIRED');
    const active = assertCreditHolds(this.#db,tenant);
    const reserve = this.#db.prepare(`
      UPDATE api_credit_accounts SET held=held+?
      WHERE tenant=? AND balance-held>=? AND spend_limit-spent-held>=? AND simultaneous>?
    `).run(maximumGuestMilliseconds, tenant, maximumGuestMilliseconds, maximumGuestMilliseconds, active);
    if (reserve.changes !== 1) throw new AccessError(429, 'EXECUTION_CREDIT_LIMIT');
    if (deferred) jobId = jobId();
    this.#db.prepare(`
      INSERT INTO api_credit_jobs(job_id,tenant,request_id,project,revision,reserved,state)
      VALUES (?,?,?,?,?,?,'HELD')
    `).run(jobId, tenant, request.requestId, request.project, request.revision, maximumGuestMilliseconds);
    if(request.profileId!==undefined)this.#db.prepare('INSERT INTO api_credit_profile_bindings VALUES(?,?,?)').run(jobId,request.profileId,request.definitionSha256);
    return null;
  }

  active(tenant, now) {
    return Boolean(this.#db.prepare('SELECT 1 FROM api_credit_accounts WHERE tenant=? AND expires>?').get(tenant, now));
  }
  mayStart(tenant, now, request) {
    assertCreditHolds(this.#db,tenant);
    if(request && !this.#db.prepare(`SELECT 1 FROM api_credit_jobs c
      LEFT JOIN api_credit_profile_bindings b ON b.job_id=c.job_id
      WHERE c.job_id=? AND c.tenant=? AND c.project=? AND c.revision=? AND c.state='HELD'
      AND (b.job_id IS NULL OR (b.profile=? AND b.definition=?))`)
      .get(request.jobId,tenant,request.project,request.revision,request.profileId??null,request.definitionSha256??null)) {
      throw new AccessError(503,'EXECUTION_CREDIT_RECONCILIATION_REQUIRED');
    }
    return Boolean(this.#db.prepare(`
      SELECT 1 FROM api_credit_accounts WHERE tenant=? AND expires>? AND spent+held<=spend_limit
    `).get(tenant, now));
  }

  #job(jobId) {
    return this.#db.prepare('SELECT tenant,reserved,state FROM api_credit_jobs WHERE job_id=?').get(jobId);
  }

  finish(jobId, {consumed, unconfirmed = false, recovered = false, expectedTenant} = {}) {
    const job = this.#job(jobId);
    if(expectedTenant!==undefined && (job?.tenant!==expectedTenant ||
        job.state!==(recovered?'RECONCILIATION':'HELD'))) {
      throw new AccessError(503,'EXECUTION_CREDIT_RECONCILIATION_REQUIRED');
    }
    if (!job || job.state !== (recovered ? 'RECONCILIATION' : 'HELD')) {
      if (consumed !== undefined) throw Error('Execution credit reservation unavailable');
      return;
    }
    assertCreditHolds(this.#db,job.tenant);
    if (unconfirmed) {
      this.#db.prepare("UPDATE api_credit_jobs SET state='RECONCILIATION' WHERE job_id=?").run(jobId);
      return;
    }
    const charge = consumed ?? 0;
    if (consumed !== undefined && !units(charge, job.reserved)) throw Error('Verified usage exceeds reservation');
    const account=this.#db.prepare(`UPDATE api_credit_accounts SET held=held-?,balance=balance-?,spent=spent+?
      WHERE tenant=? AND held>=? AND balance>=held`)
      .run(job.reserved, charge, charge, job.tenant, job.reserved);
    if(account.changes!==1)throw new AccessError(503,'EXECUTION_CREDIT_RECONCILIATION_REQUIRED');
    this.#db.prepare('UPDATE api_credit_jobs SET state=?,consumed=? WHERE job_id=?')
      .run(consumed === undefined ? 'RELEASED' : 'SETTLED', charge, jobId);
  }

  usage(tenant, now, before) {
    const account = this.#db.prepare(`
      SELECT expires AS expiresAt,spend_limit AS spendLimit,simultaneous AS concurrentLimit,
        balance,held,spent FROM api_credit_accounts WHERE tenant=?
    `).get(tenant);
    if (!account) return null;
    assertCreditHolds(this.#db,tenant);
    const pageSize = 50;
    const columns = 'job_id AS jobId,state,reserved,consumed,refunded';
    let executions;
    if (before === undefined) {
      executions = this.#db.prepare(`
        SELECT ${columns} FROM api_credit_jobs WHERE tenant=? ORDER BY rowid DESC LIMIT ?
      `).all(tenant, pageSize + 1);
    } else {
      const cursor = this.#db.prepare('SELECT rowid FROM api_credit_jobs WHERE tenant=? AND job_id=?').get(tenant, before);
      if (!cursor) throw new AccessError(404, 'EXECUTION_USAGE_CURSOR_NOT_FOUND');
      executions = this.#db.prepare(`
        SELECT ${columns} FROM api_credit_jobs WHERE tenant=? AND rowid<? ORDER BY rowid DESC LIMIT ?
      `).all(tenant, cursor.rowid, pageSize + 1);
    }
    const latestExecutions = executions.slice(0, pageSize).map(row => ({...row}));
    return {unit: 'VM_MILLISECOND', active: account.expiresAt > now, ...account,
      available: Math.max(0, Math.min(account.balance - account.held, account.spendLimit - account.spent - account.held)),
      latestExecutions, nextBefore: executions.length > pageSize ? latestExecutions.at(-1).jobId : null};
  }
}
